require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const compression = require('compression');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const path = require('path');
const fs = require('fs');

const { isFacebookReviewer } = require('./utils/facebookDetector');
const { getImageConfig, setImageConfig, getAllConfigs } = require('./utils/imageConfig');
const { updateFacebookIPRanges } = require('./utils/updateFacebookIPs');
const cron = require('node-cron');
const multer = require('multer');
const upload = multer({ 
  dest: path.join(__dirname, '..', '..', 'images'),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error('Apenas imagens: JPG, PNG, WebP, GIF'));
  }
});

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS_HASH = process.env.ADMIN_PASS_HASH || '$2a$10$X7H5K9vL2mN8pQ3rT6wY7u'; // default: 'changeme123'

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('trust proxy', true);

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
app.use(compression());
app.use(morgan('combined'));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: process.env.SESSION_SECRET || 'meta-cloaker-secret-change-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 24 * 60 * 60 * 1000 }
}));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 500,
  message: { error: 'Too many requests, try again later' },
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api/', limiter);

const requireAuth = (req, res, next) => {
  if (req.session.authenticated) return next();
  res.redirect('/login');
};

function detectReviewer(req) {
  const result = isFacebookReviewer(req);
  req.isReviewer = result.isReviewer;
  req.detectionDetails = result.details;
  return result.isReviewer;
}

app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/i/:campaignId', (req, res) => {
  const { campaignId } = req.params;
  const config = getImageConfig(campaignId);

  if (!config) {
    return res.status(404).send('Campaign not found');
  }

  detectReviewer(req);

  const imagePath = req.isReviewer ? config.compliantImage : config.realImage;
  const imageName = req.isReviewer ? 'compliant' : 'real';

  console.log(`[${new Date().toISOString()}] Campaign: ${campaignId} | IP: ${req.ip} | Reviewer: ${req.isReviewer} | Serving: ${imageName} | UA: ${req.get('User-Agent')?.substring(0, 100)}`);

  if (!imagePath) {
    return res.status(404).send(`${imageName} image not configured`);
  }

  const fullPath = path.join(__dirname, '..', 'images', imagePath);
  res.sendFile(fullPath, { headers: { 'Cache-Control': 'public, max-age=31536000, immutable' } }, (err) => {
    if (err) {
      console.error('Image send error:', err);
      res.status(404).send('Image not found');
    }
  });
});

app.get('/pixel/:campaignId', (req, res) => {
  const { campaignId } = req.params;
  const config = getImageConfig(campaignId);

  if (!config) {
    return res.status(404).send('Campaign not found');
  }

  detectReviewer(req);

  const pixelId = req.isReviewer ? config.compliantPixelId : config.realPixelId;

  res.set('Content-Type', 'image/gif');
  res.set('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');

  const gifBuffer = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  res.send(gifBuffer);
});

// Preview route for admin panel (no cloaking)
app.get('/i/preview/:filename', requireAuth, (req, res) => {
  const filename = req.params.filename;
  const fullPath = path.join(__dirname, '..', '..', 'images', filename);
  if (fs.existsSync(fullPath)) {
    res.sendFile(fullPath, { headers: { 'Cache-Control': 'public, max-age=3600' } });
  } else {
    res.status(404).send('Not found');
  }
});

app.get('/login', (req, res) => {
  if (req.session.authenticated) return res.redirect('/admin');
  res.render('login', { error: null });
});

const bcrypt = require('bcryptjs');
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (username === ADMIN_USER && await bcrypt.compare(password, ADMIN_PASS_HASH)) {
    req.session.authenticated = true;
    return res.redirect('/admin');
  }
  res.render('login', { error: 'Invalid credentials' });
});

app.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/login');
});

app.get('/admin', requireAuth, (req, res) => {
  const configs = getAllConfigs();
  res.render('admin', { configs, campaignId: null, config: null });
});

app.get('/admin/new', requireAuth, (req, res) => {
  res.render('admin', { configs: getAllConfigs(), campaignId: 'new', config: null });
});

app.get('/admin/edit/:campaignId', requireAuth, (req, res) => {
  const config = getImageConfig(req.params.campaignId);
  if (!config) return res.redirect('/admin');
  res.render('admin', { configs: getAllConfigs(), campaignId: req.params.campaignId, config });
});

app.post('/admin/save', requireAuth, async (req, res) => {
  const { campaignId, name, compliantImage, realImage, compliantPixelId, realPixelId, active } = req.body;
  const id = campaignId || `camp_${Date.now()}`;

  setImageConfig(id, {
    name: name || id,
    compliantImage: compliantImage || '',
    realImage: realImage || '',
    compliantPixelId: compliantPixelId || '',
    realPixelId: realPixelId || '',
    active: active === 'on',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  });

  res.redirect('/admin');
});

app.post('/admin/delete/:campaignId', requireAuth, (req, res) => {
  const fs = require('fs');
  const configPath = path.join(__dirname, '..', 'data', 'campaigns', `${req.params.campaignId}.json`);
  if (fs.existsSync(configPath)) fs.unlinkSync(configPath);
  res.redirect('/admin');
});

app.post('/admin/test-detection', requireAuth, (req, res) => {
  const testReq = {
    ip: req.body.testIp || req.ip,
    headers: {
      'user-agent': req.body.testUa || req.get('User-Agent'),
      'via': req.body.testVia || '',
      'x-forwarded-for': req.body.testXff || '',
      'accept': req.body.testAccept || '*/*',
      'accept-language': req.body.testAcceptLang || 'en-US,en;q=0.9'
    },
    get: (name) => testReq.headers[name.toLowerCase()]
  };
  const result = isFacebookReviewer(testReq);
  res.json(result);
});

// Upload de imagens
app.post('/admin/upload', requireAuth, upload.single('image'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Nenhum arquivo enviado' });
  }
  res.json({ 
    success: true, 
    filename: req.file.filename,
    originalName: req.file.originalname,
    size: req.file.size,
    mimetype: req.file.mimetype
  });
});

app.post('/admin/upload-multiple', requireAuth, upload.array('images', 2), (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).json({ error: 'Nenhum arquivo enviado' });
  }
  const files = req.files.map(f => ({
    filename: f.filename,
    originalName: f.originalname,
    size: f.size,
    mimetype: f.mimetype
  }));
  res.json({ success: true, files });
});

cron.schedule('0 3 * * *', async () => {
  console.log('[CRON] Updating Facebook IP ranges...');
  try {
    await updateFacebookIPRanges();
    console.log('[CRON] Facebook IP ranges updated successfully');
  } catch (err) {
    console.error('[CRON] Failed to update Facebook IPs:', err.message);
  }
});

app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).send('Internal server error');
});

app.listen(PORT, () => {
  console.log(`[A] Meta Image Cloaker running on port ${PORT}`);
  console.log(`[A] Admin panel: http://localhost:${PORT}/admin`);
  console.log(`[A] Image endpoint: http://localhost:${PORT}/i/:campaignId`);
  console.log(`[A] Pixel endpoint: http://localhost:${PORT}/pixel/:campaignId`);
});

module.exports = app;