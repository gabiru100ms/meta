const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', '..', 'data', 'campaigns');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function getImageConfig(campaignId) {
  ensureDataDir();
  const filePath = path.join(DATA_DIR, `${campaignId}.json`);
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (err) {
    console.error(`[CONFIG] Failed to read ${campaignId}:`, err.message);
    return null;
  }
}

function setImageConfig(campaignId, config) {
  ensureDataDir();
  const filePath = path.join(DATA_DIR, `${campaignId}.json`);
  const existing = getImageConfig(campaignId);
  const data = {
    ...existing,
    ...config,
    campaignId,
    updatedAt: new Date().toISOString()
  };
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  return data;
}

function getAllConfigs() {
  ensureDataDir();
  const files = fs.readdirSync(DATA_DIR).filter(f => f.endsWith('.json'));
  return files.map(f => {
    try {
      return JSON.parse(fs.readFileSync(path.join(DATA_DIR, f), 'utf8'));
    } catch {
      return null;
    }
  }).filter(Boolean).sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt));
}

function deleteConfig(campaignId) {
  const filePath = path.join(DATA_DIR, `${campaignId}.json`);
  if (fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
    return true;
  }
  return false;
}

module.exports = { getImageConfig, setImageConfig, getAllConfigs, deleteConfig };