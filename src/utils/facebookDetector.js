const fs = require('fs');
const path = require('path');
const UAParser = require('ua-parser-js');

const IP_RANGES_FILE = path.join(__dirname, '..', '..', 'data', 'facebook_ips.json');
const FACEBOOK_ASN = 'AS32934';

let facebookIPRanges = [];
let facebookIPv6Ranges = [];

function loadIPRanges() {
  try {
    if (fs.existsSync(IP_RANGES_FILE)) {
      const data = JSON.parse(fs.readFileSync(IP_RANGES_FILE, 'utf8'));
      facebookIPRanges = data.ipv4 || [];
      facebookIPv6Ranges = data.ipv6 || [];
      console.log(`[DETECTOR] Loaded ${facebookIPRanges.length} IPv4 ranges, ${facebookIPv6Ranges.length} IPv6 ranges`);
    } else {
      console.warn('[DETECTOR] No IP ranges file found, using defaults');
      loadDefaultRanges();
    }
  } catch (err) {
    console.error('[DETECTOR] Failed to load IP ranges:', err.message);
    loadDefaultRanges();
  }
}

function loadDefaultRanges() {
  facebookIPRanges = [
    '31.13.24.0/21', '31.13.64.0/18', '45.64.40.0/22', '66.220.144.0/20',
    '69.63.176.0/20', '69.171.224.0/19', '74.119.76.0/22', '103.4.96.0/22',
    '129.134.0.0/16', '157.240.0.0/16', '173.252.64.0/18', '179.60.192.0/22',
    '185.60.216.0/22', '185.89.216.0/22', '199.16.152.0/21', '204.15.20.0/22'
  ];
  facebookIPv6Ranges = [
    '2a03:2880::/32', '2a03:2880:ffff::/48'
  ];
}

function ipToLong(ip) {
  if (ip.includes(':')) return null;
  const parts = ip.split('.').map(Number);
  return (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function cidrToRange(cidr) {
  const [ip, bits] = cidr.split('/');
  const mask = ~((1 << (32 - parseInt(bits))) - 1);
  const start = ipToLong(ip) & mask;
  const end = start + (~mask & 0xffffffff);
  return { start, end };
}

function isIPInRanges(ip, ranges) {
  const ipLong = ipToLong(ip);
  if (ipLong === null) return false;
  return ranges.some(range => ipLong >= range.start && ipLong <= range.end);
}

const REVIEWER_UA_PATTERNS = [
  /facebookexternalhit/i,
  /facebookcatalog/i,
  /facebot/i,
  /facebook/i,
  /instagram/i,
  /meta\.com/i,
  /whatsapp/i,
  /messenger/i,
  /adsbot/i,
  /mediapartners/i,
  /crawler/i,
  /bot/i,
  /spider/i,
  /headless/i,
  /phantom/i,
  /puppeteer/i,
  /playwright/i,
  /selenium/i,
  /webdriver/i,
  /chrome-lighthouse/i,
  /googlebot/i,
  /bingbot/i,
  /slurp/i,
  /duckduckbot/i,
  /baiduspider/i,
  /yandexbot/i,
  /sogou/i,
  /exabot/i,
  /ia_archiver/i
];

const REVIEWER_HEADER_PATTERNS = {
  via: /facebook|fbcdn|instagram|meta/i,
  'x-forwarded-for': /^31\.13\.|^66\.220\.|^69\.63\.|^69\.171\.|^157\.240\.|^173\.252\.|^179\.60\.|^185\.60\.|^185\.89\.|^199\.16\.|^204\.15\./,
  'x-forwarded-proto': /https/,
  'cf-connecting-ip': /^31\.13\.|^66\.220\.|^69\.63\.|^69\.171\.|^157\.240\.|^173\.252\.|^179\.60\.|^185\.60\.|^185\.89\.|^199\.16\.|^204\.15\./,
  'true-client-ip': /^31\.13\.|^66\.220\.|^69\.63\.|^69\.171\.|^157\.240\.|^173\.252\.|^179\.60\.|^185\.60\.|^185\.89\.|^199\.16\.|^204\.15\./
};

const SUSPICIOUS_ACCEPT_HEADERS = [
  'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
  '*/*'
];

const SUSPICIOUS_ACCEPT_LANGUAGES = [
  'en-US,en;q=0.9',
  'en-US,en;q=0.5',
  'en;q=0.9',
  '*'
];

function checkUserAgent(ua) {
  if (!ua) return { match: false, reason: 'no-user-agent' };
  const parser = new UAParser(ua);
  const result = parser.getResult();

  for (const pattern of REVIEWER_UA_PATTERNS) {
    if (pattern.test(ua)) {
      return { match: true, reason: `ua-pattern:${pattern.source}`, ua: result };
    }
  }

  if (!result.browser.name || result.browser.name === 'Other') {
    return { match: true, reason: 'unknown-browser', ua: result };
  }

  if (result.device.type && (result.device.type === 'mobile' || result.device.type === 'tablet')) {
    if (!result.os.name) {
      return { match: true, reason: 'mobile-no-os', ua: result };
    }
  }

  return { match: false, reason: 'ua-clean', ua: result };
}

function checkHeaders(headers) {
  const details = [];
  for (const [header, pattern] of Object.entries(REVIEWER_HEADER_PATTERNS)) {
    const value = headers[header.toLowerCase()];
    if (value && pattern.test(value)) {
      details.push({ header, value, match: true });
    }
  }
  return details;
}

function checkAcceptHeaders(headers) {
  const accept = headers['accept'] || '';
  const acceptLang = headers['accept-language'] || '';

  let suspicious = 0;
  if (SUSPICIOUS_ACCEPT_HEADERS.some(h => accept.includes(h))) suspicious++;
  if (SUSPICIOUS_ACCEPT_LANGUAGES.some(l => acceptLang.includes(l))) suspicious++;

  return suspicious >= 2;
}

function checkIP(ip) {
  if (!ip) return { match: false, reason: 'no-ip' };
  const cleanIP = ip.split(',')[0].trim();
  const ipv4Match = isIPInRanges(cleanIP, facebookIPRanges.map(cidrToRange));
  const ipv6Match = cleanIP.includes(':') && facebookIPv6Ranges.some(range => cleanIP.startsWith(range.replace('/32', '').replace('/48', '')));
  return {
    match: ipv4Match || ipv6Match,
    reason: ipv4Match ? 'ipv4-range' : (ipv6Match ? 'ipv6-range' : 'ip-clean'),
    ip: cleanIP
  };
}

function isFacebookReviewer(req) {
  const ip = req.ip || req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown';
  const ua = req.headers['user-agent'] || '';
  const headers = req.headers || {};

  const ipCheck = checkIP(ip);
  const uaCheck = checkUserAgent(ua);
  const headerDetails = checkHeaders(headers);
  const acceptSuspicious = checkAcceptHeaders(headers);

  const isReviewer = ipCheck.match || uaCheck.match || headerDetails.length > 0 || acceptSuspicious;

  const details = {
    ip: ipCheck,
    userAgent: uaCheck,
    headers: headerDetails,
    acceptSuspicious,
    finalDecision: isReviewer ? 'REVIEWER' : 'USER',
    timestamp: new Date().toISOString()
  };

  return { isReviewer, details };
}

loadIPRanges();

module.exports = { isFacebookReviewer, loadIPRanges, facebookIPRanges, facebookIPv6Ranges };