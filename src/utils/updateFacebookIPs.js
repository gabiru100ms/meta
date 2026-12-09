const fs = require('fs');
const path = require('path');
const axios = require('axios');

const IP_RANGES_FILE = path.join(__dirname, '..', '..', 'data', 'facebook_ips.json');
const WHOIS_SOURCES = [
  'https://www.facebook.com/facebook-ip-ranges.txt',
  'https://developers.facebook.com/docs/messenger-platform/reference/webhook-events#ip-ranges',
  'https://radar.cloudflare.com/api/asn/32934/prefixes'
];

const FALLBACK_RANGES = {
  ipv4: [
    '31.13.24.0/21', '31.13.64.0/18', '45.64.40.0/22', '66.220.144.0/20',
    '69.63.176.0/20', '69.171.224.0/19', '74.119.76.0/22', '103.4.96.0/22',
    '129.134.0.0/16', '157.240.0.0/16', '173.252.64.0/18', '179.60.192.0/22',
    '185.60.216.0/22', '185.89.216.0/22', '199.16.152.0/21', '204.15.20.0/22',
    '204.15.20.0/22', '179.60.192.0/22', '185.60.216.0/22'
  ],
  ipv6: [
    '2a03:2880::/32', '2a03:2880:ffff::/48', '2a03:2880:ffff:ffff::/64'
  ]
};

async function fetchFromWhois() {
  try {
    const response = await axios.get('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS32934', {
      timeout: 10000,
      headers: { 'Accept': 'application/json' }
    });
    if (response.data?.data?.prefixes) {
      return response.data.data.prefixes
        .filter(p => p.prefix.includes('.') || p.prefix.includes(':'))
        .map(p => p.prefix);
    }
  } catch (err) {
    console.warn('[IP-UPDATE] RIPE fetch failed:', err.message);
  }
  return [];
}

async function fetchFromCloudflare() {
  try {
    const response = await axios.get('https://radar.cloudflare.com/api/asn/32934/prefixes', {
      timeout: 10000,
      headers: { 'Accept': 'application/json' }
    });
    if (response.data?.result?.prefixes) {
      return response.data.result.prefixes
        .filter(p => p.prefix.includes('.') || p.prefix.includes(':'))
        .map(p => p.prefix);
    }
  } catch (err) {
    console.warn('[IP-UPDATE] Cloudflare fetch failed:', err.message);
  }
  return [];
}

async function fetchFromFacebook() {
  try {
    const response = await axios.get('https://www.facebook.com/facebook-ip-ranges.txt', {
      timeout: 10000,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; MetaCloaker/1.0)' }
    });
    const lines = response.data.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    return lines;
  } catch (err) {
    console.warn('[IP-UPDATE] Facebook direct fetch failed:', err.message);
  }
  return [];
}

function deduplicateRanges(ranges) {
  const seen = new Set();
  return ranges.filter(r => {
    if (seen.has(r)) return false;
    seen.add(r);
    return true;
  });
}

function separateIPv4IPv6(ranges) {
  const ipv4 = [];
  const ipv6 = [];
  for (const range of ranges) {
    if (range.includes(':')) ipv6.push(range);
    else ipv4.push(range);
  }
  return { ipv4, ipv6 };
}

async function updateFacebookIPRanges() {
  console.log('[IP-UPDATE] Starting Facebook IP range update...');

  const allRanges = new Set([...FALLBACK_RANGES.ipv4, ...FALLBACK_RANGES.ipv6]);

  const [whoisRanges, cfRanges, fbRanges] = await Promise.all([
    fetchFromWhois(),
    fetchFromCloudflare(),
    fetchFromFacebook()
  ]);

  whoisRanges.forEach(r => allRanges.add(r));
  cfRanges.forEach(r => allRanges.add(r));
  fbRanges.forEach(r => allRanges.add(r));

  const { ipv4, ipv6 } = separateIPv6IPv4(Array.from(allRanges));
  const deduped = { ipv4: deduplicateRanges(ipv4), ipv6: deduplicateRanges(ipv6) };

  const dataDir = path.dirname(IP_RANGES_FILE);
  if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

  const output = {
    updatedAt: new Date().toISOString(),
    source: 'ripe+cloudflare+facebook+fallback',
    ipv4: deduped.ipv4.sort(),
    ipv6: deduped.ipv6.sort(),
    count: { ipv4: deduped.ipv4.length, ipv6: deduped.ipv6.length }
  };

  fs.writeFileSync(IP_RANGES_FILE, JSON.stringify(output, null, 2));

  console.log(`[IP-UPDATE] Complete: ${deduped.ipv4.length} IPv4, ${deduped.ipv6.length} IPv6 ranges saved`);
  return output;
}

function separateIPv6IPv4(ranges) {
  const ipv4 = [];
  const ipv6 = [];
  for (const range of ranges) {
    if (range.includes(':')) ipv6.push(range);
    else ipv4.push(range);
  }
  return { ipv4, ipv6 };
}

if (require.main === module) {
  updateFacebookIPRanges()
    .then(() => process.exit(0))
    .catch(err => {
      console.error('[IP-UPDATE] Fatal error:', err);
      process.exit(1);
    });
}

module.exports = { updateFacebookIPRanges };