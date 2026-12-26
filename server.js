// 1SF hardened public server — Node.js 20+
// Password-only login (LOGIN_PASS). No username.
// Visitor statistics persisted to /tmp/1sf-stats.json.

'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const { URL } = require('url');
const { Readable, Transform } = require('stream');
const { pipeline } = require('stream/promises');

const HOST = '0.0.0.0';
const PORT = Number(process.env.PORT || 8787);
const PASSWORD = process.env.LOGIN_PASS || '';
const INDEX = path.join(__dirname, 'index.html');
const STATS_FILE = '/tmp/1sf-stats.json';

if (PASSWORD.length < 12 || PASSWORD.length > 200) {
  console.error('Set LOGIN_PASS (12-200 characters).');
  process.exit(1);
}

// ---------- Stats persistence ----------
let stats = { total: 0, today: 0, day: '', online: new Map() };

function todayKey() {
  const d = new Date();
  return d.toISOString().slice(0, 10);
}

function loadStats() {
  try {
    if (fs.existsSync(STATS_FILE)) {
      const raw = JSON.parse(fs.readFileSync(STATS_FILE, 'utf8'));
      stats.total = raw.total || 0;
      stats.day = raw.day || todayKey();
      stats.today = raw.day === todayKey() ? (raw.today || 0) : 0;
      if (raw.day !== todayKey()) stats.day = todayKey();
    } else {
      stats.day = todayKey();
    }
  } catch {
    stats.day = todayKey();
  }
}

function saveStats() {
  try {
    fs.writeFileSync(
      STATS_FILE,
      JSON.stringify({ total: stats.total, today: stats.today, day: stats.day })
    );
  } catch {}
}

function recordVisit(ip) {
  const key = todayKey();
  if (stats.day !== key) {
    stats.day = key;
    stats.today = 0;
  }
  stats.total++;
  stats.today++;
  stats.online.set(ip, Date.now());
  saveStats();
}

function onlineCount() {
  const cutoff = Date.now() - 60 * 1000; // last 60 seconds
  for (const [ip, t] of stats.online) {
    if (t < cutoff) stats.online.delete(ip);
  }
  return stats.online.size;
}

loadStats();
setInterval(saveStats, 30 * 1000);

// ---------- Security helpers ----------
const sessions = new Map();
const loginAttempts = new Map();
const proxyUsage = new Map();
const globalLogins = new Map();
const activeByIP = new Map();
const MAX_ACTIVE_PER_IP = 2;
const MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024;
const MAX_URL_LENGTH = 2048;
const WINDOW_MS = 10 * 60 * 1000;
const LOGIN_LIMIT = 8;
const PROXY_LIMIT = 30;

function clientIP(req) {
  // Behind Render's proxy the socket address is the proxy, not the visitor.
  const forwarded = req.headers['cf-connecting-ip'] ||
    String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return String(forwarded || req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}

function hitLimit(store, key, limit, windowMs) {
  const now = Date.now();
  let item = store.get(key);
  if (!item || now - item.start >= windowMs) item = { start: now, count: 0 };
  item.count++;
  store.set(key, item);
  if (store.size > 5000) {
    for (const [k, v] of store) if (now - v.start > windowMs * 2) store.delete(k);
  }
  return item.count <= limit;
}

function reply(res, status, body, type = 'text/plain; charset=utf-8', extra = {}) {
  const headers = {
    'Content-Type': type,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store',
    ...extra
  };
  if (process.env.NODE_ENV === 'production') {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  res.writeHead(status, headers);
  res.end(body);
}

function parseCookies(req) {
  const result = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { result[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
      catch {}
    }
  }
  return result;
}

function getSession(req) {
  const id = parseCookies(req).sid;
  const session = id && sessions.get(id);
  if (!session) return null;
  if (session.expires < Date.now()) { sessions.delete(id); return null; }
  return { id, ...session };
}

function requireSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return u.host === req.headers.host &&
      (u.protocol === 'https:' || u.hostname === 'localhost' || u.hostname === '127.0.0.1');
  } catch { return false; }
}

function readBody(req, max = 2048) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > max) { reject(new Error('Request too large')); req.destroy(); }
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function isPublicIP(address) {
  const version = net.isIP(address);
  if (version === 4) {
    const n = address.split('.').map(Number);
    const [a, b] = n;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return false;
    if (a === 203 && b === 0 && n[2] === 113) return false;
    return true;
  }
  if (version === 6) {
    const x = address.toLowerCase();
    if (x.startsWith('::ffff:') || x === '::' || x === '::1') return false;
    const first = parseInt(x.split(':')[0] || '0', 16);
    return first >= 0x2000 && first <= 0x3fff;
  }
  return false;
}

async function validatePublicUrl(raw) {
  if (typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) throw new Error('Invalid URL');
  const u = new URL(raw);
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password)
    throw new Error('শুধু HTTP/HTTPS লিংক দিন।');
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.localhost'))
    throw new Error('Private host blocked');
  if (net.isIP(host)) {
    if (!isPublicIP(host)) throw new Error('Private network blocked');
  } else {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (!records.length || records.some(r => !isPublicIP(r.address)))
      throw new Error('Private network blocked');
  }
  return u;
}

async function proxyDownload(req, res, raw) {
  const ip = clientIP(req);
  if (!hitLimit(proxyUsage, ip, PROXY_LIMIT, WINDOW_MS))
    return reply(res, 429, 'অনেক বেশি অনুরোধ। কিছুক্ষণ পরে চেষ্টা করুন।');
  const active = activeByIP.get(ip) || 0;
  if (active >= MAX_ACTIVE_PER_IP)
    return reply(res, 429, 'একসঙ্গে সর্বোচ্চ ২টি ডাউনলোড চালানো যাবে।');
  activeByIP.set(ip, active + 1);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 120000);
  try {
    let safe = await validatePublicUrl(raw);
    let upstream = await fetch(safe, {
      redirect: 'manual', signal: controller.signal,
      headers: { 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*' }
    });
    for (let hop = 0; hop < 5 && [301, 302, 303, 307, 308].includes(upstream.status); hop++) {
      const location = upstream.headers.get('location');
      if (!location) return reply(res, 502, 'Redirect location missing');
      safe = await validatePublicUrl(new URL(location, safe).href);
      upstream = await fetch(safe, {
        redirect: 'manual', signal: controller.signal,
        headers: { 'User-Agent': 'Mozilla/5.0', 'Accept': '*/*' }
      });
    }
    if (!upstream.body) return reply(res, upstream.status, '');
    const declared = Number(upstream.headers.get('content-length') || 0);
    if (declared > MAX_DOWNLOAD_BYTES) {
      await upstream.body.cancel();
      return reply(res, 413, 'ফাইলের সীমা ১০০ MB।');
    }
    res.writeHead(upstream.status, {
      'Content-Type': upstream.headers.get('content-type') || 'application/octet-stream',
      'Content-Disposition': 'attachment',
      'Content-Security-Policy': 'sandbox',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer'
    });
    let total = 0;
    const limiter = new Transform({
      transform(chunk, enc, cb) {
        total += chunk.length;
        if (total > MAX_DOWNLOAD_BYTES) return cb(new Error('Download limit exceeded'));
        cb(null, chunk);
      }
    });
    await pipeline(Readable.fromWeb(upstream.body), limiter, res);
  } catch (err) {
    if (!res.headersSent) reply(res, 502, 'ডাউনলোড অনুরোধটি সম্পন্ন করা যায়নি।');
    else res.destroy();
  } finally {
    clearTimeout(timeout);
    const n = (activeByIP.get(ip) || 1) - 1;
    if (n <= 0) activeByIP.delete(ip); else activeByIP.set(ip, n);
  }
}

// ---------- Server ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://service.local');
    const ip = clientIP(req);

    if (req.method === 'GET' && url.pathname === '/') {
      recordVisit(ip);
      return reply(res, 200, fs.readFileSync(INDEX), 'text/html; charset=utf-8');
    }

    if (req.method === 'GET' && url.pathname === '/stats') {
      return reply(res, 200, JSON.stringify({
        total: stats.total,
        today: stats.today,
        online: onlineCount()
      }), 'application/json');
    }

    if (req.method === 'GET' && url.pathname === '/session') {
      const ok = !!getSession(req);
      return reply(res, ok ? 200 : 401, JSON.stringify({ ok }), 'application/json');
    }

    if (req.method === 'POST' && url.pathname === '/login') {
      if (!requireSameOrigin(req))
        return reply(res, 403, JSON.stringify({ ok: false, message: 'অনুমোদিত অনুরোধ নয়।' }), 'application/json');
      if (!hitLimit(loginAttempts, ip, LOGIN_LIMIT, WINDOW_MS) ||
          !hitLimit(globalLogins, 'all', 100, WINDOW_MS))
        return reply(res, 429, JSON.stringify({ ok: false, message: 'অনেকবার চেষ্টা হয়েছে। ১০ মিনিট পরে চেষ্টা করুন।' }), 'application/json');

      let body;
      try { body = JSON.parse(await readBody(req)); }
      catch { return reply(res, 400, JSON.stringify({ ok: false, message: 'ভুল অনুরোধ।' }), 'application/json'); }

      if (body.password !== PASSWORD)
        return reply(res, 401, JSON.stringify({ ok: false, message: 'পাসওয়ার্ড ভুল।' }), 'application/json');

      loginAttempts.delete(ip);
      const sid = crypto.randomBytes(32).toString('hex');
      sessions.set(sid, { created: Date.now(), expires: Date.now() + 12 * 60 * 60 * 1000 });
      if (sessions.size > 5000) {
        for (const [key, value] of sessions) if (value.expires < Date.now()) sessions.delete(key);
      }
      const isHttps = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted;
      const secure = isHttps ? '; Secure' : '';
      return reply(res, 200, JSON.stringify({ ok: true }), 'application/json', {
        'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secure}`
      });
    }

    if (req.method === 'GET' && url.pathname === '/proxy') {
      if (!getSession(req)) return reply(res, 401, 'Login required');
      if (!requireSameOrigin(req)) return reply(res, 403, 'Forbidden');
      const target = url.searchParams.get('url');
      if (!target) return reply(res, 400, 'URL missing');
      return await proxyDownload(req, res, target);
    }

    return reply(res, 404, 'Not found');
  } catch {
    if (!res.headersSent) reply(res, 500, 'Server error');
    else res.destroy();
  }
});

server.maxRequestsPerSocket = 100;
server.requestTimeout = 30000;
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;
server.listen(PORT, HOST, () => console.log(`1SF secure service listening on ${PORT}`));