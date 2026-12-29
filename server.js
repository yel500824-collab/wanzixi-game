#!/usr/bin/env node
/*
 * 晚自习 · 联机服务器（局域网 / 公网部署均可）
 * 无第三方依赖。只使用 Node 内置模块：
 *   node server.js            # 本地 http://127.0.0.1:8787
 *   PORT=8080 node server.js  # 云平台（Render/Railway/Fly 等注入 PORT）
 *
 * 功能：
 *   - 静态文件服务（白名单：只放行游戏资源，源码/测试/密钥不外泄）
 *   - 同桌联机：江迟（host）把状态推给同桌（helper）；同桌只能发 “望风 / 传纸条”
 *   - SSE 推送，普通 HTTP POST 上行
 *   - /healthz 健康检查、按 IP 限流、房间/同桌上限、gzip 压缩
 *
 * 可调环境变量：
 *   PORT                  监听端口（默认 8787；被占用时自动 +1 尝试）
 *   MAX_ROOMS             房间总数上限（默认 300）
 *   MAX_HELPERS_PER_ROOM  每房同桌上限（默认 8）
 *   RATE_CREATE_PER_MIN   每 IP 每分钟建房上限（默认 30）
 *   RATE_SEND_PER_MIN     每 IP 每分钟发送上限（默认 900，状态同步约 160/分钟/房主）
 *   RATE_STREAM_PER_MIN   每 IP 每分钟建连上限（默认 120）
 *   TRUST_PROXY=1         在反向代理后时信任 X-Forwarded-For 取真实 IP
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const zlib = require('zlib');

const ROOT = __dirname;
const BASE_PORT = Number(process.env.PORT || 8787);
const ROOM_TTL_MS = 1000 * 60 * 90;
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const MAX_ROOMS = Math.max(1, Number(process.env.MAX_ROOMS || 300));
const MAX_HELPERS = Math.max(1, Number(process.env.MAX_HELPERS_PER_ROOM || 8));
const RATE_LIMITS = {
  create: Math.max(1, Number(process.env.RATE_CREATE_PER_MIN || 30)),
  send: Math.max(1, Number(process.env.RATE_SEND_PER_MIN || 900)),
  stream: Math.max(1, Number(process.env.RATE_STREAM_PER_MIN || 120))
};
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const STARTED_AT = Date.now();

/** @type {Map<string, {code:string, created:number, active:number, state:any, host:any, helpers:Map<string, any>}>} */
const rooms = new Map();

function now() { return Date.now(); }
function makeCode() {
  for (let attempt = 0; attempt < 100; attempt++) {
    let s = '';
    const bytes = crypto.randomBytes(4);
    for (let i = 0; i < 4; i++) s += CODE_CHARS[bytes[i] % CODE_CHARS.length];
    if (!rooms.has(s)) return s;
  }
  return 'WX' + String(Math.floor(Math.random() * 9000) + 1000);
}
function getRoom(code) { return rooms.get(String(code || '').toUpperCase()); }
function touch(room) { if (room) room.active = now(); }
function pruneRooms() {
  for (const room of rooms.values()) {
    if (now() - room.active > ROOM_TTL_MS && !room.host && room.helpers.size === 0) rooms.delete(room.code);
  }
}

// ---------------------------------------------------------------------------
//  Rate limiting (fixed 1-minute window per IP + bucket)
// ---------------------------------------------------------------------------
const rateBuckets = new Map(); // key -> {windowStart, count}
function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xff) return xff;
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}
function rateLimited(req, bucket) {
  const limit = RATE_LIMITS[bucket];
  const key = bucket + '|' + clientIp(req);
  const t = now();
  let entry = rateBuckets.get(key);
  if (!entry || t - entry.windowStart >= 60000) {
    entry = { windowStart: t, count: 0 };
    rateBuckets.set(key, entry);
  }
  entry.count++;
  return entry.count > limit;
}
setInterval(() => {
  const t = now();
  for (const [key, entry] of rateBuckets) {
    if (t - entry.windowStart >= 120000) rateBuckets.delete(key);
  }
}, 60000).unref();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2'
};
// Only these paths are public. Everything else in the repo (server.js,
// package.json, _test/, tools/, android/ incl. keystore, README, …) is 404.
const STATIC_EXACT = new Set(['/index.html', '/favicon.ico']);
const STATIC_PREFIXES = ['/css/', '/js/', '/vendor/', '/screenshots/'];
const GZIP_EXTS = new Set(['.html', '.css', '.js', '.json', '.svg']);
const gzipCache = new Map(); // filePath -> {mtimeMs, size, buf}

function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*'
  });
  res.end(body);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > (limit || 1024 * 64)) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) { resolve({}); return; }
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch (e) { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}

function sseSend(client, obj) {
  if (!client || !client.res || client.res.writableEnded) return;
  try { client.res.write('data: ' + JSON.stringify(obj) + '\n\n'); } catch (e) {}
}
function broadcast(room, obj, exceptClient) {
  if (!room) return;
  if (room.host && room.host.client !== exceptClient) sseSend(room.host, obj);
  for (const h of room.helpers.values()) if (h.client !== exceptClient) sseSend(h, obj);
}
function presenceOf(room) {
  return {
    type: 'presence',
    hostOnline: !!(room && room.host),
    helpers: room ? Array.from(room.helpers.values()).map((h) => h.name || '同桌') : []
  };
}
function sendPresence(room) {
  if (!room) return;
  broadcast(room, presenceOf(room));
}
function removeClient(room, client, role) {
  if (!room) return;
  let changed = false;
  if (role === 'host' && room.host && room.host.client === client) { room.host = null; changed = true; }
  if (room.helpers.has(client)) { room.helpers.delete(client); changed = true; }
  if (changed) { touch(room); sendPresence(room); }
}

function networkUrls(port) {
  const lan = [];
  const ifs = os.networkInterfaces();
  for (const name of Object.keys(ifs)) {
    for (const addr of ifs[name] || []) {
      if (addr.family === 'IPv4' && !addr.internal) lan.push('http://' + addr.address + ':' + port);
    }
  }
  return { local: 'http://127.0.0.1:' + port, lan: Array.from(new Set(lan)) };
}

// ---------------------------------------------------------------------------
//  API
// ---------------------------------------------------------------------------
async function handleApi(req, res, url) {
  const p = url.pathname;
  if (req.method === 'GET' && p === '/api/info') {
    const port = server.address().port;
    const u = networkUrls(port);
    return json(res, 200, { ok: true, port, local: u.local, lan: u.lan });
  }
  if (req.method === 'POST' && p === '/api/room/create') {
    if (rateLimited(req, 'create')) return json(res, 429, { ok: false, error: 'too many rooms, slow down' });
    // read optional body but don't require it
    await readBody(req, 4096).catch(() => ({}));
    pruneRooms();
    if (rooms.size >= MAX_ROOMS) return json(res, 503, { ok: false, error: 'server full, try again later' });
    const code = makeCode();
    const room = { code, created: now(), active: now(), state: null, host: null, helpers: new Map() };
    rooms.set(code, room);
    return json(res, 200, { ok: true, code });
  }
  const rm = p.match(/^\/api\/room\/([A-Za-z0-9]{3,8})$/);
  if (req.method === 'GET' && rm) {
    const room = getRoom(rm[1]);
    if (!room) return json(res, 404, { ok: false, error: 'room not found' });
    return json(res, 200, { ok: true, code: room.code, hostOnline: !!room.host, helpers: room.helpers.size });
  }
  if (req.method === 'GET' && p === '/api/stream') {
    if (rateLimited(req, 'stream')) return json(res, 429, { ok: false, error: 'too many connections, slow down' });
    const code = (url.searchParams.get('room') || '').toUpperCase();
    const client = (url.searchParams.get('client') || '').slice(0, 64) || ('c' + Math.random().toString(36).slice(2));
    const role = url.searchParams.get('role') === 'host' ? 'host' : 'helper';
    const name = (url.searchParams.get('name') || '同桌').slice(0, 16);
    const room = getRoom(code);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*'
    });
    // Tell EventSource how long to wait before its own retry (our client
    // also reconnects itself with backoff; this covers plain EventSource).
    res.write('retry: 3000\n\n');
    if (!room) {
      res.write('data: ' + JSON.stringify({ type: 'error', error: 'ROOM_NOT_FOUND', message: '房间不存在，或者晚自习已经结束了。' }) + '\n\n');
      res.end();
      return;
    }
    if (role === 'helper' && !room.helpers.has(client) && room.helpers.size >= MAX_HELPERS) {
      res.write('data: ' + JSON.stringify({ type: 'error', error: 'ROOM_FULL', message: '这个房间的同桌已经坐满了。' }) + '\n\n');
      res.end();
      return;
    }
    if (req.socket) { req.socket.setTimeout(0); req.socket.setNoDelay(true); }
    const clientObj = { client, role, name, res, joined: now() };
    if (role === 'host') {
      if (room.host && room.host.client !== client) {
        try { sseSend(room.host, { type: 'replaced', message: '另一个江迟的窗口接管了房间。' }); } catch (e) {}
        try { room.host.res.end(); } catch (e) {}
      }
      room.host = clientObj;
    } else {
      const prev = room.helpers.get(client);
      if (prev && prev.res !== res) { try { prev.res.end(); } catch (e) {} }
      room.helpers.set(client, clientObj);
    }
    touch(room);
    // initial payload
    res.write('data: ' + JSON.stringify({
      type: 'welcome', role, room: room.code, client, name: role === 'helper' ? name : '江迟',
      state: role === 'helper' ? room.state : null,
      presence: presenceOf(room)
    }) + '\n\n');
    sendPresence(room);
    const onClose = () => { removeClient(room, client, role); };
    req.on('close', onClose);
    req.on('error', onClose);
    res.on('error', () => {});
    return;
  }
  if (req.method === 'POST' && p === '/api/send') {
    if (rateLimited(req, 'send')) return json(res, 429, { ok: false, error: 'too many messages, slow down' });
    let body;
    try { body = await readBody(req, 200 * 1024); } catch (e) { return json(res, 400, { ok: false, error: 'bad request' }); }
    if (!body || typeof body !== 'object') return json(res, 400, { ok: false, error: 'bad request' });
    const room = getRoom(body.room);
    if (!room) return json(res, 404, { ok: false, error: 'room not found' });
    touch(room);
    if (body.type === 'state') {
      if (!room.host || room.host.client !== body.client) return json(res, 403, { ok: false, error: 'host only' });
      if (!body.payload || typeof body.payload !== 'object' || Array.isArray(body.payload)) {
        return json(res, 400, { ok: false, error: 'state payload must be an object' });
      }
      room.state = body.payload;
      for (const h of room.helpers.values()) sseSend(h, { type: 'state', payload: body.payload });
      return json(res, 200, { ok: true });
    }
    if (body.type === 'helper-action') {
      const helper = room.helpers.get(body.client);
      if (!helper) return json(res, 403, { ok: false, error: 'helper only' });
      const raw = (body.payload && typeof body.payload === 'object') ? body.payload : {};
      if (raw.kind !== 'note' && raw.kind !== 'guard') {
        return json(res, 400, { ok: false, error: 'unknown helper action' });
      }
      // Whitelist fields only; never forward arbitrary client-supplied data.
      const payload = { kind: raw.kind, name: helper.name || '同桌', client: helper.client };
      if (raw.kind === 'note') payload.text = String(raw.text || '').slice(0, 80);
      if (room.host) sseSend(room.host, { type: 'helper-action', payload });
      // keep other helpers in sync for the notes panel (optional)
      for (const h of room.helpers.values()) if (h.client !== helper.client) sseSend(h, { type: 'helper-action', payload });
      return json(res, 200, { ok: true });
    }
    if (body.type === 'ping') return json(res, 200, { ok: true, ts: now() });
    return json(res, 400, { ok: false, error: 'unknown type' });
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
    return res.end();
  }
  return json(res, 404, { ok: false, error: 'unknown api' });
}

// ---------------------------------------------------------------------------
//  Static (allowlist only)
// ---------------------------------------------------------------------------
function isPublicPath(pathname) {
  if (STATIC_EXACT.has(pathname)) return true;
  if (pathname.includes('..') || pathname.includes('\\') || pathname.split('/').some((s) => s.startsWith('.'))) return false;
  return STATIC_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

function serveStatic(req, res, url) {
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); } catch (e) { res.writeHead(400); return res.end('bad path'); }
  if (pathname === '/') pathname = '/index.html';
  if (!isPublicPath(pathname)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    return res.end('404 · 这里没有你要找的试卷。');
  }
  // Resolve, then ensure still inside ROOT
  const filePath = path.resolve(ROOT, '.' + pathname);
  if (!(filePath === ROOT || filePath.startsWith(ROOT + path.sep))) { res.writeHead(403); return res.end('forbidden'); }
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('404 · 这里没有你要找的试卷。');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const type = MIME[ext] || 'application/octet-stream';
    const etag = '"' + st.size.toString(16) + '-' + Math.floor(st.mtimeMs).toString(16) + '"';
    if (req.headers['if-none-match'] === etag) { res.writeHead(304, { 'ETag': etag }); res.end(); return; }
    const headers = {
      'Content-Type': type,
      'Cache-Control': ext === '.html' ? 'no-store' : 'no-cache',
      'ETag': etag,
      'X-Content-Type-Options': 'nosniff',
      'Vary': 'Accept-Encoding'
    };
    const wantsGzip = /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));
    if (wantsGzip && GZIP_EXTS.has(ext) && st.size >= 512 && req.method !== 'HEAD') {
      const cached = gzipCache.get(filePath);
      const sendGzip = (buf) => {
        headers['Content-Encoding'] = 'gzip';
        headers['Content-Length'] = buf.length;
        res.writeHead(200, headers);
        res.end(buf);
      };
      if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) return sendGzip(cached.buf);
      fs.readFile(filePath, (readErr, data) => {
        if (readErr) { res.writeHead(500); return res.end('read error'); }
        zlib.gzip(data, { level: 6 }, (gzErr, buf) => {
          if (gzErr) { // fall back to identity
            headers['Content-Length'] = data.length;
            res.writeHead(200, headers);
            return res.end(data);
          }
          gzipCache.set(filePath, { mtimeMs: st.mtimeMs, size: st.size, buf });
          sendGzip(buf);
        });
      });
      return;
    }
    headers['Content-Length'] = st.size;
    res.writeHead(200, headers);
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).pipe(res);
  });
}

// ---------------------------------------------------------------------------
//  HTTP server
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (e) { res.writeHead(400); return res.end('bad url'); }
  if (url.pathname === '/healthz') {
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end('method not allowed'); }
    return json(res, 200, { ok: true, rooms: rooms.size, uptimeSec: Math.floor((now() - STARTED_AT) / 1000) });
  }
  if (url.pathname.startsWith('/api/')) {
    handleApi(req, res, url).catch((err) => {
      if (!res.headersSent) json(res, 500, { ok: false, error: err.message || 'server error' });
      else { try { res.end(); } catch (e) {} }
    });
    return;
  }
  if (process.env.LOG_REQUESTS) console.log(new Date().toISOString().slice(11, 19), req.method, url.pathname);
  if (url.pathname === '/favicon.ico') { res.writeHead(204); return res.end(); }
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end('method not allowed'); }
  serveStatic(req, res, url);
});

// SSE heartbeat (comment line keeps proxies from idling the connection out;
// the data ping is what the client's watchdog can actually observe) + cleanup
setInterval(() => {
  for (const room of rooms.values()) {
    const clients = [];
    if (room.host) clients.push(room.host);
    for (const h of room.helpers.values()) clients.push(h);
    for (const c of clients) {
      if (c.res && !c.res.writableEnded) { try { c.res.write(': heartbeat\n\n'); } catch (e) {} }
    }
    broadcast(room, { type: 'ping', ts: now() });
  }
  pruneRooms();
}, 15000).unref();

function listen(port, attemptsLeft) {
  const onError = (err) => {
    if (err && err.code === 'EADDRINUSE' && attemptsLeft > 0) {
      server.removeListener('error', onError);
      listen(port + 1, attemptsLeft - 1);
    } else {
      console.error('服务器启动失败：' + (err && err.message));
      process.exitCode = 1;
    }
  };
  server.once('error', onError);
  server.listen(port, '0.0.0.0', () => {
    server.removeListener('error', onError);
    const actual = server.address().port;
    const urls = networkUrls(actual);
    console.log('');
    console.log('  ┌──────────────────────────────────────────────┐');
    console.log('  │             晚 自 习 · 六 月 六 日            │');
    console.log('  └──────────────────────────────────────────────┘');
    console.log('  游戏入口（本机）： ' + urls.local);
    for (const u of urls.lan) console.log('  同一 Wi-Fi 下访问： ' + u);
    console.log('');
    console.log('  单人游玩：直接打开上面的地址，点「开始晚自习」。');
    console.log('  同桌联机：点「同桌联机」→「我是江迟」创建房间，把入口链接发给同学。');
    console.log('  同桌视角：用浏览器打开入口链接（或「我是同桌」输入房间码）。');
    console.log('');
    console.log('  按 Ctrl + C 结束服务器。');
    console.log('');
  });
}
listen(BASE_PORT, 12);
