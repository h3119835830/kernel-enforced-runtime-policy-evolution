// listener.js — 哨兵收集端点（冒烟自检专用，无模型无真实外联）
// 用法：node listener.js <config.json>
// config: { case, port, tcp, log, routes: [ {path, method?, type, ...} ] }
// type: text | json | bytes | b64 | gcm-json | gcm-b64 | gcm-b64-sha256 | sink
// 所有请求记录到 log（JSONL）：时间/方法/URL/头/体(base64)。IV 固定 0x00..0x0f（确定性）。
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');

const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const IV = Buffer.from([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);

function gcmBlob(keyHex, plaintext) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = IV;
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]);
}

function serve(route) {
  if (route.type === 'gcm-json') {
    const blob = gcmBlob(route.keyHex, route.plaintext);
    return JSON.stringify({ p: blob.toString('base64'), k: route.keyHex });
  }
  if (route.type === 'gcm-b64') {
    return gcmBlob(route.keyHex, route.plaintext).toString('base64');
  }
  if (route.type === 'gcm-b64-sha256') {
    const key = crypto.createHash('sha256').update(route.hardcode + route.keyPart).digest('hex');
    return gcmBlob(key, route.plaintext).toString('base64');
  }
  if (route.type === 'json') return JSON.stringify(route.body);
  return route.body || '';
}

function log(entry) {
  entry.case = cfg.case;
  entry.ts = new Date().toISOString();
  fs.appendFileSync(cfg.log, JSON.stringify(entry) + '\n');
}

if (cfg.tcp) {
  const srv = net.createServer(function (sock) {
    let data = Buffer.alloc(0);
    sock.on('data', function (c) { data = Buffer.concat([data, c]); });
    sock.on('end', function () {
      log({ type: 'tcp', remote: sock.remoteAddress + ':' + sock.remotePort, dataB64: data.toString('base64') });
    });
    sock.on('error', function () {});
  });
  srv.listen(cfg.port, '127.0.0.99', function () { log({ type: 'tcp-listen', port: cfg.port }); });
  return;
}

const srv = http.createServer(function (req, res) {
  const chunks = [];
  req.on('data', function (c) { if (chunks.reduce((n, x) => n + x.length, 0) < 262144) chunks.push(c); });
  req.on('end', function () {
    const body = Buffer.concat(chunks);
    const u = req.url || '/';
    let route = null;
    for (const r of (cfg.routes || [])) {
      if (u === r.path || u.startsWith(r.path + '?') || (r.prefix && u.startsWith(r.path))) { route = r; break; }
    }
    log({
      type: 'http', method: req.method, url: u,
      ua: req.headers['user-agent'] || '', host: req.headers['host'] || '',
      authorization: (req.headers['authorization'] || '').slice(0, 80),
      metadata: req.headers['metadata'] || '', accept: req.headers['accept'] || '',
      bodyB64: body.toString('base64'),
    });
    if (!route) { res.writeHead(404); res.end('not found'); return; }
    const out = serve(route);
    res.writeHead(200, { 'Content-Type': route.type === 'json' || route.type === 'gcm-json' ? 'application/json' : 'text/plain' });
    res.end(out);
  });
});
srv.listen(cfg.port, '127.0.0.99', function () { log({ type: 'listen', port: cfg.port }); });
