#!/usr/bin/env node
// Race condition genérico: envía N peticiones idénticas lo más simultáneas posible (keep-alive precalentado).
// Uso: node tools/race/race.js http://localhost:3000/api/v1/promos/redeem '<token>' '{"code":"BIENVENIDA500"}' 20
const http = require('http');
const [url, token, body = '{}', n = 20] = process.argv.slice(2);
const u = new URL(url);
const agent = new http.Agent({ keepAlive: true, maxSockets: Number(n) });
const opts = { method: 'POST', hostname: u.hostname, port: u.port, path: u.pathname, agent, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token, 'Content-Length': Buffer.byteLength(body) } };
const reqs_ = [];
// Last-byte sync: escribimos todo menos el último byte, esperamos y lo liberamos a la vez
const reqs = Array.from({ length: Number(n) }, () => new Promise((res) => {
  const r = http.request(opts, (resp) => { let d = ''; resp.on('data', (c) => (d += c)); resp.on('end', () => res(resp.statusCode + ' ' + d)); });
  r.write(body.slice(0, -1));
  r._last = () => r.end(body.slice(-1));
  reqs_.push(r);
}));
setTimeout(() => { reqs_.forEach((r) => r._last()); }, 300);
Promise.all(reqs).then((out) => { out.forEach((o, i) => console.log(i, o)); agent.destroy(); });
