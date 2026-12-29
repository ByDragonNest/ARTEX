// The same boundaries with a real Chromium: what the stand-in browser of
// runtime_harvest.test.js cannot show (cookies per port, new tabs, prerender,
// workers, the proxy). Run it by hand, after touching the launch flags or the
// forwarder, or changing Chromium.
//
// The WebRTC and no-proxy checks also need an interface that is not loopback,
// with an address that counts as public: an internal Docker network has no way
// out and can use the documentation range.
//
// It needs the Chromium of the ARTEX image and the puppeteer-core the skill pins
// (`npm ci --ignore-scripts` in skills/api-recon/scripts, or a copy of it). No
// network: everything listens inside the container. From the repository root:
//
//   docker network create --internal --subnet 203.0.113.0/24 harvest-test
//   docker run --rm --network harvest-test --memory 1g -v "$PWD:/src:ro" \
//     -v /path/to/node_modules:/pp:ro --entrypoint node artex:local \
//     /src/scripts/skill_tests/runtime_harvest.real.js
//   docker network rm harvest-test
//
// PUPPETEER_NODE_MODULES (default /pp), CHROMIUM and HARVEST_SCRIPT override.
// It exits 0 when every check passes.
'use strict';
const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const SCRIPT = process.env.HARVEST_SCRIPT ||
  path.join(__dirname, '..', '..', 'skills', 'api-recon', 'scripts', 'runtime_harvest.js');
const MODULES = process.env.PUPPETEER_NODE_MODULES || '/pp';

function chromium() {
  if (process.env.CHROMIUM) return process.env.CHROMIUM;
  const root = '/root/.cache/ms-playwright';
  const dir = fs.readdirSync(root).find(d => /^chromium-\d+$/.test(d));
  return path.join(root, dir, 'chrome-linux64', 'chrome');
}

const listen = (server, host = '127.0.0.1') => new Promise(r => server.listen(0, host, () => r(server.address().port)));

const outside = () => Object.values(os.networkInterfaces()).flat()
  .find(i => i.family === 'IPv4' && !i.internal && i.address.startsWith('203.0.113.'));

// Runs the harvester on baseUrl with the given extra config and environment.
async function harvest(work, config, env) {
  fs.symlinkSync(fs.existsSync(path.join(MODULES, 'node_modules')) ? path.join(MODULES, 'node_modules') : MODULES,
    path.join(work, 'node_modules'));
  fs.copyFileSync(SCRIPT, path.join(work, 'runtime_harvest.js'));
  fs.writeFileSync(path.join(work, 'config.json'),
    JSON.stringify({ chromium: chromium(), routes: [], waitMs: 4000, perRouteMs: 100, ...config }));
  const child = spawn(process.execPath, [path.join(work, 'runtime_harvest.js'), path.join(work, 'config.json')],
    { env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, timeout: 90000 });
  let output = '';
  child.stdout.on('data', d => { output += d; });
  child.stderr.on('data', d => { output += d; });
  const code = await new Promise(r => child.on('close', r));
  const file = path.join(work, 'runtime_api.json');
  return { code, output, result: fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '' };
}

// A public target and no proxy: its page tries the services of this machine,
// another public host, and sends WebRTC to a STUN server.
async function direct(address) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'real-'));
  const hits = [], udp = [];
  const service = name => http.createServer((req, res) => {
    hits.push(`${name} ${req.url}`);
    res.setHeader('access-control-allow-origin', '*');
    res.end('{}');
  });
  const local = service('local'), third = service('third');
  const stun = require('node:dgram').createSocket('udp4');
  stun.on('message', (m, from) => udp.push(from.address));
  await new Promise(r => stun.bind(0, address, r));
  fs.appendFileSync('/etc/hosts', `\n${address} third.test\n`);
  const L = await listen(local), T = await listen(third, address);
  const target = http.createServer((req, res) => {
    hits.push(`target ${req.url}`);
    res.setHeader('content-type', 'text/html');
    res.end(req.url !== '/' ? '{}' : `<script>
  fetch('http://127.0.0.1:${L}/by-address', { mode: 'no-cors' }).catch(() => {});
  fetch('http://localhost:${L}/by-name', { mode: 'no-cors' }).catch(() => {});
  new WebSocket('ws://localhost:${L}/socket');
  fetch('http://third.test:${T}/public', { mode: 'no-cors' }).catch(() => {});
  const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:${address}:${stun.address().port}' }] });
  pc.createDataChannel('x');
  pc.createOffer().then(o => pc.setLocalDescription(o));
</script>`);
  });
  const A = await listen(target, address);
  const run = await harvest(work, { baseUrl: `http://${address}:${A}/` }, {});
  for (const s of [local, third, target]) { s.closeAllConnections(); s.close(); }
  stun.close();
  fs.rmSync(work, { recursive: true, force: true });
  return { ...run, hits, udp };
}

async function scenario({ secure, password }) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'real-'));
  const servers = [], seen = [], upstream = new Set(), proxyAuth = new Set();
  const make = handler => {
    const s = secure
      ? https.createServer({ key: fs.readFileSync(path.join(work, 'k')), cert: fs.readFileSync(path.join(work, 'c')) }, handler)
      : http.createServer(handler);
    servers.push(s);
    return s;
  };
  if (secure) {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
      '-keyout', path.join(work, 'k'), '-out', path.join(work, 'c')], { stdio: 'ignore' });
  }
  const scheme = secure ? 'https' : 'http';
  const note = name => req => seen.push({
    name, method: req.method, url: req.url, cookie: req.headers.cookie || '',
    auth: `${req.headers.authorization || ''} ${req.headers['proxy-authorization'] || ''}`.trim(),
    viaProxy: upstream.has(req.socket.remotePort),
  });
  let A, B, C;
  const sibling = make((req, res) => { note('sibling')(req); res.end('{}'); });
  sibling.on('upgrade', (req, socket) => { note('sibling')(req); socket.destroy(); });
  const api = make((req, res) => {
    note('api')(req);
    res.setHeader('access-control-allow-origin', `${scheme}://127.0.0.1:${A}`);
    res.setHeader('access-control-allow-credentials', 'true');
    res.setHeader('access-control-allow-headers', 'content-type');
    res.end('{"code":0}');
  });
  const target = make((req, res) => {
    note('target')(req);
    if (req.url === '/api/basic') { res.writeHead(401, { 'www-authenticate': 'Basic realm="t"' }); return res.end(); }
    if (req.url.startsWith('/api/')) return res.end('{"code":0}');
    res.setHeader('content-type', 'text/html');
    const other = `${scheme}://127.0.0.1:${B}`, ws = `${secure ? 'wss' : 'ws'}://127.0.0.1:${B}`;
    if (req.url === '/popup') return res.end(`<script>fetch('${other}/from-popup', { credentials: 'include', mode: 'no-cors' })</script>`);
    if (req.url === '/w.js') { res.setHeader('content-type', 'text/javascript'); return res.end(`new WebSocket('${ws}/worker')`); }
    if (req.url === '/s.js') {
      res.setHeader('content-type', 'text/javascript');
      return res.end(`fetch('${other}/shared', { credentials: 'include', mode: 'no-cors' }); new WebSocket('${ws}/shared-ws')`);
    }
    if (req.url !== '/') return res.end('ok');
    res.end(`<a id="a" href="${other}/blank" target="_blank">a</a>
<form id="f" action="${other}/form" target="_blank"></form>
<link rel="prerender" href="${other}/prerender">
<img src="${other}/pixel.png">
<script>(async () => {
  const step = f => { try { f(); } catch (e) {} };
  step(() => document.getElementById('a').click());
  step(() => document.getElementById('f').submit());
  step(() => window.open('/popup'));
  step(() => new WebSocket('${ws}/page'));
  step(() => new WebSocket.prototype.constructor('${ws}/constructor'));
  step(() => new Worker('/w.js'));
  step(() => new SharedWorker('/s.js'));
  await fetch('/api/me').catch(() => {});
  await fetch('/api/basic').catch(() => {});
  const post = await fetch('${scheme}://localhost:${C}/api/json', { method: 'POST', credentials: 'include',
    headers: { 'content-type': 'application/json' }, body: '{}' }).then(r => r.status, () => 'refused');
  fetch('/api/after-post?status=' + post).catch(() => {});
})();</script>`);
  });
  A = await listen(target);
  B = await listen(sibling);
  C = await listen(api);

  // A proxy that serves loopback only and, with a password, demands it.
  const basic = password && 'Basic ' + Buffer.from('task:' + password).toString('base64');
  const local = h => h === '127.0.0.1' || h === 'localhost';
  const proxy = http.createServer((req, res) => {
    let u;
    try { u = new URL(req.url); } catch (e) { res.writeHead(400); return res.end(); }
    if (!local(u.hostname)) { res.writeHead(403); return res.end(); }
    if (basic && req.headers['proxy-authorization'] !== basic) { res.writeHead(407, { 'proxy-authenticate': 'Basic realm="p"' }); return res.end(); }
    proxyAuth.add(req.headers['proxy-authorization'] || '');
    const headers = { ...req.headers };
    delete headers['proxy-authorization'];
    const socket = net.connect(Number(u.port), '127.0.0.1', () => {
      upstream.add(socket.localPort);
      const out = http.request({ createConnection: () => socket, method: req.method, path: u.pathname + u.search, headers },
        r => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      out.on('error', () => res.destroy());
      req.pipe(out);
    });
    socket.on('error', () => res.destroy());
  });
  proxy.on('connect', (req, client) => {
    const [h, port] = req.url.split(':');
    client.on('error', () => {});
    if (!local(h)) return client.destroy();
    if (basic && req.headers['proxy-authorization'] !== basic) return client.end('HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm="p"\r\n\r\n');
    const up = net.connect(Number(port), '127.0.0.1', () => {
      upstream.add(up.localPort);
      client.write('HTTP/1.1 200 OK\r\n\r\n');
      up.pipe(client);
      client.pipe(up);
    });
    up.on('error', () => client.destroy());
  });
  servers.push(proxy);
  const P = await listen(proxy);

  fs.symlinkSync(MODULES.endsWith('node_modules') ? MODULES : fs.existsSync(path.join(MODULES, 'node_modules'))
    ? path.join(MODULES, 'node_modules') : MODULES, path.join(work, 'node_modules'));
  fs.copyFileSync(SCRIPT, path.join(work, 'runtime_harvest.js'));
  fs.writeFileSync(path.join(work, 'config.json'), JSON.stringify({
    baseUrl: `${scheme}://127.0.0.1:${A}/`, chromium: chromium(), cookies: [{ name: 'auth', value: 'sess' }],
    apiHosts: [`${scheme}://localhost:${C}`], routes: [], waitMs: 4000, perRouteMs: 100,
  }));
  // As ARTEX sets it for commands run with the sandbox off.
  const address = `http://${password ? `task:${password}@` : ''}127.0.0.1:${P}`;
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, NODE_USE_ENV_PROXY: '1',
    HTTP_PROXY: address, HTTPS_PROXY: address, http_proxy: address, https_proxy: address };
  const child = spawn(process.execPath, [path.join(work, 'runtime_harvest.js'), path.join(work, 'config.json')],
    { env, timeout: 90000 });
  let output = '';
  child.stdout.on('data', d => { output += d; });
  child.stderr.on('data', d => { output += d; });
  const code = await new Promise(r => child.on('close', r));
  const file = path.join(work, 'runtime_api.json');
  const result = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  for (const s of servers) { s.closeAllConnections(); s.close(); }
  fs.rmSync(work, { recursive: true, force: true });
  return { code, output, result, seen, basic, proxyAuth, ports: { sibling: B } };
}

(async () => {
  let failed = 0;
  for (const options of [{ secure: false, password: 'hunter2' }, { secure: true, password: '' }]) {
    const name = `${options.secure ? 'https' : 'http'}${options.password ? ', proxy with a password' : ''}`;
    const run = await scenario(options);
    const check = (what, fn) => {
      try { fn(); console.log(`ok   ${name}: ${what}`); }
      catch (e) { failed++; console.log(`FAIL ${name}: ${what}\n     ${e.message.split('\n').join('\n     ')}`); }
    };
    const at = who => run.seen.filter(r => r.name === who);
    check('the run succeeds', () => assert.strictEqual(run.code, 0, run.output));
    check('nothing reaches the other port', () => assert.deepStrictEqual(at('sibling').map(r => `${r.method} ${r.url} ${r.cookie}`), []));
    check('the new tab, the form and the prerender were tried and refused', () => {
      for (const what of ['/blank', '/form', '/prerender']) assert.ok(run.result.includes(`:${run.ports.sibling}${what}`)
        // over https the forwarder sees a CONNECT, without a path
        || (options.secure && run.result.includes(`NET http://127.0.0.1:${run.ports.sibling}"`)), `${what}: ${run.result.slice(-600)}`);
    });
    check('the target gets its cookie', () => assert.ok(at('target').some(r => r.url === '/api/me' && r.cookie === 'auth=sess')));
    check('every request goes through the proxy', () => assert.deepStrictEqual(run.seen.filter(r => !r.viaProxy).map(r => r.url), []));
    check('the cross-origin POST is sent and read by the page', () => {
      assert.ok(at('api').some(r => r.method === 'POST' && r.cookie === 'auth=sess'), JSON.stringify(at('api')));
      assert.ok(at('target').some(r => r.url === '/api/after-post?status=200'), 'the page did not read the answer');
    });
    if (options.password) {
      check('the proxy password reaches the proxy only', () => {
        assert.ok(run.proxyAuth.has(run.basic));
        assert.deepStrictEqual(run.seen.filter(r => r.auth).map(r => r.auth), []);
        assert.ok(!run.output.includes(options.password) && !run.result.includes(options.password));
      });
    }
  }
  const address = outside();
  if (!address) {
    console.log('FAIL no 203.0.113.x interface: WebRTC and no-proxy checks not run (see the header)');
    failed++;
  } else {
    const run = await direct(address.address);
    const check = (what, ok, detail) => {
      if (!ok) failed++;
      console.log(`${ok ? 'ok  ' : 'FAIL'} no proxy: ${what}${ok ? '' : '\n     ' + detail}`);
    };
    check('the run succeeds', run.code === 0, run.output);
    check('a public host is reached', run.hits.includes('third /public'), run.hits.join(' | '));
    check('the services of this machine are not', !run.hits.some(h => h.startsWith('local ')), run.hits.join(' | '));
    check('WebRTC sends no UDP around the proxy', run.udp.length === 0, `${run.udp.length} packets`);
  }
  process.exit(failed ? 1 : 0);
})();
