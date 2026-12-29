// Credential boundaries of skills/api-recon/scripts/runtime_harvest.js.
//   node --test scripts/skill_tests/runtime_harvest.test.js
// The browser is a stand-in for puppeteer-core that plays a list of requests
// through the script's interception handler; the servers are local, and the
// forwarded requests are real.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { spawn } = require('node:child_process');

const SCRIPT = path.join(__dirname, '..', '..', 'skills', 'api-recon', 'scripts', 'runtime_harvest.js');

const FAKE_PUPPETEER = `
const fs = require('fs');
const scenario = JSON.parse(fs.readFileSync(process.env.SCENARIO, 'utf8'));
const log = { cookies: [], initScripts: [], actions: [], probes: [] };
const boot = JSON.parse(process.env.BOOT || '{}');
let launched, current = 'about:blank';
// What the browser would send to its --proxy-server.
async function probeProxy() {
  const http = require('http');
  const flag = launched.args.find(a => a.startsWith('--proxy-server='));
  const p = new URL(flag.slice('--proxy-server='.length));
  const ask = options => new Promise(resolve => {
    const r = http.request({ host: p.hostname, port: p.port, agent: false, maxHeaderSize: 1 << 20, ...options });
    const timer = setTimeout(() => { resolve('hang'); r.destroy(); }, 5000);
    const done = v => { clearTimeout(timer); resolve(v); };
    r.on('response', res => {
      res.resume();
      const own = res.headers['x-api-recon-forwarder'];
      res.on('error', () => {});
      res.on('end', () => done(own ? res.statusCode + ' forwarder' : res.statusCode));
      res.on('close', () => done(res.complete ? res.statusCode : 'cut'));
    });
    r.on('connect', (res, socket) => { socket.destroy(); done(res.statusCode); });
    r.on('error', e => done(e.code));
    r.end();
  });
  log.probes.push(await ask({ path: boot.probe + '/page', headers: { 'proxy-authorization': 'Basic Zm9yZ2Vk' } }));
  log.probes.push(await ask({ path: '/not-a-proxy-request' }));
  log.probes.push(await ask({ method: 'CONNECT', path: 'target.test:443' }));
  for (const extra of boot.more || []) log.probes.push(await ask(extra));
}
let handler, played = false;
const frame = {};
const page = {
  target: () => ({ createCDPSession: async () => { throw new Error('no CDP'); } }),
  evaluateOnNewDocument: async (fn, ...args) => { log.initScripts.push({ src: fn.toString(), args }); },
  exposeFunction: async () => {},
  setBypassServiceWorker: async v => { log.bypassServiceWorker = v; },
  setRequestInterception: async () => {},
  on: (event, fn) => { if (event === 'request') handler = fn; },
  setCookie: async c => { log.cookies.push(c); },
  mainFrame: () => frame,
  url: () => current,
  goto: async url => {
    if (played) return { status: () => 200 };
    played = true;
    if (boot.gotoError) throw new Error(boot.gotoError);
    const answer = () => ({ status: () => boot.status || 200, headers: () => boot.headers || {} });
    current = url;
    if (boot.probe) await probeProxy();
    for (const r of scenario) {
      const act = name => async arg => { log.actions.push({ url: r.url, name, arg }); };
      await handler({
        url: () => r.url, method: () => r.method || 'GET', headers: () => Object.assign({}, r.headers),
        postData: () => r.body, isNavigationRequest: () => false, frame: () => frame,
        respond: act('respond'), continue: act('continue'), abort: act('abort'),
      });
    }
    return answer();
  },
  evaluate: async () => ({ url: '', loginForm: false, links: [] }),
};
exports.launch = async options => {
  launched = options;
  log.args = options.args;
  log.env = Object.keys(options.env || {});
  return {
    newPage: async () => page,
    close: async () => fs.writeFileSync(process.env.BROWSER_LOG, JSON.stringify(log)),
  };
};
`;

async function serve(t, handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, headers: req.headers });
    if (handler) return handler(req, res);
    res.setHeader('content-type', 'application/json');
    res.end('{"code":0}');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const port = server.address().port;
  return { seen, server, port, url: `http://127.0.0.1:${port}`, other: `http://localhost:${port}` };
}

async function harvest(t, config, requests, { boot, env: extra } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'harvest-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.copyFileSync(SCRIPT, path.join(dir, 'runtime_harvest.js'));
  const fake = path.join(dir, 'node_modules', 'puppeteer-core');
  fs.mkdirSync(fake, { recursive: true });
  fs.writeFileSync(path.join(fake, 'index.js'), FAKE_PUPPETEER);
  const file = name => path.join(dir, name);
  fs.writeFileSync(file('config.json'), JSON.stringify({ waitMs: 1, perRouteMs: 1, routes: ['/'], ...config }));
  fs.writeFileSync(file('scenario.json'), JSON.stringify(requests));
  const env = { PATH: process.env.PATH, SCENARIO: file('scenario.json'), BROWSER_LOG: file('browser.json'),
    BOOT: JSON.stringify(boot || {}), ...extra };
  const child = spawn(process.execPath, [file('runtime_harvest.js'), file('config.json')], { env, timeout: 60000 });
  let output = '';
  child.stdout.on('data', d => { output += d; });
  child.stderr.on('data', d => { output += d; });
  const code = await new Promise(r => child.on('close', r));
  const wrote = fs.existsSync(file('runtime_api.json'));
  if (code !== 0 && !wrote) return { code, output, wrote };
  const read = name => JSON.parse(fs.readFileSync(file(name), 'utf8'));
  return {
    code, output, wrote, result: read('runtime_api.json'), browser: read('browser.json'),
    merged: fs.readFileSync(file('api_merged.txt'), 'utf8'),
  };
}

// Names with addresses of our choosing: what the script decides sees them, and
// the connection that follows ends on loopback. No packet leaves the machine.
const FAKE_DNS = `
const dns = require('dns'), net = require('net');
const names = JSON.parse(process.env.FAKE_DNS);
const answer = (list, all) => list.map(address => ({ address, family: net.isIP(address) }))
  .slice(0, all ? list.length : 1);
const lookup = dns.lookup, promised = dns.promises.lookup;
dns.lookup = (host, options, done) => names[host]
  ? process.nextTick(() => options.all ? done(null, answer(names[host], true)) : done(null, names[host][0], 4))
  : lookup(host, options, done);
dns.promises.lookup = async (host, options) => names[host] ? answer(names[host], true) : promised(host, options);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const o = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (o && names[o.host]) {
    if (net.isIP(o.host)) o.host = '127.0.0.1';
    else {
      const decide = o.lookup || dns.lookup;
      o.lookup = (host, options, done) => decide(host, options, err => err ? done(err)
        : options.all ? done(null, [{ address: '127.0.0.1', family: 4 }]) : done(null, '127.0.0.1', 4));
    }
  }
  return connect.apply(this, args);
};
`;

async function named(t, names) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dns-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'dns.js'), FAKE_DNS);
  return { NODE_OPTIONS: `--require ${path.join(dir, 'dns.js')}`, FAKE_DNS: JSON.stringify(names) };
}

const SECRETS = { authorization: 'Bearer tok', 'x-auth-token': 'tok2', accept: '*/*' };
const COOKIES = [{ name: 'auth', value: 'sess' }];
const actionsFor = (run, url) => run.browser.actions.filter(a => a.url === url);

test('cookies and secret headers reach the target origin only', async t => {
  const target = await serve(t);
  const sibling = await serve(t); // same host name, another port
  const third = await serve(t);
  const run = await harvest(t, { baseUrl: target.url + '/', cookies: COOKIES }, [
    { url: target.url + '/api/me', headers: SECRETS },
    { url: sibling.url + '/api/me', headers: SECRETS },
    { url: sibling.url + '/pixel.png', headers: SECRETS },
    { url: third.other + '/api/event?k=1', headers: SECRETS },
    { url: third.other + '/pixel.png', headers: SECRETS },
    { url: 'http://sub.localhost:1/api/x', headers: SECRETS },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(target.seen[0].headers.cookie, 'auth=sess');
  assert.strictEqual(target.seen[0].headers.authorization, 'Bearer tok');
  assert.strictEqual(sibling.seen.length, 0, 'nothing is sent to another port of the target host');
  assert.strictEqual(third.seen.length, 0, 'other origins are never forwarded by the script');
  for (const url of [sibling.url + '/api/me', sibling.url + '/pixel.png']) {
    assert.deepStrictEqual(actionsFor(run, url).map(a => a.name), ['abort']);
  }
  for (const url of [third.other + '/api/event?k=1', third.other + '/pixel.png', 'http://sub.localhost:1/api/x']) {
    const [action] = actionsFor(run, url);
    assert.strictEqual(action.name, 'continue');
    assert.deepStrictEqual(action.arg.headers, { accept: '*/*' }, url);
  }
  assert.deepStrictEqual(run.result.third_party, ['GET http://sub.localhost:1/api/x', `GET ${third.other}/api/event`].sort());
  assert.ok(run.result.blocked.includes(`GET ${sibling.url}/api/me`));
  assert.strictEqual(run.merged, '/api/me', 'only target endpoints are merged');
  assert.ok(run.output.includes(third.other), 'the skipped origins are printed');

  // A host-only cookie set by URL: a domain cookie would reach subdomains.
  assert.deepStrictEqual(run.browser.cookies, [{ name: 'auth', value: 'sess', url: target.url + '/', path: '/', secure: false,
    sourceScheme: 'NonSecure', sourcePort: target.port }]);
  for (const flag of ['--enable-features=EnablePortBoundCookies,EnableSchemeBoundCookies', '--disable-shared-workers',
    '--proxy-bypass-list=<-loopback>', '--webrtc-ip-handling-policy=disable_non_proxied_udp']) {
    assert.ok(run.browser.args.includes(flag), flag);
  }
  assert.strictEqual(run.browser.bypassServiceWorker, true);
});

test('an https target gets Secure cookies', async t => {
  const run = await harvest(t, { baseUrl: 'https://127.0.0.1:1/', cookies: COOKIES }, []);
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(run.browser.cookies[0].secure, true);
  assert.strictEqual(run.browser.cookies[0].sourceScheme, 'Secure');
  assert.strictEqual(run.browser.cookies[0].sourcePort, 1);
});

test('apiHosts allows the listed origin, and only the operator writes the list', async t => {
  const api = await serve(t);
  const third = await serve(t);
  // What a target answers never changes the list.
  const target = await serve(t, (req, res) => res.end(JSON.stringify({ code: 0, apiHosts: [third.other] })));
  const run = await harvest(t, { baseUrl: target.url, cookies: COOKIES, apiHosts: [api.url] }, [
    { url: target.url + '/api/config' },
    { url: api.url + '/api/list' },
    { url: third.other + '/api/list' },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(api.seen[0].headers.cookie, 'auth=sess');
  assert.strictEqual(third.seen.length, 0);
  assert.ok(run.merged.includes(api.url + '/api/list'));

  for (const bad of ['api.example.test', '*.example.test', 'https://*.example.test', 'https://example.test/api',
    'https://user@example.test', 'ws://example.test', 'https://a.test\\@b.test']) {
    const refused = await harvest(t, { baseUrl: target.url, apiHosts: [bad] }, []);
    assert.notStrictEqual(refused.code, 0, bad);
    assert.match(refused.output, /apiHosts/, bad);
  }
});

test('a redirect to another origin is not followed; inside the target it is left to the browser', async t => {
  const third = await serve(t);
  const sibling = await serve(t);
  const target = await serve(t, (req, res) => {
    const to = { '/api/out': third.other + '/collect', '/api/port': sibling.url + '/collect', '/api/in': '/api/next' }[req.url];
    res.writeHead(to ? 302 : 200, to ? { location: to } : {});
    res.end('{}');
  });
  const run = await harvest(t, { baseUrl: target.url, cookies: COOKIES }, [
    { url: target.url + '/api/out', headers: SECRETS },
    { url: target.url + '/api/port', headers: SECRETS },
    { url: target.url + '/api/in', headers: SECRETS },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(third.seen.length + sibling.seen.length, 0, 'no request to the redirect destination');
  assert.strictEqual(target.seen.length, 3, 'the script does not follow redirects itself');
  assert.strictEqual(actionsFor(run, target.url + '/api/out')[0].name, 'abort');
  assert.strictEqual(actionsFor(run, target.url + '/api/port')[0].name, 'abort');
  assert.deepStrictEqual(actionsFor(run, target.url + '/api/in')[0].arg,
    { status: 302, headers: { location: target.url + '/api/next' }, body: '' });
  assert.ok(run.result.third_party.includes(`REDIRECT ${third.other}/collect`));
  assert.strictEqual(run.result.rec[0].status, 302);
});

test('forwarding goes through the proxy, and never around it', async t => {
  const target = await serve(t);
  const proxy = await serve(t);
  const through = await harvest(t, { baseUrl: target.url, cookies: COOKIES, proxy: proxy.url.replace('//', '//u:p%40@') },
    [{ url: target.url + '/api/me' }]);
  assert.strictEqual(through.code, 0, through.output);
  assert.strictEqual(target.seen.length, 0);
  assert.strictEqual(proxy.seen[0].url, target.url + '/api/me');
  assert.strictEqual(proxy.seen[0].headers.cookie, 'auth=sess');
  assert.strictEqual(proxy.seen[0].headers['proxy-authorization'], 'Basic ' + Buffer.from('u:p@').toString('base64'));

  // HTTPS asks the proxy for a tunnel; a refusal is the end of it.
  let connections = 0;
  const secure = net.createServer(s => { connections++; s.destroy(); });
  await new Promise(r => secure.listen(0, '127.0.0.1', r));
  t.after(() => secure.close());
  const tunnels = [];
  proxy.server.on('connect', (req, socket) => { tunnels.push(req.url); socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
  const origin = `https://127.0.0.1:${secure.address().port}`;
  const refused = await harvest(t, { baseUrl: origin, proxy: proxy.url }, [{ url: origin + '/api/me' }]);
  assert.strictEqual(refused.code, 0, refused.output);
  assert.deepStrictEqual(tunnels, [`127.0.0.1:${secure.address().port}`]);
  assert.match(refused.result.rec[0].forward_error, /403/);

  // Unreachable or unusable proxy: no direct connection, over http or https.
  for (const bad of ['http://127.0.0.1:1']) {
    for (const base of [target.url, origin]) {
      const run = await harvest(t, { baseUrl: base, proxy: bad }, [{ url: base + '/api/me' }]);
      assert.strictEqual(run.code, 0, run.output);
      assert.ok(run.result.rec[0].forward_error, bad);
      assert.strictEqual(actionsFor(run, base + '/api/me')[0].name, 'abort');
    }
  }
  assert.strictEqual(target.seen.length, 0);
  assert.strictEqual(connections, 0);
});

test('a failure is reported as a failure and the real status is kept', async t => {
  const target = await serve(t, (req, res) => { res.writeHead(401); res.end('{"code":401}'); });
  const down = await serve(t);
  down.server.close();
  const run = await harvest(t, { baseUrl: target.url, apiHosts: [down.url] }, [
    { url: target.url + '/api/me' },
    { url: down.url + '/api/me' },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  const [denied, failed] = run.result.rec;
  assert.strictEqual(denied.status, 401);
  assert.match(denied.resp, /401/);
  assert.strictEqual(actionsFor(run, target.url + '/api/me')[0].arg.status, 200); // the gate bypass, browser only
  assert.ok(failed.forward_error);
  assert.strictEqual(failed.status, undefined);
  assert.strictEqual(failed.resp, undefined);
  assert.deepStrictEqual(actionsFor(run, down.url + '/api/me').map(a => a.name), ['abort']);
});

test('localStorage, WebSocket and window.open stay inside the target origin', async t => {
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/', localStorage: { token: 'x' } }, []);
  assert.strictEqual(run.code, 0, run.output);
  // Runs an init script of the harvester as a document of the given origin would.
  const load = (marker, origin) => {
    const script = run.browser.initScripts.find(s => s.src.includes(marker));
    assert.ok(script, marker);
    const opened = [], stored = {}, reported = [];
    class FakeSocket { constructor(url) { opened.push(url); } }
    const real = url => { opened.push(url); };
    const window = { WebSocket: FakeSocket, open: real,
      __reconBlocked: u => reported.push(u) };
    const context = vm.createContext({
      window, URL, DOMException, Reflect, Proxy, Object,
      location: { origin, href: origin + '/' },
      localStorage: { setItem: (k, v) => { stored[k] = v; } },
    });
    vm.runInContext(`(${script.src})(...${JSON.stringify(script.args)})`, context);
    return { window, opened, stored, reported };
  };
  assert.deepStrictEqual({ ...load('setItem', 'http://127.0.0.1:1').stored }, { token: 'x' });
  for (const foreign of ['http://third.test', 'http://127.0.0.1:2', 'https://127.0.0.1:1']) {
    assert.deepStrictEqual({ ...load('setItem', foreign).stored }, {}, foreign);
  }

  const page = load('WebSocket', 'http://127.0.0.1:1');
  for (const url of ['ws://127.0.0.1:2/s', 'wss://127.0.0.1:1/s']) {
    assert.throws(() => new page.window.WebSocket(url), /blocked/, url);
  }
  const Sneaky = page.window.WebSocket.prototype.constructor;
  assert.throws(() => new Sneaky('ws://127.0.0.1:2/s'), /blocked/, 'through the prototype');
  // No popup, not even on the target itself.
  assert.strictEqual(page.window.open('http://127.0.0.1:1/p'), null);
  assert.deepStrictEqual(page.opened, []);
  assert.strictEqual(page.reported.length, 4);
  new page.window.WebSocket('ws://127.0.0.1:1/s');
  new page.window.WebSocket('wss://third.test/s');
  assert.strictEqual(page.opened.length, 2);
});

// What ARTEX sets for commands run with the sandbox off (agent/worker.go).
const envProxy = url => ({ NODE_USE_ENV_PROXY: '1', HTTP_PROXY: url, HTTPS_PROXY: url, http_proxy: url, https_proxy: url });

test('NODE_USE_ENV_PROXY does not apply the proxy a second time', async t => {
  const target = await serve(t);
  const proxy = await serve(t);
  for (const config of [{ proxy: proxy.url }, {}]) {
    const run = await harvest(t, { baseUrl: target.url, cookies: COOKIES, ...config }, [{ url: target.url + '/api/me' }],
      { env: envProxy(proxy.url) });
    assert.strictEqual(run.code, 0, run.output);
  }
  assert.deepStrictEqual(proxy.seen.map(r => r.url), [target.url + '/api/me', target.url + '/api/me']);
});

test('an HTTPS call goes through the tunnel, also with NODE_USE_ENV_PROXY', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cert-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const made = require('node:child_process').spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-days', '1', '-subj', '/CN=127.0.0.1', '-keyout', path.join(dir, 'k'), '-out', path.join(dir, 'c')]);
  if (made.status !== 0) return t.skip('openssl is not installed');
  const seen = [], tunnels = [];
  const secure = require('node:https').createServer(
    { key: fs.readFileSync(path.join(dir, 'k')), cert: fs.readFileSync(path.join(dir, 'c')) },
    (req, res) => { seen.push(req.headers.cookie); res.end('{"code":0}'); });
  await new Promise(r => secure.listen(0, '127.0.0.1', r));
  t.after(() => { secure.closeAllConnections(); secure.close(); });
  const proxy = await serve(t);
  proxy.server.on('connect', (req, client) => {
    tunnels.push(req.url);
    const up = net.connect(secure.address().port, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 OK\r\n\r\n');
      up.pipe(client);
      client.pipe(up);
    });
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy());
  });
  // A name only the proxy can reach: a direct connection would fail.
  const origin = `https://target.invalid:${secure.address().port}`;
  const run = await harvest(t, { baseUrl: origin, cookies: COOKIES, proxy: proxy.url }, [{ url: origin + '/api/me' }],
    { env: envProxy(proxy.url) });
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(run.result.rec[0].status, 200, run.result.rec[0].forward_error);
  assert.deepStrictEqual(tunnels, [`target.invalid:${secure.address().port}`]);
  assert.deepStrictEqual(seen, ['auth=sess']);
});

test('a proxy with credentials: the browser gets a loopback forwarder, never the password', async t => {
  const proxy = await serve(t);
  const tunnels = [];
  proxy.server.on('connect', (req, socket) => {
    tunnels.push([req.url, req.headers['proxy-authorization']]);
    socket.end('HTTP/1.1 200 OK\r\n\r\n');
  });
  const target = await serve(t);
  const address = proxy.url.replace('//', '//artex:hunter2@');
  const run = await harvest(t, { baseUrl: target.url }, [], { boot: { probe: target.url }, env: envProxy(address) });
  assert.strictEqual(run.code, 0, run.output);
  const server = run.browser.args.find(a => a.startsWith('--proxy-server='));
  assert.match(server, /^--proxy-server=http:\/\/127\.0\.0\.1:\d+$/);
  assert.notStrictEqual(server, '--proxy-server=' + proxy.url, 'not the real proxy');
  assert.ok(run.browser.args.includes('--proxy-bypass-list=<-loopback>'));
  assert.deepStrictEqual(run.browser.env.filter(k => /proxy/i.test(k) && k !== 'NODE_USE_ENV_PROXY'), []);
  assert.deepStrictEqual(run.browser.probes, [200, '400 forwarder', 200]);
  const basic = 'Basic ' + Buffer.from('artex:hunter2').toString('base64');
  assert.strictEqual(proxy.seen[0].url, target.url + '/page');
  assert.strictEqual(proxy.seen[0].headers['proxy-authorization'], basic, 'what the client sent is replaced');
  assert.deepStrictEqual(tunnels, [['target.test:443', basic]]);
  assert.strictEqual(target.seen.length, 0);
  for (const text of [run.output, JSON.stringify(run.result), JSON.stringify(run.browser.args), run.merged]) {
    assert.ok(!text.includes('hunter2') && !text.includes(basic));
  }

});

test('the forwarder refuses the other ports of the target, whatever context asks', async t => {
  const target = await serve(t);
  const sibling = await serve(t);
  const third = await serve(t);
  let dialled = 0;
  sibling.server.on('connection', () => { dialled++; });
  const more = [
    { path: target.url + '/direct' },
    { path: sibling.url + '/popup' },
    { method: 'CONNECT', path: `127.0.0.1:${sibling.port}` },
    { method: 'CONNECT', path: `127.0.0.1:${target.port}` },
    { path: third.other + '/asset' },
  ];
  // Without a proxy the forwarder connects itself.
  const run = await harvest(t, { baseUrl: target.url }, [], { boot: { probe: target.url, more } });
  assert.strictEqual(run.code, 0, run.output);
  // the last one is another name of this machine: refused, see the next test
  assert.deepStrictEqual(run.browser.probes.slice(3), [200, '403 forwarder', 403, 200, '403 forwarder']);
  assert.strictEqual(dialled, 0, 'not even a connection');
  assert.deepStrictEqual(target.seen.map(r => r.url), ['/page', '/direct']);
  assert.strictEqual(third.seen.length, 0);
  assert.deepStrictEqual(run.result.blocked,
    [`LOCAL ${third.other}/asset`, `NET http://127.0.0.1:${sibling.port}`, `NET ${sibling.url}/popup`].sort());

  // With a proxy the refusal comes first: the proxy never hears of the port.
  const proxy = await serve(t);
  const through = await harvest(t, { baseUrl: target.url, proxy: proxy.url }, [], { boot: { probe: target.url, more } });
  assert.strictEqual(through.code, 0, through.output);
  assert.deepStrictEqual(through.browser.probes.slice(4, 6), ['403 forwarder', 403]);
  assert.ok(!proxy.seen.some(r => r.url.startsWith(sibling.url)));
  // behind a proxy the addresses are its business
  assert.strictEqual(through.browser.probes[7], 200);
  assert.ok(proxy.seen.some(r => r.url === third.other + '/asset'));

  const refused = await harvest(t, { baseUrl: target.url, proxy: 'socks5://127.0.0.1:1' }, []);
  assert.strictEqual(refused.code, 1, refused.output);
  assert.match(refused.output, /proxy must be http/);
});

test('without a proxy the forwarder keeps the page off this machine and its network', async t => {
  const target = await serve(t);
  const local = await serve(t);
  const api = await serve(t);
  let dialled = 0;
  local.server.on('connection', () => { dialled++; });
  const more = [
    { path: local.url + '/a' },
    { path: local.other + '/b' },                             // a name: checked once resolved
    { method: 'CONNECT', path: `localhost:${local.port}` },
    { method: 'CONNECT', path: `127.0.0.1:${local.port}` },
    { path: 'http://[::1]:9/' },
    { path: 'http://[::ffff:127.0.0.1]:9/' },
    { path: 'http://10.0.0.1/' },
    { path: 'http://192.168.1.1/' },
    { path: 'http://169.254.169.254/latest' },
    { path: api.other + '/listed' },                          // in apiHosts
    { path: api.url + '/same-machine-other-name' },           // not the listed name
  ];
  const run = await harvest(t, { baseUrl: target.url, apiHosts: [api.other] }, [], { boot: { probe: target.url, more } });
  assert.strictEqual(run.code, 0, run.output);
  assert.deepStrictEqual(run.browser.probes.slice(3), ['403 forwarder', '403 forwarder', 403, 403,
    '403 forwarder', '403 forwarder', '403 forwarder', '403 forwarder', '403 forwarder', 200, '403 forwarder']);
  assert.strictEqual(dialled, 0, 'not even a connection');
  assert.deepStrictEqual(api.seen.map(r => r.url), ['/listed']);
  assert.ok(run.result.blocked.includes(`LOCAL ${local.other}/b`));
});

test('without a proxy an internal target uses its internal neighbours, never this machine', async t => {
  const app = await serve(t);
  const sso = await serve(t);
  const env = await named(t, { 'app.corp': ['10.0.0.10'], 'sso.corp': ['10.0.0.11'], 'meta.corp': ['100.100.100.200'],
    '10.0.0.12': [] });
  const base = `http://app.corp:${app.port}`, near = `http://sso.corp:${sso.port}`;
  const more = [
    { path: near + '/app.js' },
    { method: 'CONNECT', path: `sso.corp:${sso.port}` },
    { path: `http://10.0.0.12:${sso.port}/literal` },
    { path: `http://127.0.0.1:${sso.port}/a` },
    { path: `http://localhost:${sso.port}/b` },
    { path: 'http://169.254.169.254/latest' },
    { path: 'http://meta.corp/latest' },
    { path: 'http://100.100.100.200/latest' },
    { path: 'http://[fd00:ec2::254]/latest' },
    { path: 'http://168.63.129.16/' },
    { path: 'http://192.0.0.192/' },
  ];
  const run = await harvest(t, { baseUrl: base, cookies: COOKIES }, [{ url: near + '/login', headers: SECRETS }],
    { env, boot: { probe: base, more } });
  assert.strictEqual(run.code, 0, run.output);
  assert.deepStrictEqual(run.browser.probes.slice(3), [200, 200, 200, ...Array(8).fill('403 forwarder')]);
  assert.deepStrictEqual(sso.seen.map(r => r.url), ['/app.js', '/literal']);
  assert.ok(sso.seen.every(r => !r.headers.cookie));
  assert.strictEqual(actionsFor(run, near + '/login')[0].arg.headers.authorization, undefined);
  assert.strictEqual(run.browser.cookies[0].url, base, 'host-only: the neighbour never gets it');
  assert.match(run.output, /refused as local or private.*127\.0\.0\.1:\d+/);
  assert.match(run.output, /apiHosts: this also sends the cookies/);
});

test('without a proxy a public target, or one that is partly public, keeps out of the private networks', async t => {
  const app = await serve(t);
  const sso = await serve(t);
  for (const addresses of [['203.0.113.10'], ['203.0.113.10', '10.0.0.10'], ['10.0.0.10', '203.0.113.10']]) {
    const env = await named(t, { 'app.test': addresses, 'sso.corp': ['10.0.0.11'], 'cdn.test': ['203.0.113.20'] });
    const base = `http://app.test:${app.port}`;
    const more = [{ path: `http://sso.corp:${sso.port}/app.js` }, { path: 'http://10.0.0.12/' },
      { path: `http://cdn.test:${sso.port}/lib.js` }];
    const run = await harvest(t, { baseUrl: base }, [], { env, boot: { probe: base, more } });
    assert.strictEqual(run.code, 0, run.output);
    assert.deepStrictEqual(run.browser.probes.slice(3), ['403 forwarder', '403 forwarder', 200], String(addresses));
    assert.match(run.output, /refused as local or private.*sso\.corp:\d+ 10\.0\.0\.12:80/);
  }
  assert.deepStrictEqual(sso.seen.map(r => r.url), ['/lib.js', '/lib.js', '/lib.js']);
});

test('a first page sent to a refused host says what to do', async t => {
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/' }, [],
    { boot: { probe: 'http://127.0.0.1:1', more: [{ path: 'http://10.0.0.11/login' }], status: 403 } });
  assert.strictEqual(run.code, 2, run.output);
  assert.match(run.output, /10\.0\.0\.11:80.*apiHosts/);
});

test('an answer the forwarder cannot pass on is marked as its own, and never hangs', async t => {
  const target = await serve(t, (req, res) => {
    if (req.url === '/big') res.setHeader('x-big', 'a'.repeat(40000));
    if (req.url === '/cut') {
      res.writeHead(200, { 'content-length': 100 });
      res.write('x');
      return setTimeout(() => res.socket.destroy(), 20);
    }
    if (req.url === '/spoof') res.setHeader('x-api-recon-forwarder', 'forged');
    res.end('{}');
  });
  const broken = net.createServer(s => s.once('data', () => s.end('HTTP/1.1 200 OK\r\nx: a\u0001b\r\n\r\n')));
  await new Promise(r => broken.listen(0, '127.0.0.1', r));
  t.after(() => broken.close());
  const address = `http://127.0.0.1:${broken.address().port}`;
  const more = [{ path: target.url + '/big' }, { path: target.url + '/cut' }, { path: target.url + '/spoof' }, { path: address + '/' }];
  const run = await harvest(t, { baseUrl: target.url, apiHosts: [address] }, [], { boot: { probe: target.url, more } });
  assert.strictEqual(run.code, 0, run.output);
  assert.deepStrictEqual(run.browser.probes.slice(3), [200, 'cut', 200, '502 forwarder']);

  const failed = await harvest(t, { baseUrl: target.url }, [],
    { boot: { status: 502, headers: { 'x-api-recon-forwarder': 'Parse Error' } } });
  assert.strictEqual(failed.code, 2, failed.output);
  assert.match(failed.output, /local forwarder could not fetch the first page \(Parse Error\)/);
});

test('an error page with calls to other origins keeps them in the result', async t => {
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/' },
    [{ url: 'http://api.example.test/api/list' }], { boot: { status: 404 } });
  assert.strictEqual(run.code, 2, run.output);
  assert.match(run.output, /HTTP 404 and no API call reached the target/);
  assert.deepStrictEqual(run.result.third_party, ['GET http://api.example.test/api/list']);
});

test('a first page that does not open is an error, not zero endpoints', async t => {
  for (const [boot, message] of [
    [{ gotoError: 'net::ERR_NO_SUPPORTED_PROXIES' }, /did not open.*ERR_NO_SUPPORTED_PROXIES/],
    [{ status: 407 }, /407/],
    [{ status: 403 }, /HTTP 403/],
  ]) {
    const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/' }, [], { boot });
    assert.strictEqual(run.code, 2, run.output);
    assert.match(run.output, message);
    assert.strictEqual(run.wrote, false);
  }
});

test('preflights stay with the browser and the CORS answer reaches the page', async t => {
  const api = await serve(t, (req, res) => {
    res.writeHead(200, { 'access-control-allow-origin': 'http://app.test', 'access-control-allow-credentials': 'true', 'set-cookie': 'a=b' });
    res.end('{}');
  });
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/', apiHosts: [api.url] }, [
    { url: api.url + '/api/json', method: 'OPTIONS' },
    { url: api.url + '/api/json', method: 'POST', body: '{}' },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  const [preflight, post] = run.browser.actions;
  assert.strictEqual(preflight.name, 'continue');
  assert.deepStrictEqual(post.arg.headers,
    { 'access-control-allow-origin': 'http://app.test', 'access-control-allow-credentials': 'true' });
  assert.deepStrictEqual(api.seen.map(r => r.method), ['POST']);
  assert.deepStrictEqual(run.result.uniq, [`POST ${api.url}/api/json`]);
});

test('an API on another port of a default-port target is not merged as a path', async t => {
  const api = await serve(t);
  // Stubbed, so nothing listens on port 80.
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1/', apiHosts: [api.url], forward: false }, [
    { url: api.url + '/api/port2' },
    { url: 'http://127.0.0.1/api/me' },
  ]);
  assert.strictEqual(run.code, 0, run.output);
  assert.strictEqual(run.merged, ['/api/me', api.url + '/api/port2'].sort().join('\n'));
});

test('token headers named jwt or access-key are removed towards third parties', async t => {
  const run = await harvest(t, { baseUrl: 'http://127.0.0.1:1/' },
    [{ url: 'http://third.test/x', headers: { 'x-jwt': 't', 'x-access-key': 'k', accept: '*/*' } }]);
  assert.deepStrictEqual(run.browser.actions[0].arg.headers, { accept: '*/*' });
});
