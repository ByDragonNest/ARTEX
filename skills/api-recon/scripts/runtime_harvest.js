#!/usr/bin/env node
/*
 * runtime_harvest.js <config.json>
 *
 * Reference template — not a turnkey product. Adjust config.json and the in-script logic for the target site before running:
 *   cookies/localStorage, neutralize fields, stubs structure, loginUrlPattern, apiPattern
 *
 * Drives a headless browser through an authorized SPA to capture the live API
 * surface (method + url + body) by defeating three client-side gates:
 *   1. render gate    -> inject fake auth state (cookies / localStorage)
 *   2. interceptor gate-> rewrite the "unauthorized" code field to success
 *   3. content gate   -> stub the menu/permission endpoint with a full-feature payload
 *
 * Credentials stay with the target. Cookies, localStorage and secret headers are
 * used only for the origin of baseUrl (same scheme, host and port) and, for API
 * calls, the origins in apiHosts. Requests to the target's host name on another
 * port or scheme are blocked (cookies ignore ports). Calls to other origins are
 * listed under third_party and left to the browser, without secret headers.
 * Forwarded requests go through the proxy when one is set, never around it, and
 * redirects to other origins are not followed.
 *
 * Request interception sees only this tab, so the browser also goes through a
 * forwarder on 127.0.0.1 that refuses the target's other ports, whatever context
 * asks. Chromium binds cookies to the port and scheme of their origin.
 *
 * Requires puppeteer-core + a system Chromium.  ( cd scripts && npm ci --ignore-scripts )
 *
 * config.json schema (all fields optional except baseUrl):
 * {
 *   "baseUrl": "https://target/",
 *   "chromium": "/usr/bin/chromium",            // or env CHROMIUM
 *   "cookies":   [{"name":"auth","value":"b64json:{\"id\":1,\"username\":\"admin\"}"}],
 *   "localStorage": {"token":"x","isLogin":"1"},
 *   "neutralize": { "fields":["response_code","code","errno","ret"], "success":0,
 *                   "flags":{"success":true,"message":"ok"} },
 *   "forward": true,                            // forward real req then rewrite code; false = offline stub
 *   "apiHosts": ["https://api.target:8443"],    // operator-approved API origins of the target (scheme://host[:port],
 *                                               // no wildcard). Gets the cookies; does NOT widen the task scope.
 *   "loginUrlPattern": "/login",               // navigations matching this are suppressed as a fallback
 *   "stubs": [ {"match":"permission|menu|role", "body": { ...full-feature menu... }} ],
 *   "routes": ["/dashboard","/device", ...],   // from routes.txt or the forged menu
 *   "apiPattern": "/api/|/rest/|/graphql",      // what counts as an API call to record
 *   "proxy": "http://127.0.0.1:8080",           // optional; also HTTP_PROXY / HTTPS_PROXY
 *   "waitUntil": "domcontentloaded",            // prefer over networkidle2 for large SPAs
 *   "routeTimeout": 12000,
 *   "waitMs": 1200, "perRouteMs": 900, "headless": true
 * }
 */
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const net = require('net');
const dns = require('dns');
const tls = require('tls');
const zlib = require('zlib');

const FORWARDER_HEADER = 'x-api-recon-forwarder';
const MAX_HEADERS = 256 * 1024; // as much as Chromium takes
// This machine and the networks around it, not the public Internet.
const INSIDE = new net.BlockList();
for (const [a, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.168.0.0', 16], ['224.0.0.0', 4]]) INSIDE.addSubnet(a, n);
INSIDE.addAddress('168.63.129.16'); // Azure WireServer
INSIDE.addAddress('192.0.0.192'); // Oracle Cloud metadata
for (const [a, n] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
  ['64:ff9b::', 96], ['64:ff9b:1::', 48]]) INSIDE.addSubnet(a, n, 'ipv6');
const isInside = ip => INSIDE.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
// The private networks alone: an internal target may use its internal
// neighbours. The metadata services that sit inside them stay closed.
const PRIVATE = new net.BlockList();
for (const [a, n] of [['10.0.0.0', 8], ['100.64.0.0', 10], ['172.16.0.0', 12], ['192.168.0.0', 16]]) PRIVATE.addSubnet(a, n);
PRIVATE.addSubnet('fc00::', 7, 'ipv6');
const METADATA = new net.BlockList();
METADATA.addAddress('100.100.100.200'); // Alibaba Cloud
METADATA.addAddress('fd00:ec2::254', 'ipv6'); // AWS
const isPrivate = ip => {
  const family = net.isIPv6(ip) ? 'ipv6' : 'ipv4';
  return PRIVATE.check(ip, family) && !METADATA.check(ip, family);
};
const SECRET_HEADER = /cookie|authorization|token|secret|session|api[-_]?key|access[-_]?key|jwt|auth/i;

let puppeteer;
try { puppeteer = require('puppeteer-core'); }
catch (e) { console.error("[!] run `npm ci --ignore-scripts` in the scripts/ dir first (needs puppeteer-core)"); process.exit(1); }

function loadCfg(p) {
  const c = JSON.parse(fs.readFileSync(p, 'utf8'));
  c.baseUrl || (() => { throw new Error("config.baseUrl required"); })();
  const base = new URL(c.baseUrl);
  if (!/^https?:$/.test(base.protocol) || base.username || base.password)
    throw new Error('config.baseUrl must be http(s) without embedded credentials');
  const hosts = c.apiHosts || [];
  if (!Array.isArray(hosts)) throw new Error('config.apiHosts must be a list of origins');
  c.apiHosts = hosts.map(h => {
    if (typeof h !== 'string' || !/^https?:\/\/[^\s\/\\?#@*]+\/?$/i.test(h))
      throw new Error(`config.apiHosts: "${h}" is not an origin (scheme://host[:port], no wildcard)`);
    return new URL(h).origin;
  });
  c.chromium = c.chromium || process.env.CHROMIUM || '/usr/bin/chromium';
  c.neutralize = c.neutralize || { fields: ['response_code', 'code', 'errno', 'ret', 'status'], success: 0, flags: { success: true } };
  c.forward = c.forward !== false;
  c.apiPattern = new RegExp(c.apiPattern || '/api/|/rest/|/service/|/graphql|/gateway/');
  c.loginUrlPattern = c.loginUrlPattern || '/login';
  c.routes = c.routes || ['/'];
  c.waitMs = c.waitMs || 1200; c.perRouteMs = c.perRouteMs || 900;
  c.headless = c.headless !== false;
  c.waitUntil = c.waitUntil || 'domcontentloaded';
  c.routeTimeout = c.routeTimeout || 12000;
  c.captureResponses = c.captureResponses !== false; // record response body samples (forward mode)
  c.recordWs = c.recordWs !== false;                 // record WebSocket frames + SSE endpoints
  c.respMax = c.respMax || 600;                       // truncation length for captured bodies
  c.proxy = c.proxy || process.env.HTTP_PROXY || process.env.HTTPS_PROXY || process.env.http_proxy || process.env.https_proxy || '';
  (c.stubs || []).forEach(s => s._re = new RegExp(s.match));
  return c;
}

function cookieValue(v) {
  if (typeof v === 'string' && v.startsWith('b64json:'))
    return Buffer.from(v.slice(8)).toString('base64');
  if (typeof v === 'string' && v.startsWith('json:'))
    return v.slice(5);
  return v;
}

function neutralize(txt, n) {
  try {
    const j = JSON.parse(txt);
    if (j && typeof j === 'object') {
      for (const f of n.fields) if (f in j) j[f] = n.success;
      Object.assign(j, n.flags || {});
      return JSON.stringify(j);
    }
  } catch (e) {}
  return txt;
}

// http(s) or ws(s) origin of a URL, with ws counted as http; null for anything else.
function originOf(u) {
  try {
    const x = new URL(u);
    return /^(https?|wss?):$/.test(x.protocol) ? x.origin.replace(/^ws/, 'http') : null;
  } catch (e) { return null; }
}

function proxyAuth(p) {
  return p.username
    ? { 'proxy-authorization': 'Basic ' + Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64') }
    : {};
}

// Everything the browser sends passes here, also what request interception does
// not see (new tabs, prerender, sockets of workers): refused() keeps it off the
// target's other ports. Proxy-Authorization is added towards the real proxy and
// nowhere else; Chromium refuses a proxy URL with credentials, and
// page.authenticate would also answer a 401 of the target with them. It takes
// only proxy requests (absolute http URL or CONNECT).
async function startForwarder(upstream, refused, own, blockedLocal, target) {
  if (upstream && upstream.protocol !== 'http:') throw new Error('the proxy must be http://');
  const bare = h => h.replace(/^\[|\]$/g, '');
  // Behind a proxy Chromium no longer keeps a page away from this machine and its
  // network. Without an upstream proxy that decides, the forwarder does: on the
  // resolved address, which is the one it then connects to. own: "host:port" of
  // the target and of apiHosts, which the operator chose.
  const guard = (name, port) => {
    if (own.has(`${name}:${port}`)) return {};
    return {
      lookup: (host, options, done) => dns.lookup(host, options, (err, address, family) => {
        const all = Array.isArray(address) ? address.map(x => x.address) : [address];
        if (!err && all.some(closed)) return done(Object.assign(new Error('local or private address refused'), { inside: true }));
        done(err, address, family);
      }),
    };
  };
  // As Chromium does: a page may reach what is no closer to this machine than its
  // own server. A target whose addresses are all private opens the private
  // networks; loopback, link-local and metadata services stay closed.
  const home = upstream ? [] : await dns.promises.lookup(bare(target), { all: true }).then(l => l.map(x => x.address), () => []);
  const internal = home.length > 0 && home.every(isPrivate);
  const closed = ip => isInside(ip) && !(internal && isPrivate(ip));
  // A literal address is never looked up.
  const denied = (name, port) => !own.has(`${name}:${port}`) && net.isIP(bare(name)) !== 0 && closed(bare(name));
  // Says that an error page comes from here, not from the server.
  const failure = (res, status, why) => {
    if (res.headersSent) return res.destroy();
    res.writeHead(status, { [FORWARDER_HEADER]: why.replace(/[^\x20-\x7e]/g, ' ').slice(0, 200) });
    res.end();
  };
  const to = upstream && { agent: false, host: bare(upstream.hostname), port: upstream.port || 80 };
  const auth = upstream ? proxyAuth(upstream) : {};
  const sockets = new Set();
  const track = s => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => s.destroy()); };
  const server = http.createServer({ maxHeaderSize: MAX_HEADERS }, (req, res) => {
    let u;
    try { u = new URL(req.url); } catch (e) {}
    if (!u || u.protocol !== 'http:') return failure(res, 400, 'not a proxy request');
    if (refused(u.href)) return failure(res, 403, 'another port of the target');
    const port = u.port || '80';
    const local = () => { blockedLocal(u.href); failure(res, 403, 'local or private address'); };
    if (!upstream && denied(u.hostname, port)) return local();
    const headers = Object.assign({}, req.headers, auth);
    delete headers['proxy-connection'];
    if (!upstream) delete headers['proxy-authorization'];
    const options = upstream
      ? Object.assign({}, to, { method: req.method, path: u.href, headers })
      : { agent: false, ...guard(u.hostname, port), host: bare(u.hostname), port, method: req.method, path: u.pathname + u.search, headers };
    const out = http.request(Object.assign({ maxHeaderSize: MAX_HEADERS }, options), r => {
      delete r.headers[FORWARDER_HEADER];
      try { res.writeHead(r.statusCode, r.headers); } catch (e) { r.destroy(); return failure(res, 502, e.message); }
      r.pipe(res);
      // a truncated answer ends here too, instead of leaving the browser waiting
      r.on('close', () => { if (!r.complete) res.destroy(); });
    });
    out.on('error', e => (e.inside ? local() : failure(res, 502, e.message)));
    res.on('close', () => out.destroy());
    req.pipe(out);
  });
  server.on('connection', track);
  server.on('connect', (req, client, head) => {
    const end = status => client.end(`HTTP/1.1 ${status} Refused\r\n\r\n`);
    let u;
    try { u = new URL('http://' + req.url); } catch (e) { return end(400); }
    const port = u.port || '80';
    if (refused(`http://${u.hostname}:${port}`, port)) return end(403);
    const local = () => { blockedLocal(`http://${u.hostname}:${port}`); end(403); };
    if (!upstream && denied(u.hostname, port)) return local();
    const join = (socket, first) => {
      track(socket);
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (first && first.length) client.write(first);
      if (head.length) socket.write(head);
      socket.pipe(client);
      client.pipe(socket);
      client.on('close', () => socket.destroy());
      socket.on('close', () => client.destroy());
    };
    if (!upstream) {
      const socket = net.connect({ port: Number(port), host: bare(u.hostname), ...guard(u.hostname, port) }, () => join(socket));
      socket.on('error', e => (e.inside ? local() : client.destroy()));
      return;
    }
    const out = http.request(Object.assign({}, to, { method: 'CONNECT', path: req.url, headers: Object.assign({ host: req.url }, auth) }));
    out.on('connect', (res, socket, first) => {
      if (res.statusCode === 200) return join(socket, first);
      socket.destroy();
      end(res.statusCode);
    });
    out.on('error', () => client.destroy());
    out.end();
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => { for (const s of sockets) s.destroy(); server.close(); },
  };
}

// One request, no redirect following. With a proxy every byte goes through it: a
// proxy that cannot be used is an error, never a direct connection.
function send(target, method, headers, body, proxy) {
  return new Promise((resolve, reject) => {
    const u = new URL(target);
    u.hash = '';
    const secure = u.protocol === 'https:';
    const h = Object.assign({}, headers);
    for (const k of ['host', 'connection', 'content-length', 'accept-encoding', 'proxy-authorization']) delete h[k];
    h.host = u.host;
    h['accept-encoding'] = 'identity';
    if (body != null) h['content-length'] = Buffer.byteLength(body);

    let timer, request, tunnel;
    const fail = e => { clearTimeout(timer); if (request) request.destroy(); if (tunnel) tunnel.destroy(); reject(e); };
    timer = setTimeout(() => fail(new Error('request timed out')), 30000);
    const onResponse = res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('error', fail);
      res.on('end', () => {
        clearTimeout(timer);
        let buf = Buffer.concat(chunks);
        const enc = res.headers['content-encoding'];
        try {
          if (enc === 'gzip') buf = zlib.gunzipSync(buf);
          else if (enc === 'br') buf = zlib.brotliDecompressSync(buf);
          else if (enc === 'deflate') buf = zlib.inflateSync(buf);
        } catch (e) {}
        if (tunnel) tunnel.destroy();
        resolve({ status: res.statusCode, headers: res.headers, text: buf.toString('utf8') });
      });
    };
    const go = (mod, options) => {
      request = mod.request(Object.assign({ maxHeaderSize: MAX_HEADERS }, options), onResponse);
      request.on('error', fail);
      request.end(body != null ? body : undefined);
    };
    const direct = { protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || (secure ? 443 : 80), path: u.pathname + u.search, method, headers: h };

    try {
      // agent: false, or NODE_USE_ENV_PROXY would apply the proxy a second time.
      if (!proxy) return go(secure ? https : http, Object.assign({ agent: false }, direct));
      const p = new URL(proxy.includes('://') ? proxy : 'http://' + proxy);
      if (p.protocol !== 'http:') throw new Error('unsupported proxy scheme ' + p.protocol);
      const via = { agent: false, host: p.hostname.replace(/^\[|\]$/g, ''), port: p.port || 80 };
      const auth = proxyAuth(p);
      if (!secure) return go(http, Object.assign({}, via, { path: u.href, method, headers: Object.assign({}, h, auth) }));
      const authority = `${u.hostname}:${u.port || 443}`;
      const connect = http.request(Object.assign({}, via, { method: 'CONNECT', path: authority, headers: Object.assign({ host: authority }, auth) }));
      request = connect;
      connect.on('error', fail);
      connect.on('connect', (res, socket) => {
        tunnel = socket;
        if (res.statusCode !== 200) return fail(new Error('proxy refused CONNECT: ' + res.statusCode));
        const name = direct.hostname;
        go(https, Object.assign({}, direct, {
          createConnection: () => tls.connect({ socket, servername: net.isIP(name) ? undefined : name }),
        }));
      });
      connect.end();
    } catch (e) { fail(e); }
  });
}

(async () => {
  const cfg = loadCfg(process.argv[2] || 'config.json');
  const origin = new URL(cfg.baseUrl).origin;
  const host = new URL(cfg.baseUrl).hostname;
  const rec = [];           // {m,u,b,resp,ct}
  const chunks = new Set();
  const ws = [];            // {url,dir,data}  WebSocket frames
  const sse = new Set();    // SSE (text/event-stream) endpoints
  const thirdParty = new Set();  // "METHOD url" of API calls to other origins
  const blocked = new Set();     // "METHOD url" of requests that were not sent
  const allowed = new Set([origin, ...cfg.apiHosts]);
  // 'target' may receive credentials; 'sibling' is the target's host name on
  // another port or scheme, which the browser would send the cookies to.
  const classify = u => {
    const o = originOf(u);
    if (o === null) return 'other';
    if (allowed.has(o)) return 'target';
    return new URL(u).hostname === host ? 'sibling' : 'third';
  };

  let proxy = null;
  if (cfg.proxy) {
    try { proxy = new URL(cfg.proxy.includes('://') ? cfg.proxy : 'http://' + cfg.proxy); }
    catch (e) { throw new Error('the proxy address cannot be parsed'); } // never print it: it may hold a password
  }
  // A CONNECT names no scheme, so for it the port alone decides.
  const ports = new Set([...allowed].map(o => new URL(o)).filter(x => x.hostname === host)
    .map(x => x.port || (x.protocol === 'https:' ? '443' : '80')));
  const forwarder = await startForwarder(proxy, (url, connectPort) => {
    const no = connectPort ? new URL(url).hostname === host && !ports.has(connectPort) : classify(url) === 'sibling';
    if (no) blocked.add('NET ' + url.split('?')[0]);
    return no;
  }, new Set([...allowed].map(o => new URL(o)).map(x => `${x.hostname}:${x.port || (x.protocol === 'https:' ? '443' : '80')}`)),
  url => blocked.add('LOCAL ' + url.split('?')[0]), host);
  const launchArgs = ['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors',
    // a cookie goes back only to the port and scheme it was set for
    '--enable-features=EnablePortBoundCookies,EnableSchemeBoundCookies',
    '--disable-shared-workers', // their requests would skip the interception
    // <-loopback>: no address skips the forwarder, not even localhost or link-local
    `--proxy-server=${forwarder.url}`, '--proxy-bypass-list=<-loopback>',
    // UDP does not pass through an HTTP proxy: without this WebRTC goes out directly
    '--webrtc-ip-handling-policy=disable_non_proxied_udp'];
  // The browser gets its proxy from the arguments: no credentials in its environment.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(https?|all)_proxy$/i.test(k)));
  const browser = await puppeteer.launch({
    executablePath: cfg.chromium, headless: cfg.headless ? 'new' : false,
    args: launchArgs, env
  });
  const page = await browser.newPage();

  // ---- WebSocket frame capture via CDP (fetch/XHR interception can't see WS) ----
  if (cfg.recordWs) {
    try {
      const cdp = await page.target().createCDPSession();
      await cdp.send('Network.enable');
      const wsUrl = {}; // requestId -> url
      cdp.on('Network.webSocketCreated', e => { wsUrl[e.requestId] = e.url; });
      const onFrame = dir => e => {
        const p = e.response && e.response.payloadData;
        if (p != null) ws.push({ url: (wsUrl[e.requestId] || '').replace(origin, ''), dir, data: String(p).slice(0, cfg.respMax) });
      };
      cdp.on('Network.webSocketFrameSent', onFrame('send'));
      cdp.on('Network.webSocketFrameReceived', onFrame('recv'));
    } catch (e) { console.log('[ws] CDP capture unavailable:', e.message); }
  }

  // inject localStorage in documents of the target origin only, never in third-party frames
  if (cfg.localStorage) {
    await page.evaluateOnNewDocument((kv, only) => {
      try {
        if (location.origin !== only) return;
        for (const k in kv) localStorage.setItem(k, kv[k]);
      } catch (e) {}
    }, cfg.localStorage, origin);
  }
  // WebSockets and popups are not covered by request interception: refuse the
  // sockets towards another port or scheme of the target, and open no popup.
  await page.exposeFunction('__reconBlocked', u => { blocked.add(String(u).slice(0, 300)); });
  await page.evaluateOnNewDocument((name, ok) => {
    const note = what => { try { window.__reconBlocked(what); } catch (e) {} };
    const denied = u => {
      try {
        const x = new URL(u, location.href);
        if (x.hostname !== name || ok.includes(x.origin.replace(/^ws/, 'http'))) return false;
        note('OPEN ' + x.href);
        return true;
      } catch (e) { return false; }
    };
    const WS = window.WebSocket;
    if (WS) {
      const guarded = new Proxy(WS, {
        construct(T, a) {
          if (denied(a[0])) throw new DOMException('blocked by api-recon', 'SecurityError');
          return Reflect.construct(T, a);
        },
      });
      // or new WebSocket.prototype.constructor(...) would reach the original
      Object.defineProperty(WS.prototype, 'constructor', { value: guarded });
      window.WebSocket = guarded;
    }
    window.open = u => { note('POPUP ' + String(u || '')); return null; };
  }, host, [...allowed]);
  // fallback: block full-page navigations to the login url
  await page.evaluateOnNewDocument((pat) => {
    const bad = u => { try { return String(u).indexOf(pat) >= 0; } catch (e) { return false; } };
    try {
      const d = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
      Object.defineProperty(Location.prototype, 'href', { configurable: true,
        get() { return d.get.call(this); },
        set(v) { if (bad(v)) return; return d.set.call(this, v); } });
      const a = Location.prototype.assign, r = Location.prototype.replace;
      Location.prototype.assign = function (v) { if (bad(v)) return; return a.call(this, v); };
      Location.prototype.replace = function (v) { if (bad(v)) return; return r.call(this, v); };
    } catch (e) {}
  }, cfg.loginUrlPattern);

  await page.setBypassServiceWorker(true); // a service worker would answer outside the interception
  await page.setRequestInterception(true);
  page.on('request', async (req) => {
    const u = req.url(), m = req.method();
    if (/\.js(\?|$)/.test(u) && /\/assets\/|\/static\/|\/js\//.test(u)) chunks.add(u.split('/').pop());

    const where = classify(u);
    if (where === 'sibling') { blocked.add(m + ' ' + u.split('?')[0]); return req.abort('blockedbyclient'); }

    // suppress fallback login navigations (after the app has bootstrapped)
    if (req.isNavigationRequest() && req.frame() === page.mainFrame()
        && u.includes(cfg.loginUrlPattern) && rec.length > 3) {
      return req.respond({ status: 204, body: '' });
    }
    // another origin: listed apart, never replayed, no credentials of ours
    if (where === 'third') {
      if (cfg.apiPattern.test(u)) {
        thirdParty.add(m + ' ' + u.split('?')[0]);
        const stub = (cfg.stubs || []).find(s => s._re.test(u));
        if (stub) return req.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(stub.body) });
        if (!cfg.forward) return req.respond({ status: 200, contentType: 'application/json',
          body: neutralize('{"data":{},"list":[],"total":0}', cfg.neutralize) });
      }
      const all = req.headers();
      const clean = Object.fromEntries(Object.entries(all).filter(([k]) => !SECRET_HEADER.test(k)));
      return Object.keys(clean).length === Object.keys(all).length ? req.continue() : req.continue({ headers: clean });
    }
    // a preflight stays with the browser: replayed, its answer would lose the CORS headers
    if (where === 'other' || m === 'OPTIONS' || !cfg.apiPattern.test(u)) return req.continue();

    // by origin, not by text: https://t:8443 is not a path under https://t
    const entry = { m, u: (u.startsWith(origin + '/') ? u.slice(origin.length) : u).split('?')[0], full: u, b: req.postData() ? req.postData().slice(0, 400) : null };
    rec.push(entry);

    // explicit stubs (menu / permission forgery) win
    const stub = (cfg.stubs || []).find(s => s._re.test(u));
    if (stub) return req.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(stub.body) });

    // SSE: forwarding a text/event-stream would hang the handler — record + short-circuit
    const accept = (req.headers().accept || '');
    if (/text\/event-stream/.test(accept)) { sse.add(entry.u); return req.respond({ status: 200, contentType: 'application/json', body: '{}' }); }

    if (!cfg.forward) {
      return req.respond({ status: 200, contentType: 'application/json',
        body: neutralize('{"data":{},"list":[],"total":0}', cfg.neutralize) });
    }
    // forward real request, then rewrite the unauthorized code field
    try {
      const headers = Object.assign({}, req.headers());
      if (cfg.cookies) headers.cookie = cfg.cookies.map(c => `${c.name}=${cookieValue(c.value)}`).join('; ');
      const r = await send(u, m, headers, (m !== 'GET' && m !== 'HEAD') ? req.postData() : undefined, cfg.proxy);
      entry.status = r.status; // the real one: the browser is told 200 below
      // the server's own CORS answer, or the page cannot read a cross-origin reply
      const cors = Object.fromEntries(Object.entries(r.headers).filter(([k]) => k.startsWith('access-control-')));
      if (cfg.captureResponses) { entry.resp = r.text.slice(0, cfg.respMax); entry.ct = r.headers['content-type'] || ''; }
      if (r.status >= 300 && r.status < 400 && r.headers.location) {
        const next = new URL(r.headers.location, u).href;
        entry.redirect = next;
        // same target: the browser follows and the next hop is checked again
        if (classify(next) === 'target') return req.respond({ status: r.status, headers: { ...cors, location: next }, body: '' });
        (classify(next) === 'sibling' ? blocked : thirdParty).add('REDIRECT ' + next.split('?')[0]);
        return req.abort('blockedbyclient');
      }
      req.respond({ status: 200, contentType: 'application/json', headers: cors, body: neutralize(r.text, cfg.neutralize) });
    } catch (e) {
      // no invented answer: the call failed and the result says so
      entry.forward_error = String(e.message || e).slice(0, 200);
      req.abort('failed');
    }
  });

  // set auth cookies
  if (cfg.cookies) {
    for (const c of cfg.cookies)
      // by URL, not by domain: a host-only cookie, so subdomains never get it
      // sourceScheme and sourcePort: without them a target on an unusual port loses its cookie
      await page.setCookie({ name: c.name, value: cookieValue(c.value), url: cfg.baseUrl, path: c.path || '/',
        secure: origin.startsWith('https:'), sourceScheme: origin.startsWith('https:') ? 'Secure' : 'NonSecure',
        sourcePort: Number(new URL(origin).port) || (origin.startsWith('https:') ? 443 : 80) });
  }

  // boot
  // Said on screen: a page that lost its scripts otherwise looks like one with no API.
  const warnLocal = () => {
    const hosts = [...new Set([...blocked].filter(x => x.startsWith('LOCAL '))
      .map(x => new URL(x.slice(6))).map(u => `${u.hostname}:${u.port || 80}`))];
    if (hosts.length) console.error(`[!] refused as local or private addresses, so the page may be incomplete: ${hosts.join(' ')}. `
      + 'If the operator\'s scope covers such a host and the page needs it, add its origin to apiHosts: '
      + 'this also sends the cookies to it on API calls.');
  };
  const giveUp = async why => {
    console.error(`[!] ${why}: nothing was harvested`);
    if (blocked.size) console.error(`[!] blocked: ${[...blocked].join(' ')}`);
    warnLocal();
    await browser.close();
    forwarder.close();
    process.exit(2);
  };
  let first;
  try {
    first = await page.goto(cfg.baseUrl, { waitUntil: cfg.waitUntil, timeout: 45000 });
  } catch (e) {
    // a slow page that is already there goes on; anything else did not open
    if (e.name !== 'TimeoutError' || !String(page.url()).startsWith(origin)) return giveUp(`the first page did not open (${e.message})`);
    console.log('[goto]', e.message);
  }
  const firstStatus = first ? first.status() : 0;
  if (firstStatus === 407) return giveUp('the proxy refused its credentials (407)');
  const ownError = first && first.headers()[FORWARDER_HEADER];
  if (ownError) return giveUp(`the local forwarder could not fetch the first page (${ownError}); the target did not answer HTTP ${firstStatus}`);
  await new Promise(r => setTimeout(r, cfg.waitMs));
  const shell = await page.evaluate(() => ({
    url: location.href,
    loginForm: !!document.querySelector('input[type=password]'),
    links: [...document.querySelectorAll('a[href^="/"]')].map(a => a.getAttribute('href'))
  }));
  console.log(`[*] after boot: url=${shell.url}  loginForm=${shell.loginForm}`);
  if (shell.loginForm) console.log('[!] still on login — recheck render-gate facts (cookies/localStorage) in config');

  // discovered menu links extend the route list
  const routes = [...new Set([...cfg.routes, ...shell.links.filter(h => h && h.length > 1)])];
  const perRoute = {};
  for (const rt of routes) {
    const before = rec.length;
    try { await page.goto(origin + rt, { waitUntil: cfg.waitUntil, timeout: cfg.routeTimeout }); } catch (e) {}
    await new Promise(r => setTimeout(r, cfg.perRouteMs));
    const fresh = [...new Set(rec.slice(before).map(r => r.m + ' ' + r.u))];
    perRoute[rt] = fresh;
  }

  // An error page with no call on the target is a failure; what was seen of other
  // origins is still written, so the operator learns what apiHosts may need.
  const noApi = firstStatus >= 400 && !rec.length;
  if (noApi && !thirdParty.size && !ws.length && !blocked.size)
    return giveUp(`the first page answered HTTP ${firstStatus} and no API call followed`);
  const uniq = [...new Set(rec.map(r => r.m + ' ' + r.u))].sort();
  const wsUniq = [...new Set(ws.map(f => f.url))].filter(Boolean).sort();
  const outdir = path.dirname(process.argv[2] || '.');
  fs.writeFileSync(path.join(outdir, 'runtime_api.json'),
    JSON.stringify({ shell, uniq, perRoute, rec, ws, wsEndpoints: wsUniq, sse: [...sse],
      third_party: [...thirdParty].sort(), blocked: [...blocked].sort() }, null, 2));

  // merge with static
  let merged = new Set(uniq.map(x => x.split(' ')[1]));
  const staticFile = path.join(outdir, 'api_static.txt');
  if (fs.existsSync(staticFile)) fs.readFileSync(staticFile, 'utf8').split('\n').filter(Boolean).forEach(p => merged.add(p));
  fs.writeFileSync(path.join(outdir, 'api_merged.txt'), [...merged].sort().join('\n'));

  console.log(`[+] runtime endpoints (with method): ${uniq.length}`);
  console.log(`[+] chunks seen at runtime: ${chunks.size}`);
  if (cfg.recordWs) console.log(`[+] websocket endpoints: ${wsUniq.length} (${ws.length} frames) | SSE endpoints: ${sse.size}`);
  if (cfg.captureResponses) console.log(`[+] response bodies captured for ${rec.filter(r => r.resp != null).length}/${rec.length} calls`);
  console.log(`[+] merged unique paths: ${merged.size}  -> api_merged.txt`);
  const failed = rec.filter(r => r.forward_error).length;
  if (failed) console.log(`[!] forwarding failed for ${failed} call(s) -> forward_error in runtime_api.json`);
  const skipped = [...new Set([...thirdParty, ...blocked].filter(x => !/^(POPUP|LOCAL) /.test(x))
    .map(x => originOf(x.split(' ')[1])).filter(Boolean))];
  warnLocal();
  if (skipped.length) console.log(`[!] other origins, not sent any credential (add to apiHosts only if the operator's scope covers them): ${skipped.join(' ')}`);
  console.log(`[+] full detail -> runtime_api.json (per-route + bodies + ws frames + sse)`);
  if (noApi) {
    console.error(`[!] the first page answered HTTP ${firstStatus} and no API call reached the target: check third_party and blocked in runtime_api.json`);
    process.exitCode = 2;
  }
  await browser.close();
  forwarder.close();
})().catch(e => { console.error('[!]', e.message); process.exit(1); });
