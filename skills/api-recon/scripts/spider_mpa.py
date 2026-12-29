#!/usr/bin/env python3
"""
spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "k=v; k2=v2"] [--max 200] [--depth 4]

Reference template — not a turnkey product. Adjust --exclude, cookie, depth/max and other same-domain policies for the target before running.

Fallback for NON-SPA targets (traditional server-rendered MPAs: Django/Rails/PHP/
JSP, classic admin panels). When there is no JS endpoint bundle, the API surface
lives in HTML <form action>, <a href>, and inline-JS ajax urls. This BFS-crawls
the same origin and extracts:
  - forms.txt : METHOD action  [param1, param2, ...]   (the real "endpoints")
  - links.txt : every same-origin URL reached
  - api_inline.txt : url-ish strings found in inline <script> / onclick (fetch/ajax)
  - external.txt : redirects, form actions and inline URLs on other origins

Requests, and so the cookie, go only to the origin of BASE_URL: same scheme,
host and port. Every redirect is checked like a link before it is followed.

Stdlib only. Same-origin, bounded, polite. Provide --cookie for an authed crawl.
"""
import sys, os, re, ssl, argparse, ipaddress, urllib.request, urllib.parse, urllib.error, time
from html.parser import HTMLParser
from collections import deque

CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
UA = "Mozilla/5.0 (spa-api-recon spider)"
SKIP_EXT = re.compile(r'\.(css|png|jpe?g|gif|svg|ico|woff2?|ttf|pdf|zip|mp4|webp|js)(\?|$)', re.I)
API_HINT = re.compile(r'/(?:api|rest|service|ajax|action|do|rpc|graphql|v\d|admin|backend)\b', re.I)

DEFAULT_PORTS = {"http": 80, "https": 443}

def clean(href):
    # As browsers do: drop surrounding blanks and embedded tabs and newlines.
    return re.sub(r"[\t\r\n]", "", href.strip())

def origin_of(url):
    """(scheme, host, port) of an http(s) URL; None when it is anything else,
    carries credentials or could be read in two ways."""
    try:
        u = urllib.parse.urlsplit(url)
        host, port = u.hostname, u.port
    except ValueError:
        return None
    if u.scheme not in DEFAULT_PORTS or not host or "@" in u.netloc:
        return None
    if "\\" in url.split("?")[0].split("#")[0] or any(c <= " " for c in u.netloc):
        return None
    if ":" in host:
        try: host = ipaddress.ip_address(host).compressed
        except ValueError: return None
    return (u.scheme, host, port if port is not None else DEFAULT_PORTS[u.scheme])

def resolve(page_url, href):
    try: return urllib.parse.urljoin(page_url, clean(href))
    except ValueError: return None

def relative(url):
    u = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(("", "", u.path, u.query, ""))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the crawler decides, hop by hop

OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=CTX))

def fetch(url, cookie):
    """(html, content type, redirect location or None)"""
    h = {"User-Agent": UA}
    if cookie: h["Cookie"] = cookie
    try:
        with OPENER.open(urllib.request.Request(url, headers=h), timeout=20) as r:
            ct = r.headers.get("Content-Type", "")
            if "html" not in ct and "xml" not in ct: return "", ct, None
            return r.read().decode("utf-8", "ignore"), ct, None
    except urllib.error.HTTPError as e:
        return "", "", e.headers.get("Location") if 300 <= e.code < 400 else None
    except Exception:
        return "", "", None

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts, self.inline = [], [], []
        self.forms, self._cur = [], None
        self._in_script = False
        self.base = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"): self.links.append(a["href"])
        elif tag == "base" and a.get("href") and self.base is None: self.base = a["href"]
        elif tag == "script":
            self._in_script = True
            if a.get("src"): self.scripts.append(a["src"])
        elif tag == "form":
            self._cur = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "params": []}
        elif tag in ("input", "select", "textarea", "button") and self._cur is not None:
            n = a.get("name")
            if n: self._cur["params"].append(n)
        # ajax-ish handlers
        for v in a.values():
            for m in re.findall(r'''["'](/[^"']{2,120})["']''', v or ""):
                if API_HINT.search(m): self.inline.append(m)
    def handle_endtag(self, tag):
        if tag == "script": self._in_script = False
        elif tag == "form" and self._cur is not None:
            self.forms.append(self._cur); self._cur = None
    def handle_data(self, data):
        if self._in_script and data:
            for m in re.findall(r'''["'`](/[A-Za-z0-9_\-./{}$:?=&]{2,120})["'`]''', data):
                if API_HINT.search(m): self.inline.append(m)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base"); ap.add_argument("outdir")
    ap.add_argument("--cookie", default=""); ap.add_argument("--max", type=int, default=200)
    ap.add_argument("--depth", type=int, default=4); ap.add_argument("--delay", type=float, default=0.1)
    ap.add_argument("--include", default=""); ap.add_argument("--exclude", default="logout|signout|delete|remove|destroy")
    args = ap.parse_args()
    base = args.base if "://" in args.base else "https://" + args.base
    os.makedirs(args.outdir, exist_ok=True)
    base = clean(base)
    origin = origin_of(base)
    if origin is None:
        sys.exit("[!] BASE_URL must be a plain http(s) address without embedded credentials")
    scheme, netloc = origin[0], urllib.parse.urlsplit(base).netloc
    inc = re.compile(args.include) if args.include else None
    exc = re.compile(args.exclude, re.I) if args.exclude else None

    def same_origin(url):
        # Rebuilt on the authority of BASE_URL: what is requested is what was checked.
        if url is None or origin_of(url) != origin: return None
        u = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((scheme, netloc, u.path, u.query, ""))

    def wanted(url):
        # --exclude also on the decoded address: /log%6fut is /logout to the server
        return url and not SKIP_EXT.search(url) and not (exc and (exc.search(url) or exc.search(urllib.parse.unquote(url))))

    seen, forms, inline, links, external = set(), {}, set(), set(), set()
    restart = set()
    first = same_origin(base)
    entry = {first}  # BASE_URL and where it redirects: --include does not apply to them
    q = deque([(first, 0)]); seen.add(first)
    n = 0
    while q and n < args.max:
        url, d = q.popleft(); n += 1
        html, ct, location = fetch(url, args.cookie)
        if args.delay: time.sleep(args.delay)
        if location is not None:
            dest = resolve(url, location)
            nxt = same_origin(dest)
            if nxt is None:
                external.add(f"redirect {relative(url) or '/'} -> {dest or location}")
                other = origin_of(dest) if dest else None
                if other and other[1] == origin[1]: restart.add(dest)
            elif wanted(nxt) and nxt not in seen and (url in entry or not inc or inc.search(nxt)):
                if url in entry: entry.add(nxt)
                seen.add(nxt); q.appendleft((nxt, d))  # counts against --max like any page
            continue
        if not html: continue
        p = Page()
        try: p.feed(html)
        except Exception: pass
        links.add(relative(url) or "/")
        page_base = (resolve(url, p.base) if p.base else None) or url
        for f in p.forms:
            act = resolve(page_base, f["action"]) if clean(f["action"]) else url
            if same_origin(act) is None:
                external.add(f"form {f['method']} {act or f['action']}  [{', '.join(sorted(set(f['params'])))}]")
                continue
            key = f["method"] + " " + relative(act)
            forms.setdefault(key, set()).update(f["params"])
        for s in p.inline:
            if s.startswith("//") and same_origin(resolve(url, s)) is None: external.add("inline " + s)
            else: inline.add(s)
        if d < args.depth:
            for href in p.links:
                if href.startswith(("mailto:", "tel:", "javascript:", "#")): continue
                nxt = same_origin(resolve(page_base, href))
                if not wanted(nxt): continue
                if inc and not inc.search(nxt): continue
                if nxt not in seen:
                    seen.add(nxt); q.append((nxt, d + 1))

    with open(os.path.join(args.outdir, "forms.txt"), "w") as fh:
        for k in sorted(forms):
            ps = ", ".join(sorted(forms[k]))
            fh.write(f"{k}  [{ps}]\n")
    open(os.path.join(args.outdir, "links.txt"), "w").write("\n".join(sorted(links)))
    open(os.path.join(args.outdir, "api_inline.txt"), "w").write("\n".join(sorted(inline)))
    open(os.path.join(args.outdir, "external.txt"), "w").write("\n".join(sorted(external)))

    print(f"[+] crawled {n} pages (cap {args.max}, depth {args.depth})")
    print(f"[+] forms (endpoints): {len(forms)}  -> forms.txt")
    print(f"[+] inline ajax urls:  {len(inline)} -> api_inline.txt")
    print(f"[+] pages reached:     {len(links)} -> links.txt")
    if external:
        print(f"[!] other origins, not requested: {len(external)} -> external.txt")
    for dest in sorted(restart):
        print(f"[!] redirected to the same host on another scheme or port; if it is in scope, restart from {dest}")
    if not args.cookie:
        print("[i] no --cookie: only public pages crawled. Pass an authed session cookie for the full surface.")

if __name__ == "__main__":
    main()
