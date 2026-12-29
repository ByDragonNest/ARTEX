"""Origin boundaries of skills/api-recon/scripts/spider_mpa.py, on local servers.

    python3 -m unittest discover -s scripts/skill_tests -p 'test_*.py'
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "skills" / "api-recon" / "scripts" / "spider_mpa.py"

spec = importlib.util.spec_from_file_location("spider_mpa", SCRIPT)
sys.dont_write_bytecode = True  # leave nothing in the skill folder
spider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spider)


class Site:
    """A local server: pages maps a path to HTML, redirects to a Location."""

    def __init__(self, pages=None, redirects=None):
        self.pages, self.redirects, self.seen = pages or {}, redirects or {}, []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.seen.append((self.path, self.headers.get("Cookie")))
                if self.path in site.redirects:
                    self.send_response(302)
                    self.send_header("Location", site.redirects[self.path])
                    self.end_headers()
                    return
                body = site.pages.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write((body or "").encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.other = f"http://localhost:{self.port}"  # another host name, same machine

    def paths(self):
        return [path for path, _ in self.seen]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SpiderTest(unittest.TestCase):
    def site(self, **kwargs):
        site = Site(**kwargs)
        self.addCleanup(site.close)
        return site

    def crawl(self, base, *extra, ok=True, proxy=None):
        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        if proxy:
            env["http_proxy"] = proxy
        run = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), base, out.name, "--cookie", "s=1", "--delay", "0", *extra],
            capture_output=True, text=True, timeout=60, env=env)
        if not ok:
            self.assertNotEqual(run.returncode, 0, run.stdout)
            return run.stderr
        self.assertEqual(run.returncode, 0, run.stderr)
        files = {f.name: f.read_text() for f in Path(out.name).iterdir()}
        files["stdout"] = run.stdout
        return files

    def test_lookalike_addresses_are_never_requested(self):
        other = self.site()
        sibling = self.site()
        target = self.site()
        target.pages["/"] = "".join(f'<a href="{href}">x</a>' for href in (
            f"{target.url}.evil.test/a",                        # longer host name
            f"http://127.0.0.1:{target.port}@localhost:{other.port}/b",  # credentials
            f"{target.url}0/c",                                 # longer port
            f"{sibling.url}/d",                                 # another port
            f"{other.other}/e",
            "/ok",
        ))
        out = self.crawl(target.url + "/")
        self.assertEqual(target.paths(), ["/", "/ok"])
        self.assertEqual(sibling.seen + other.seen, [])
        self.assertNotIn("evil.test", out["links.txt"])

    def test_three_addresses_that_only_look_like_the_target(self):
        # A local proxy plays every host, so a request for any of them is seen.
        web = self.site()
        web.pages["http://target.test/"] = "".join(f'<a href="{href}">x</a>' for href in (
            "http://target.test.other.test/", "http://target.test@other.test/", "http://target.test:8443/", "/ok"))
        self.crawl("http://target.test/", proxy=web.url)
        self.assertEqual(web.paths(), ["http://target.test/", "http://target.test/ok"])

    def test_external_redirect_is_noted_and_gets_no_cookie(self):
        other = self.site(pages={"/collect": "hi"})
        sibling = self.site()
        target = self.site(pages={"/": '<a href="/out">1</a><a href="/port">2</a>'},
                           redirects={"/out": other.other + "/collect", "/port": sibling.url + "/collect"})
        out = self.crawl(target.url + "/")
        self.assertEqual(other.seen + sibling.seen, [])
        self.assertIn(f"redirect /out -> {other.other}/collect", out["external.txt"])
        self.assertIn(f"restart from {sibling.url}/collect", out["stdout"])
        self.assertNotIn("restart from " + other.other, out["stdout"])

    def test_internal_redirects_are_checked_like_links(self):
        target = self.site(
            pages={"/": '<a href="/in">1</a><a href="/bye">2</a><a href="/loop">3</a>',
                   "/dir/page": '<a href="next">n</a>', "/dir/next": "end"},
            redirects={"/in": "/dir/page", "/bye": "/logout", "/loop": "/loop2", "/loop2": "/loop"})
        out = self.crawl(target.url + "/")
        self.assertNotIn("/logout", target.paths())
        self.assertIn("/dir/next", target.paths())  # relative to the final address
        self.assertEqual(target.paths().count("/loop"), 1)
        self.assertEqual({cookie for _, cookie in target.seen}, {"s=1"})
        self.assertIn("/dir/page", out["links.txt"])

    def test_redirects_count_against_max(self):
        target = self.site(redirects={f"/r{i}": f"/r{i + 1}" for i in range(50)})
        self.crawl(target.url + "/r0", "--max", "5")
        self.assertEqual(len(target.seen), 5)

    def test_include_also_applies_to_redirects(self):
        target = self.site(pages={"/app/": '<a href="/app/x">x</a>', "/admin": "a"},
                           redirects={"/": "/app/", "/app/x": "/admin"})
        self.crawl(target.url + "/", "--include", "/app/")
        # The redirect of BASE_URL itself is still followed.
        self.assertEqual(target.paths(), ["/", "/app/", "/app/x"])

    def test_exclude_sees_through_percent_encoding(self):
        target = self.site(pages={"/": '<a href="/log%6fut">1</a><a href="/go">2</a>'},
                           redirects={"/go": "/log%6Fut?x=1"})
        self.crawl(target.url + "/")
        self.assertEqual(target.paths(), ["/", "/go"])

    def test_external_forms_and_base_href(self):
        other = self.site()
        target = self.site()
        target.pages["/"] = (f'<form action="{other.other}/steal" method="post"><input name="pw"></form>'
                             '<form action="/login" method="post"><input name="user"></form>'
                             f'<script>fetch("//localhost:{other.port}/api/x")</script><a href="/sub">s</a>')
        target.pages["/sub"] = f'<base href="{other.other}/"><a href="rel">r</a><form action="act"></form>'
        out = self.crawl(target.url + "/")
        self.assertEqual(other.seen, [])
        self.assertEqual(target.paths(), ["/", "/sub"])
        self.assertEqual(out["forms.txt"], "POST /login  [user]\n")
        self.assertIn(f"form POST {other.other}/steal  [pw]", out["external.txt"])
        self.assertIn(f"form GET {other.other}/act", out["external.txt"])
        self.assertIn(f"inline //localhost:{other.port}/api/x", out["external.txt"])
        self.assertNotIn("localhost", out["api_inline.txt"])

    def test_normal_site_is_crawled_as_before(self):
        target = self.site(pages={"/": '<a href="a?x=1#top">a</a><a href="/b">b</a><a href="/logout">l</a>',
                                  "/a?x=1": '<a href="/b">b</a>', "/b": '<form><input name="q"></form>'})
        out = self.crawl(target.url.replace("http", "HTTP") + "/")
        self.assertEqual(target.paths(), ["/", "/a?x=1", "/b"])
        self.assertEqual(out["links.txt"], "/\n/a?x=1\n/b")
        self.assertEqual(out["forms.txt"], "GET /b  [q]\n")

    def test_base_with_credentials_is_refused(self):
        target = self.site()
        error = self.crawl(f"http://u:p@127.0.0.1:{target.port}/", ok=False)
        self.assertIn("credentials", error)
        self.assertEqual(target.seen, [])

    def test_origin_comparison(self):
        base = spider.origin_of("https://target.example/")
        same = ["https://TARGET.example/x", "HTTPS://target.example:443/x", "https://target.example?q=1"]
        different = [
            "https://target.example.evil.test/", "https://target.example@evil.test/",
            "https://u:p@target.example/", "https://target.example:8443/", "http://target.example/",
            "https://target.example./", "https://evil.test\\@target.example/", "https://target.example\\.evil.test/",
            "https://target.example /", "https://target.example:99999/", "ftp://target.example/",
            "//target.example/", "https:///x", "https://sub.target.example/",
        ]
        for url in same:
            self.assertEqual(spider.origin_of(url), base, url)
        for url in different:
            self.assertNotEqual(spider.origin_of(url), base, url)
        self.assertEqual(spider.origin_of("http://[0:0:0:0:0:0:0:1]/"), spider.origin_of("http://[::1]:80/"))
        self.assertNotEqual(spider.origin_of("http://[::1]:8080/"), spider.origin_of("http://[::1]/"))
        # Tabs and newlines are dropped before the check, as the request drops them.
        page = "https://target.example/"
        self.assertNotEqual(spider.origin_of(spider.resolve(page, "/\t/evil.test/x")), base)
        self.assertNotEqual(spider.origin_of(spider.resolve(page, " ht\ntps://evil.test/")), base)
        self.assertEqual(spider.origin_of(spider.resolve(page, "/a\nb")), base)


if __name__ == "__main__":
    unittest.main()
