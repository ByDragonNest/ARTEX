package traffic

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// rawTLSServer serves every TLS connection with handle. It borrows the
// certificate of an httptest server.
func rawTLSServer(t *testing.T, protos []string, handle func(*tls.Conn)) string {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	ts.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protos})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c.(*tls.Conn))
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "https://localhost:" + port
}

// freshClient opens a connection per request, so that each one is a new CONNECT.
func freshClient(t *testing.T, tr *Traffic, proxyURL string) *http.Client {
	c := proxyClient(t, tr, proxyURL)
	c.Transport.(*http.Transport).DisableKeepAlives = true
	return c
}

func fetch(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// A target quoting "http2" or "malformed" in a broken answer must stay recorded.
func TestMalformedAnswerNeverTunnels(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	base := rawTLSServer(t, nil, func(c *tls.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(req.URL.Path, "/status"):
			_, _ = io.WriteString(c, "http2 protocol error malformed\r\n\r\n")
		case strings.HasPrefix(req.URL.Path, "/header"):
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nhttp2 protocol_error\r\n\r\n")
		default:
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		}
	})
	client := freshClient(t, tr, proxyURL)
	// The path alone must not decide either: it is in the text of a url.Error.
	for i, path := range []string{"/status", "/header", "/status/http2/malformed"} {
		// go-mitmproxy answers 502 or drops the connection.
		if resp, err := client.Get(base + path); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("%s: status %d, want 502", path, resp.StatusCode)
			}
		}
		ok := base + "/ok" + strings.Repeat("x", i)
		if status, body := fetch(t, client, ok); status != 200 || body != "ok" {
			t.Fatalf("%s after %s: %d %q (tunneled?)", ok, path, status, body)
		}
		if n := recordedExchanges(t, tr, "GET", ok); n != 1 {
			t.Fatalf("after %s: %d exchanges recorded, want 1", path, n)
		}
	}
}

// resetH2 is an HTTP/2 server that resets /bad with PROTOCOL_ERROR.
func resetH2(c *tls.Conn) {
	if _, err := io.CopyN(io.Discard, c, int64(len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_ = fr.WriteSettings()
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			if f.PseudoValue("path") == "/bad" {
				_ = fr.WriteRSTStream(f.StreamID, http2.ErrCodeProtocol)
				continue
			}
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: []byte{0x88}, EndStream: true, EndHeaders: true}) // :status 200
		}
	}
}

// h2Get sends one request over a connection of its own. tunneled reports that
// the client saw the target's certificate, which it does not trust. A failed
// request is status 502 or, as go-mitmproxy drops the connection of a reset
// stream, status 0.
func h2Get(t *testing.T, tr *Traffic, proxyURL, target string) (status int, body string, tunneled bool) {
	t.Helper()
	c := freshClient(t, tr, proxyURL)
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	defer c.CloseIdleConnections()
	resp, err := c.Get(target)
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return 0, "", true
	}
	if err != nil {
		return 0, "", false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), false
}

// endWindows makes every open window expire.
func endWindows(tr *Traffic) {
	tr.pass.Range(func(k, _ any) bool { tr.pass.Delete(k); return true })
}

func TestHTTP2ErrorsOpenAtMostTwoWindows(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	base := rawTLSServer(t, []string{"h2"}, resetH2)
	for i := range passthroughPerHost {
		if status, _, tunneled := h2Get(t, tr, proxyURL, base+"/bad"); tunneled || status != 0 && status != 502 {
			t.Fatalf("error %d: status %d, tunneled %v", i, status, tunneled)
		}
		waitFor(t, "the proxy to handle the failure", func() bool { return tr.tunneling("localhost", "") })
		for range 2 {
			if _, _, tunneled := h2Get(t, tr, proxyURL, base+"/ok"); !tunneled {
				t.Fatalf("error %d opened no window", i)
			}
		}
		endWindows(tr)
	}
	// The quota is used up: the failure stays a failure, and recorded traffic
	// keeps flowing through the interception.
	h2Get(t, tr, proxyURL, base+"/bad")
	waitFor(t, "the proxy to handle the failure", func() bool {
		tr.refusedMu.Lock()
		defer tr.refusedMu.Unlock()
		return len(tr.refused) == 1
	})
	if status, _, tunneled := h2Get(t, tr, proxyURL, base+"/ok"); tunneled || status != 200 {
		t.Fatalf("third window: status %d, tunneled %v", status, tunneled)
	}
	if n := recordedExchanges(t, tr, "GET", base+"/ok"); n != 1 {
		t.Fatalf("%d exchanges recorded after the quota, want 1", n)
	}
	status, body, tunneled := h2Get(t, tr, proxyURL, base+"/bad")
	if tunneled || status != 502 || !strings.Contains(body, "quota is used up") {
		t.Fatalf("repeated request: %d %q tunneled=%v, want the reason", status, body, tunneled)
	}
	ws, err := tr.PassthroughWindows("", 10)
	if err != nil || len(ws) != passthroughPerHost {
		t.Fatalf("windows = %+v, %v", ws, err)
	}
	for _, w := range ws {
		if w.Host != "localhost" || w.Connections != 2 || w.ErrorClass != "h2_protocol_error" {
			t.Errorf("window = %+v, want 2 connections to localhost", w)
		}
	}
	// An hour later the quota is free again.
	if _, err := tr.DB().Exec(`UPDATE passthrough_windows SET started_at = started_at - 3601`); err != nil {
		t.Fatal(err)
	}
	tr.refusedMu.Lock()
	tr.refused = nil
	tr.refusedMu.Unlock()
	h2Get(t, tr, proxyURL, base+"/bad")
	waitFor(t, "the proxy to handle the failure", func() bool { return tr.tunneling("localhost", "") })
}

func h2Flow(host string) *mproxy.Flow {
	return &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: host}}}
}

// Random subdomains share the quota of their registrable domain and task.
func TestPassthroughQuotaPerDomain(t *testing.T) {
	tr := openRecorder(t)
	for i := range passthroughPerDomain + 2 {
		tr.maybePassthrough(h2Flow(fmt.Sprintf("r%d.example.co.uk", i)), passthroughHost(fmt.Sprintf("r%d.example.co.uk", i)), "1", protocolErr)
	}
	for task, want := range map[string]int{"1": passthroughPerDomain, "2": 1} {
		if task == "2" {
			tr.maybePassthrough(h2Flow("r99.example.co.uk"), passthroughHost("r99.example.co.uk"), "2", protocolErr)
		}
		if ws, err := tr.PassthroughWindows(task, 100); err != nil || len(ws) != want {
			t.Errorf("task %s: %d windows, %v; want %d", task, len(ws), err, want)
		}
	}
	tr.maybePassthrough(h2Flow("other.co.uk"), passthroughHost("other.co.uk"), "1", protocolErr)
	if !tr.tunneling("other.co.uk", "1") {
		t.Error("another registrable domain has a quota of its own")
	}
}

func TestPassthroughNeverOnRewrittenHosts(t *testing.T) {
	tr := openRecorder(t)
	tr.maybePassthrough(h2Flow("late.test"), passthroughHost("late.test"), "1", protocolErr)
	tr.SetRewriteRules(rewrite.Compile([]rewrite.Rule{{ID: 1, Name: "r", Enabled: true, Phase: rewrite.PhaseRequest,
		Matchers: rewrite.Matchers{Host: "*.test"},
		Actions:  []rewrite.Action{{Type: "set_header", Name: "X-Customer", Value: "v"}}}}, rewrite.Options{}))
	if tr.tunneling("late.test", "1") {
		t.Error("a window open before the rule still tunnels")
	}
	tr.maybePassthrough(h2Flow("rule.test"), passthroughHost("rule.test"), "1", protocolErr)
	tr.SetRewriteRules(nil)
	hooks, loadErrs := CompileHooks([]HookDef{{ID: 1, Name: "h", Enabled: true, Phase: rewrite.PhaseResponse,
		Matchers: rewrite.Matchers{Host: "hook.test"}, Source: "package hook\n\nfunc OnResponse(req *Request, resp *Response) error {\n\treturn nil\n}"}}, nil)
	if len(loadErrs) != 0 {
		t.Fatal(loadErrs)
	}
	tr.SetTamperHooks(hooks)
	tr.maybePassthrough(h2Flow("hook.test"), passthroughHost("hook.test"), "1", protocolErr)
	if ws, err := tr.PassthroughWindows("", 10); err != nil || len(ws) != 1 || ws[0].Host != "late.test" {
		t.Fatalf("windows = %+v, %v; want only the one opened before the rule", ws, err)
	}
}

// exceptAll excepts every host of task 7 until expires.
func exceptAll(expires time.Time) PassthroughException {
	return func(task, _ string) (bool, time.Time, error) { return task == "7", expires, nil }
}

// connect opens a CONNECT through the recording proxy for task and returns the
// TLS connection with whether it reached the target itself.
func connect(t *testing.T, tr *Traffic, proxyURL, task, host string) (*tls.Conn, bool) {
	t.Helper()
	pu, _ := url.Parse(tr.TaskProxyURL(proxyURL, task, false))
	conn, err := net.Dial("tcp", pu.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: host}, Host: host, Header: http.Header{}}
	if pass, ok := pu.User.Password(); ok {
		req.SetBasicAuth(pu.User.Username(), pass)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil || resp.StatusCode != 200 {
		return nil, false
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		return nil, false
	}
	// The interception shows its own certificate, issued by the proxy's CA.
	return tc, !strings.Contains(tc.ConnectionState().PeerCertificates[0].Issuer.String(), "mitmproxy")
}

func closedSoon(t *testing.T, c *tls.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the tunnel is still open: %v", err)
	}
}

func TestPassthroughException(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	name, _, _ := net.SplitHostPort(host)
	tr.SetPassthroughExceptions(exceptAll(time.Time{}))

	for _, task := range []string{"8", ""} {
		if _, tunneled := connect(t, tr, proxyURL, task, host); tunneled {
			t.Fatalf("task %q has no exception", task)
		}
	}
	first, tunneled := connect(t, tr, proxyURL, "7", host)
	if !tunneled {
		t.Fatal("excepted host was intercepted")
	}
	if _, tunneled = connect(t, tr, proxyURL, "7", host); !tunneled {
		t.Fatal("excepted host was intercepted")
	}
	ws, err := tr.PassthroughWindows("7", 10)
	if err != nil || len(ws) != 1 || ws[0].Connections != 2 || ws[0].ErrorClass != passthroughException || ws[0].Host != name {
		t.Fatalf("windows = %+v, %v; want 2 counted connections", ws, err)
	}
	tr.ClosePassthroughExceptions("7", name) // revoked
	closedSoon(t, first)

	// Expiry closes the tunnel too.
	tr.SetPassthroughExceptions(exceptAll(time.Now().Add(time.Second)))
	short, tunneled := connect(t, tr, proxyURL, "7", host)
	if !tunneled {
		t.Fatal("excepted host was intercepted")
	}
	closedSoon(t, short)

	tr.SetPassthroughExceptions(func(string, string) (bool, time.Time, error) { return true, time.Time{}, errors.New("store down") })
	if _, tunneled := connect(t, tr, proxyURL, "7", host); tunneled {
		t.Fatal("an unreadable exception list must intercept")
	}
}

// A tunnel, of a window or of an exception, leaves this host like any captured
// connection: bans, global proxy, the sandbox egress leg and a pinned dial.
func TestTunnelsKeepTheEgressControls(t *testing.T) {
	for _, kind := range []string{"window", "exception"} {
		t.Run(kind, func(t *testing.T) {
			tr, _, proxyURL := startProxy(t)
			allow := func(hosts ...string) {
				if kind == "exception" {
					tr.SetPassthroughExceptions(func(string, string) (bool, time.Time, error) { return true, time.Time{}, nil })
					return
				}
				for _, h := range hosts {
					for _, task := range []string{"7", ""} {
						tr.pass.Store(passKey{h, task}, passWindow{until: time.Now().Add(time.Minute)})
					}
				}
			}
			srv := httptest.NewTLSServer(http.NotFoundHandler())
			t.Cleanup(srv.Close)
			addr := strings.TrimPrefix(srv.URL, "https://")
			allow("127.0.0.1", "169.254.169.254", "sandbox.test", "denied.test", "pinned.test")

			// Bans.
			if c, _ := connect(t, tr, proxyURL, "7", "169.254.169.254:443"); c != nil {
				t.Error("a tunnel reached a banned address")
			}

			// Global proxy: used when up, and nothing leaves directly when down.
			global, connects := testnet.ConnectProxy(t)
			for raw, want := range map[string]bool{global: true, testnet.DeadProxy: false} {
				route, err := egressroute.New(raw, nil)
				if err != nil {
					t.Fatal(err)
				}
				tr.SetEgressRoute(route)
				if _, tunneled := connect(t, tr, proxyURL, "7", addr); tunneled != want {
					t.Errorf("global proxy %s: tunneled %v, want %v", raw, tunneled, want)
				}
			}
			if connects.Load() == 0 {
				t.Error("the tunnel did not go through the global proxy")
			}
			tr.SetEgressRoute(egressroute.Direct())

			// Sandbox scope: the egress proxy's leg decides, per connection.
			leg := startDirectLeg(t, map[string]string{"sandbox.test:443": addr})
			marked, _ := url.Parse(markerURL(tr, proxyURL, leg.port()))
			u := marked.User
			pw, _ := u.Password()
			marked.User = url.UserPassword(u.Username(), pw+":7")
			through := func(target string) error {
				c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(marked), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
				resp, err := c.Get("https://" + target + "/")
				if err == nil {
					resp.Body.Close()
				}
				return err
			}
			if err := through("sandbox.test"); err != nil {
				t.Errorf("allowed target: %v", err)
			}
			if err := through("denied.test"); err == nil {
				t.Error("a tunnel reached a target the task policy denies")
			}
			if got := leg.targets(); len(got) != 2 {
				t.Errorf("egress leg saw %q, want both CONNECTs", got)
			}

			// Pinned address.
			pin := &pinRoutes{routes: map[string]string{"pinned.test:443": addr}}
			client := pinnedClientForTask(t, tr, proxyURL, "7", pin)
			client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			resp, err := client.Get("https://pinned.test/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := pin.seen(); len(got) != 1 || got[0] != "pinned.test:443" {
				t.Errorf("pin dialled %q", got)
			}

			var recorded int
			if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&recorded); err != nil || recorded != 0 {
				t.Errorf("%d exchanges recorded (%v): the connections were not tunneled", recorded, err)
			}
			if ws, err := tr.PassthroughWindows("", 100); err != nil || kind == "exception" && len(ws) == 0 {
				t.Errorf("windows = %+v, %v", ws, err)
			}
		})
	}
}

type storedExchange struct {
	id, task, wireErr       string
	status, reqLen, respLen int
	incomplete              int
	reqStored, respStored   int
}

func lastExchange(t *testing.T, tr *Traffic, path string) storedExchange {
	t.Helper()
	var e storedExchange
	waitFor(t, "an exchange for "+path, func() bool {
		return tr.DB().QueryRow(`SELECT e.id, e.task_id, e.wire_error, e.status, e.req_len, e.resp_len, e.incomplete,
			length(COALESCE(b.req_body,'')), length(COALESCE(b.resp_body,'')) FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.url LIKE '%'||?`, path).
			Scan(&e.id, &e.task, &e.wireErr, &e.status, &e.reqLen, &e.respLen, &e.incomplete, &e.reqStored, &e.respStored) == nil
	})
	return e
}

// A body over the streaming threshold leaves an incomplete exchange.
func TestLargeBodiesAreRecorded(t *testing.T) {
	const big = 6 << 20
	tr, _, proxyURL := startProxy(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/reset": // read the upload, then drop the connection
			_, _ = io.Copy(io.Discard, r.Body)
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
		case "/upload":
			n, _ := io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprint(w, n)
		case "/cut":
			w.Header().Set("Content-Length", strconv.Itoa(big+100))
			_, _ = w.Write(make([]byte, big))
		default:
			w.Header().Set("Content-Length", strconv.Itoa(big))
			_, _ = w.Write(bytes.Repeat([]byte("a"), big))
		}
	}))
	t.Cleanup(srv.Close)
	client := freshClient(t, tr, tr.TaskProxyURL(proxyURL, "7", false))
	do := func(method, path string, body []byte) int {
		req, _ := http.NewRequest(method, localhostURL(srv.URL)+path, bytes.NewReader(body))
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		n, _ := io.Copy(io.Discard, resp.Body)
		return int(n)
	}

	if n := do("GET", "/big", nil); n != big {
		t.Fatalf("client got %d bytes", n)
	}
	e := lastExchange(t, tr, "/big")
	if e.task != "7" || e.status != 200 || e.incomplete != 1 || e.respLen != big || e.respStored != fingerprintRecordBodyLimit || e.wireErr != wireTruncated {
		t.Fatalf("large response: %+v", e)
	}
	_, resp, err := tr.Get(e.id)
	if err != nil || !strings.Contains(resp, "[incomplete] "+wireTruncated) {
		t.Fatalf("Get does not say the body is cut: %v", err)
	}
	if ok, err := tr.ExchangeExistsForTask(t.Context(), 7, e.id); err != nil || ok {
		t.Fatalf("an incomplete exchange counts as evidence: %v %v", ok, err)
	}

	do("GET", "/cut", nil)
	if e := lastExchange(t, tr, "/cut"); e.incomplete != 1 || e.respLen != big+100 || e.wireErr != wireInterrupted {
		t.Fatalf("interrupted response: %+v", e)
	}

	do("POST", "/upload", make([]byte, big))
	e = lastExchange(t, tr, "/upload")
	if e.status != 200 || e.incomplete != 1 || e.reqLen != big || e.reqStored != fingerprintRecordBodyLimit || e.respLen != len(strconv.Itoa(big)) {
		t.Fatalf("large request: %+v", e)
	}

	do("POST", "/reset", make([]byte, big))
	e = lastExchange(t, tr, "/reset")
	if e.status != 0 || e.incomplete != 1 || e.reqLen != big || e.wireErr != wireInterrupted {
		t.Fatalf("large request without answer: %+v", e)
	}
}

// openWindow stores an automatic window as an HTTP/2 error would, ending after d.
func openWindow(t *testing.T, tr *Traffic, host, task string, d time.Duration) {
	t.Helper()
	key := passKey{host, task}
	w, err := tr.insertWindow(key, "h2_error")
	if err != nil {
		t.Fatal(err)
	}
	w.until = time.Now().Add(d)
	tr.pass.Store(key, w)
}

func localTLS(t *testing.T) (addr, name string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	addr = strings.TrimPrefix(srv.URL, "https://")
	name, _, _ = net.SplitHostPort(addr)
	return addr, name
}

func TestWindowTunnelEndsWithTheWindow(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	openWindow(t, tr, name, "7", time.Second)
	c, tunneled := connect(t, tr, proxyURL, "7", addr)
	if !tunneled {
		t.Fatal("not tunneled")
	}
	closedSoon(t, c)
}

func TestNewRuleClosesWindowTunnels(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	openWindow(t, tr, name, "7", time.Minute)
	c, tunneled := connect(t, tr, proxyURL, "7", addr)
	if !tunneled {
		t.Fatal("not tunneled")
	}
	tr.SetRewriteRules(rewrite.Compile([]rewrite.Rule{{ID: 1, Name: "r", Enabled: true, Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{{Type: "set_header", Name: "X-Customer", Value: "v"}}}}, rewrite.Options{}))
	closedSoon(t, c)
}

func TestExceptionRevokedWhileConnecting(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	var calls atomic.Int32
	tr.SetPassthroughExceptions(func(task, _ string) (bool, time.Time, error) {
		// The row read as active; the operator's DELETE runs right after.
		first := calls.Add(1) == 1
		if first {
			tr.ClosePassthroughExceptions(task, name)
		}
		return first, time.Time{}, nil
	})
	if _, tunneled := connect(t, tr, proxyURL, "7", addr); tunneled {
		t.Fatal("a revoked exception tunneled the connection")
	}
}

func TestWindowEndFollowsTheTunnel(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	tr.SetPassthroughExceptions(exceptAll(time.Time{}))
	c, tunneled := connect(t, tr, proxyURL, "7", addr)
	if !tunneled {
		t.Fatal("not tunneled")
	}
	ws, err := tr.PassthroughWindows("7", 10)
	if err != nil || len(ws) != 1 || ws[0].EndsAt != 0 {
		t.Fatalf("open tunnel: %+v %v, want ends_at 0", ws, err)
	}
	time.Sleep(1100 * time.Millisecond)
	_ = c.Close()
	tr.ClosePassthroughExceptions("7", name)
	waitFor(t, "the end of the window", func() bool {
		ws, err = tr.PassthroughWindows("7", 10)
		return err == nil && ws[0].EndsAt > ws[0].StartedAt
	})
}

// A window or a connection count that cannot be written keeps the interception.
func TestPassthroughWriteFailureIntercepts(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	trigger := func(sql string) {
		if _, err := tr.DB().Exec(`DROP TRIGGER IF EXISTS broken; ` + sql); err != nil {
			t.Fatal(err)
		}
	}
	trigger(`CREATE TRIGGER broken BEFORE INSERT ON passthrough_windows BEGIN SELECT RAISE(ABORT, 'no'); END`)
	tr.maybePassthrough(h2Flow(name), name, "7", protocolErr)
	if tr.tunneling(name, "7") {
		t.Error("window opened without its row")
	}
	tr.SetPassthroughExceptions(exceptAll(time.Time{}))
	if _, tunneled := connect(t, tr, proxyURL, "7", addr); tunneled {
		t.Error("exception tunneled without its row")
	}
	trigger(`CREATE TRIGGER broken BEFORE UPDATE ON passthrough_windows BEGIN SELECT RAISE(ABORT, 'no'); END`)
	if _, tunneled := connect(t, tr, proxyURL, "7", addr); tunneled {
		t.Error("tunneled without the connection being counted")
	}
}

// A slow index write on a CONNECT must not stop other requests.
func TestPassthroughDoesNotBlockOtherRequests(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, _ := localTLS(t)
	tr.SetPassthroughExceptions(exceptAll(time.Time{}))
	stage, err := tr.StageDeleteHostsExact([]string{"gone.test"}) // holds the write lock
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		connect(t, tr, proxyURL, "7", addr)
	}()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	_ = tr.quotaRefusal(h2Flow("unrelated.test"))
	if d := time.Since(start); d > time.Second {
		t.Errorf("an unrelated request waited %v", d)
	}
	_ = stage.Rollback()
	<-done
}

func TestRefusalIsForTheSameRequestOnce(t *testing.T) {
	tr := openRecorder(t)
	flow := func(body string) *mproxy.Flow {
		f := h2Flow("api.test")
		f.Request.Method, f.Request.Body = "POST", []byte(body)
		return f
	}
	for range passthroughPerHost + 1 {
		tr.maybePassthrough(flow("query A"), "api.test", "", protocolErr)
		endWindows(tr)
	}
	if tr.quotaRefusal(flow("mutation B")) != "" {
		t.Error("another body was refused")
	}
	if msg := tr.quotaRefusal(flow("query A")); !strings.HasPrefix(msg, "[ARTEX platform control, not target defense]") {
		t.Errorf("refusal = %q", msg)
	}
	if tr.quotaRefusal(flow("query A")) != "" {
		t.Error("the request was refused twice")
	}
}

// The window is for the host the CONNECT named, not for the inner Host header.
func TestWindowFollowsTheConnectHost(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	base := rawTLSServer(t, []string{"h2"}, resetH2)
	c := freshClient(t, tr, proxyURL)
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	req, _ := http.NewRequest("GET", base+"/bad", nil)
	req.Host = "second-target.test"
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
	}
	waitFor(t, "a window for the contacted host", func() bool { return tr.tunneling("localhost", "") })
	if tr.tunneling("second-target.test", "") {
		t.Fatal("the Host header opened a window")
	}
}

func TestPassthroughWindowsAreDeletedWithTraffic(t *testing.T) {
	tr := openRecorder(t)
	add := func(host, task string, age time.Duration) {
		openWindow(t, tr, host, task, time.Minute)
		if _, err := tr.DB().Exec(`UPDATE passthrough_windows SET started_at = started_at - ?1, ends_at = ends_at - ?1 WHERE host = ?2`, int(age.Seconds()), host); err != nil {
			t.Fatal(err)
		}
	}
	hosts := func() string {
		var s string
		if err := tr.DB().QueryRow(`SELECT COALESCE(group_concat(host, ' '), '') FROM (SELECT host FROM passthrough_windows ORDER BY host)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	add("old.test", "1", 72*time.Hour)
	add("yesterday.test", "1", 2*time.Hour)
	add("now.test", "2", 0)
	if _, err := tr.DeleteOlderThan(time.Now().Add(-24 * time.Hour).Unix()); err != nil || hosts() != "now.test yesterday.test" {
		t.Fatalf("retention left %q, %v", hosts(), err)
	}
	if _, _, err := tr.DeleteAll(); err != nil || hosts() != "now.test" {
		t.Fatalf("delete all left %q (the last hour stays for the quota), %v", hosts(), err)
	}
	if err := tr.DeleteTaskPassthroughWindows("2"); err != nil || hosts() != "" {
		t.Fatalf("task deletion left %q, %v", hosts(), err)
	}
}

func TestPassthroughHostForms(t *testing.T) {
	for in, want := range map[string]string{"[0:0:0:0:0:0:0:1]:443": "::1", "[::1]": "::1", "::ffff:127.0.0.1": "127.0.0.1", "A.Test.:443": "a.test"} {
		if got := passthroughHost(in); got != want {
			t.Errorf("passthroughHost(%q) = %q, want %q", in, got, want)
		}
	}
}
