package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
)

// fakeGlobalProxy is an http, https or socks5 proxy that connects every request
// to target and records the addresses it was asked for.
type fakeGlobalProxy struct {
	ln       net.Listener
	target   string
	wantPass string
	mu       sync.Mutex
	asked    []string
}

func newFakeGlobalProxy(t *testing.T, scheme, target string) *fakeGlobalProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if scheme == "https" {
		s := httptest.NewTLSServer(http.NotFoundHandler())
		ln = tls.NewListener(ln, &tls.Config{Certificates: s.TLS.Certificates})
		s.Close()
	}
	f := &fakeGlobalProxy{ln: ln, target: target}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, scheme)
		}
	}()
	return f
}

func (f *fakeGlobalProxy) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

func (f *fakeGlobalProxy) serve(c net.Conn, scheme string) {
	defer c.Close()
	br := bufio.NewReader(c)
	var addr string
	if scheme == "socks5" {
		addr = f.socks(c, br)
	} else {
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		if f.wantPass != "" && req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("op:"+f.wantPass)) {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		addr = req.Host
	}
	if addr == "" {
		return
	}
	f.mu.Lock()
	f.asked = append(f.asked, addr)
	f.mu.Unlock()
	up, err := net.Dial("tcp", f.target)
	if err != nil {
		return
	}
	defer up.Close()
	if scheme == "socks5" {
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	} else {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	}
	relayBidirectional(c, br, up)
}

func (f *fakeGlobalProxy) socks(c net.Conn, br *bufio.Reader) string {
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	methods := read(2)
	read(int(methods[1]))
	if f.wantPass != "" {
		_, _ = c.Write([]byte{5, 2})
		read(1)
		read(int(read(1)[0]))
		pass := string(read(int(read(1)[0])))
		if pass != f.wantPass {
			_, _ = c.Write([]byte{1, 1})
			return ""
		}
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0})
	}
	hdr := read(4)
	if hdr[3] != 1 {
		return "" // the pinned address must arrive as an IPv4 literal here
	}
	ip := netip.AddrFrom4([4]byte(read(4)))
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(read(2))).String()
}

// routedProxy is a task egress proxy with a global proxy at 10.9.9.9:3128,
// which its hop dialer maps to the fake one.
type routedProxy struct {
	policy      *EgressPolicy
	log         *lockedBuffer
	http, socks string
	mu          sync.Mutex
	direct      []string
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newRoutedProxy(t *testing.T, proxyURL string, exceptions []string, hop string, cidrs ...string) *routedProxy {
	t.Helper()
	r := &routedProxy{log: &lockedBuffer{}}
	pol, err := NewEgressPolicy("t1", []string{"app.example"}, cidrs, NewEgressLogger("t1", "", r.log))
	if err != nil {
		t.Fatal(err)
	}
	route, err := egressroute.New(proxyURL, exceptions)
	if err != nil {
		t.Fatal(err)
	}
	pol.Route = &route
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	}
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		r.mu.Lock()
		r.direct = append(r.direct, addr)
		r.mu.Unlock()
		return nil, fmt.Errorf("direct dial of %s", addr)
	}
	pol.ProxyHop = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "10.9.9.9:3128" {
			return nil, fmt.Errorf("unexpected hop %s", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, hop)
	}
	r.policy = pol
	p := NewEgressProxy(pol)
	hln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = p.httpServer.Serve(hln) }()
	go func() { _ = p.ServeSOCKS5(ctx, sln) }()
	t.Cleanup(func() { cancel(); _ = p.Close(); _ = hln.Close(); _ = sln.Close() })
	r.http, r.socks = hln.Addr().String(), sln.Addr().String()
	return r
}

func (r *routedProxy) directDials() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.direct...)
}

// socksConnect asks the task proxy for host:port and returns the reply code.
func (r *routedProxy) socksConnect(t *testing.T, host string, port int) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", r.socks)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...)
	if _, err := c.Write(binary.BigEndian.AppendUint16(req, uint16(port))); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 12)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return c, reply[3]
}

func (r *routedProxy) httpStatus(t *testing.T, request string) int {
	t.Helper()
	c, err := net.Dial("tcp", r.http)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, request)
	method, _, _ := strings.Cut(request, " ")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// halfCloseTarget answers only after its client half closes.
func halfCloseTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				got, _ := io.ReadAll(c)
				_, _ = c.Write(append([]byte("got "), got...))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestGlobalProxyRoute(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks5"} {
		for _, pass := range []string{"", "s3cret"} {
			t.Run(scheme+"/"+pass, func(t *testing.T) {
				gp := newFakeGlobalProxy(t, scheme, halfCloseTarget(t))
				gp.wantPass = pass
				user := ""
				if pass != "" {
					user = "op:" + pass + "@"
				}
				r := newRoutedProxy(t, scheme+"://"+user+"10.9.9.9:3128", nil, gp.ln.Addr().String())
				c, code := r.socksConnect(t, "app.example", 8443)
				if code != 0 {
					t.Fatalf("reply = %#x, log %s", code, r.log.String())
				}
				// The record exists while the connection is open.
				if !strings.Contains(r.log.String(), `"decision":"open"`) || !strings.Contains(r.log.String(), `"route":"proxy"`) {
					t.Fatalf("log = %s", r.log.String())
				}
				_, _ = c.Write([]byte("hi"))
				_ = c.(*net.TCPConn).CloseWrite()
				got, _ := io.ReadAll(c)
				if string(got) != "got hi" {
					t.Fatalf("through the proxy = %q", got)
				}
				if asked := gp.seen(); len(asked) != 1 || asked[0] != "203.0.113.5:8443" {
					t.Fatalf("proxy was asked for %v, want the pinned address", asked)
				}
				if d := r.directDials(); len(d) != 0 {
					t.Fatalf("direct dials %v", d)
				}
			})
		}
	}
}

func TestGlobalProxyFailureNeverGoesDirect(t *testing.T) {
	gp := newFakeGlobalProxy(t, "http", halfCloseTarget(t))
	gp.wantPass = "right"
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = dead.Close()
	for name, hop := range map[string]string{"down": dead.Addr().String(), "wrong password": gp.ln.Addr().String()} {
		r := newRoutedProxy(t, "http://op:wrong-pass@10.9.9.9:3128", nil, hop)
		if _, code := r.socksConnect(t, "app.example", 80); code != 0x01 {
			t.Errorf("%s: SOCKS reply = %#x, want general failure", name, code)
		}
		for _, req := range []string{
			"CONNECT app.example:443 HTTP/1.1\r\nHost: app.example:443\r\n\r\n",
			"GET http://app.example/ HTTP/1.1\r\nHost: app.example\r\n\r\n",
		} {
			if got := r.httpStatus(t, req); got != http.StatusBadGateway {
				t.Errorf("%s: status %d, want 502", name, got)
			}
		}
		log := r.log.String()
		if strings.Count(log, `"decision":"proxy_error"`) != 3 || strings.Contains(log, `"decision":"open"`) {
			t.Errorf("%s: log %s", name, log)
		}
		if strings.Contains(log, "wrong-pass") || strings.Contains(log, "10.9.9.9") {
			t.Errorf("%s: log holds the proxy: %s", name, log)
		}
		if d := r.directDials(); len(d) != 0 || len(gp.seen()) != 0 {
			t.Errorf("%s: target reached: direct %v, proxy %v", name, d, gp.seen())
		}
	}
}

func TestGlobalProxyKeepsScopeAndIsNotATarget(t *testing.T) {
	gp := newFakeGlobalProxy(t, "http", halfCloseTarget(t))
	r := newRoutedProxy(t, "http://10.9.9.9:3128", []string{"10.20.0.0/16"}, gp.ln.Addr().String(),
		"10.9.9.9/32", "10.20.0.0/16", "64:ff9b::/96")
	// Refusals are those without a proxy: out of scope, never-list, the
	// proxy's own address and port.
	// Both set before the first connection: the proxy reads them.
	r.policy.Never = []netip.Prefix{netip.MustParsePrefix("10.20.9.0/24")}
	r.policy.ADBEndpoints, r.policy.ADBSerial = []netip.AddrPort{netip.MustParseAddrPort("10.30.0.1:5555")}, "dev1"
	for _, c := range []struct {
		host string
		port int
	}{{"other.example", 80}, {"10.99.0.1", 80}, {"10.20.9.1", 80}, {"127.0.0.1", 80}, {"10.9.9.9", 3128}} {
		if _, code := r.socksConnect(t, c.host, c.port); code != 0x02 {
			t.Errorf("%s:%d reply = %#x, want not allowed", c.host, c.port, code)
		}
	}
	if len(gp.seen()) != 0 || len(r.directDials()) != 0 {
		t.Fatalf("a refused target was reached: %v %v", gp.seen(), r.directDials())
	}
	// Another port of the proxy's machine stays reachable, through the proxy.
	if _, code := r.socksConnect(t, "10.9.9.9", 80); code != 0 {
		t.Fatalf("other port reply = %#x", code)
	}
	// An exception goes direct; it approves nothing by itself.
	_, _ = r.socksConnect(t, "10.20.0.7", 80)
	if d := r.directDials(); len(d) != 1 || d[0] != "10.20.0.7:80" {
		t.Fatalf("direct dials = %v", d)
	}
	if !strings.Contains(r.log.String(), `"route":"exception"`) {
		t.Fatalf("log = %s", r.log.String())
	}
	// ADB endpoints stay direct and are marked so.
	_, _ = r.socksConnect(t, "10.30.0.1", 5555)
	if d := r.directDials(); len(d) != 2 || d[1] != "10.30.0.1:5555" || !strings.Contains(r.log.String(), `"route":"direct"`) {
		t.Fatalf("ADB: direct %v, log %s", d, r.log.String())
	}
}

func TestGlobalProxyInsideForbiddenNetworks(t *testing.T) {
	gp := newFakeGlobalProxy(t, "http", halfCloseTarget(t))
	for name, mod := range map[string]func(p *EgressPolicy){
		"ARTEX network": func(p *EgressPolicy) { p.ProxyForbidden = []netip.Prefix{netip.MustParsePrefix("10.9.9.0/24")} },
		"name resolving to loopback": func(p *EgressPolicy) {
			route, _ := egressroute.New("http://proxy.example:3128", nil)
			p.Route = &route
			p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
				if host == "proxy.example" {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
			}
		},
	} {
		r := newRoutedProxy(t, "http://10.9.9.9:3128", nil, gp.ln.Addr().String())
		mod(r.policy)
		if _, code := r.socksConnect(t, "app.example", 80); code != 0x01 {
			t.Errorf("%s: reply = %#x", name, code)
		}
		if len(gp.seen()) != 0 || len(r.directDials()) != 0 {
			t.Errorf("%s: reached %v %v", name, gp.seen(), r.directDials())
		}
	}
}
