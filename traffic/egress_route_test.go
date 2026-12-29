package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
)

// The recording proxy, and the SOCKS5 and transparent dialer, follow the global
// proxy.
func TestRecorderAndSOCKSFollowTheGlobalProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	testnet.WaitListening(t, addr)
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		DisableKeepAlives: true,
	}}

	for _, state := range []string{"valid", "down", "invalid"} {
		t.Run(state, func(t *testing.T) {
			target, hits := testnet.Target(t)
			proxy, connects := testnet.ConnectProxy(t)
			raw := map[string]string{"valid": proxy, "down": testnet.DeadProxy, "invalid": testnet.BadProxy}[state]
			route, _ := egressroute.New(raw, nil)
			tr.SetEgressRoute(route)
			intercept.SetEgressRoute(func() egressroute.Route { return route })
			defer intercept.SetEgressRoute(nil)

			resp, err := client.Get(target)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			recorded := hits.Load()
			if state == "valid" && (recorded == 0 || connects.Load() == 0) {
				t.Fatalf("recorder: hits=%d connects=%d err=%v", recorded, connects.Load(), err)
			}
			if state != "valid" && recorded != 0 {
				t.Fatalf("recorder reached the target with the proxy %s", state)
			}

			u, _ := url.Parse(target)
			conn, err := (*intercept.Interceptor)(nil).DialSOCKS5(context.Background(), "tcp", u.Host)
			if (state == "valid") != (err == nil) {
				t.Fatalf("socks5 dial with the proxy %s: %v", state, err)
			}
			if conn != nil {
				conn.Close()
			}
		})
	}
}

// A change of the route closes the tunnels the recorder holds on the old one.
func TestRecorderClosesTunnelsWhenTheRouteChanges(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	testnet.WaitListening(t, addr)

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo.Addr(), echo.Addr())
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	// Not TLS and not HTTP: the recorder relays it as it is.
	got := make([]byte, 4)
	if _, err := conn.Write([]byte("\x00ab\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("tunnel before the change: %v", err)
	}

	route, err := egressroute.New(testnet.DeadProxy, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetEgressRoute(route)
	_, _ = conn.Write([]byte("\x00cd\n"))
	if n, err := io.ReadFull(br, got); err == nil {
		t.Fatalf("the tunnel still relays after the change: %q", got[:n])
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the tunnel stayed open after the change")
	}
}

// The recorder resolves and checks a name itself and hands the proxy the
// checked address: no second resolution can change the target, the bans and the
// proxy-as-target refusal hold, over CONNECT and plain HTTP.
func TestRecorderDialsOnlyWhatItChecked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	testnet.WaitListening(t, addr)
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		DisableKeepAlives: true,
	}}

	target, hits := testnet.Target(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target, "http://"))
	proxy, connects := testnet.ConnectProxy(t)
	// "target.test" resolves only for the check, so a request that arrives was
	// dialled at the checked address; "meta.test" passes a name check and
	// resolves to cloud metadata, which not even an exception opens.
	defer intercept.SetPanelLookupForTest(func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(map[string]string{"target.test": "127.0.0.1", "meta.test": "169.254.169.254"}[host])}, nil
	})()
	route, err := egressroute.New(proxy, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetEgressRoute(route)
	intercept.SetEgressRoute(func() egressroute.Route { return route })
	defer intercept.SetEgressRoute(nil)

	get := func(u string) (int, string) {
		resp, err := client.Get(u)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	connect := func(hostport string) string {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostport, hostport)
		br := bufio.NewReader(conn)
		if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != http.StatusOK {
			return ""
		}
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hostport)
		out, _ := io.ReadAll(br)
		return string(out)
	}

	if status, body := get("http://target.test:" + port + "/"); status != 200 || body != "REACHED" || connects.Load() == 0 {
		t.Fatalf("plain http: %d %q connects=%d", status, body, connects.Load())
	}
	if out := connect("target.test:" + port); !strings.Contains(out, "REACHED") {
		t.Fatalf("CONNECT: %q", out)
	}
	seen, reached := connects.Load(), hits.Load()
	for _, hostport := range []string{"meta.test:80", strings.TrimPrefix(proxy, "http://")} {
		if status, body := get("http://" + hostport + "/"); status != http.StatusBadGateway || body != "" {
			t.Errorf("plain http %s: %d %q", hostport, status, body)
		}
		if out := connect(hostport); strings.Contains(out, "200 OK") {
			t.Errorf("CONNECT %s: %q", hostport, out)
		}
	}
	// Over TLS the client gets an error or the empty 502 the probes discard.
	secure := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	if resp, err := secure.Get("https://meta.test/"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || len(body) != 0 {
			t.Errorf("https meta.test: %d %q", resp.StatusCode, body)
		}
	}
	if connects.Load() != seen || hits.Load() != reached {
		t.Fatalf("a refused target reached the proxy: connects %d->%d", seen, connects.Load())
	}
}

// The forwarded response carries no header the target did not send.
func TestPinForwardAddsNoHeaders(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Date"], w.Header()["Content-Type"] = nil, nil
		_, _ = io.WriteString(w, "<html></html>")
	}))
	defer target.Close()
	leg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pinForward(w, r, (&net.Dialer{}).DialContext, true, func(_ int, err error) { t.Error(err) })
	}))
	defer leg.Close()
	proxy, err := url.Parse(leg.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Date") != "" || resp.Header.Get("Content-Type") != "" {
		t.Fatalf("added headers: %v", resp.Header)
	}
}
