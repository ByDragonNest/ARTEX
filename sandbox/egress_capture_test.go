package sandbox_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	for range 500 {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing listens on", addr)
}

// With a global proxy, a request leaves through exactly one CONNECT to it and
// never directly, whether capture is off, on, or broken.
func TestGlobalProxyWithCapture(t *testing.T) {
	hello := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") })
	plain, secure := httptest.NewServer(hello), httptest.NewTLSServer(hello)
	defer plain.Close()
	defer secure.Close()

	var mu sync.Mutex
	var asked []string
	global := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.Host)
		mu.Unlock()
		target := plain.Listener.Addr().String()
		if strings.HasSuffix(r.Host, ":443") {
			target = secure.Listener.Addr().String()
		}
		up, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer up.Close()
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(up, bufio.NewReader(buf))
			_ = up.(*net.TCPConn).CloseWrite()
		}()
		_, _ = io.Copy(c, up)
	}))
	defer global.Close()

	recorderAddr := freeAddr(t)
	tr, err := traffic.Open(t.TempDir(), recorderAddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { _ = tr.Close() })
	waitListening(t, recorderAddr)

	for _, mode := range []string{"off", "on", "broken"} {
		t.Run(mode, func(t *testing.T) {
			var direct []string
			policy, err := sandbox.NewEgressPolicy("t1", []string{"app.example"}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			route, err := egressroute.New("http://10.9.9.9:3128", nil)
			if err != nil {
				t.Fatal(err)
			}
			policy.Route = &route
			policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
			}
			policy.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
				mu.Lock()
				direct = append(direct, addr)
				mu.Unlock()
				return nil, net.ErrClosed
			}
			policy.ProxyHop = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, global.Listener.Addr().String())
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			serve := func(p *sandbox.EgressProxy) string {
				addr := freeAddr(t)
				go func() { _ = p.ListenAndServe(ctx, addr, "") }()
				waitListening(t, addr)
				return addr
			}
			pool := x509.NewCertPool()
			p := sandbox.NewEgressProxy(policy)
			if mode != "off" {
				leg := sandbox.NewEgressProxy(policy)
				leg.LogPrefix = "capture-"
				_, port, _ := net.SplitHostPort(serve(leg))
				directPort, _ := strconv.Atoi(port)
				upstream := recorderAddr
				if mode == "broken" {
					upstream = freeAddr(t)
				}
				p.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: tr.CaptureToken(), TaskID: "t1"}
				pem, err := os.ReadFile(tr.CACertPath())
				if err != nil {
					t.Fatal(err)
				}
				pool.AppendCertsFromPEM(pem)
			}
			pool.AddCert(secure.Certificate())
			front := serve(p)
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
				Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: front}),
				TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "example.com"},
				DisableKeepAlives: true,
			}}
			for _, target := range []struct{ url, connect string }{
				{"http://app.example/", "CONNECT 203.0.113.5:80"},
				{"https://app.example/", "CONNECT 203.0.113.5:443"},
			} {
				mu.Lock()
				asked, direct = nil, nil
				mu.Unlock()
				status, body := 0, ""
				resp, err := client.Get(target.url)
				if err == nil {
					raw, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					status, body = resp.StatusCode, string(raw)
				}
				mu.Lock()
				gotAsked, gotDirect := slices.Clone(asked), slices.Clone(direct)
				mu.Unlock()
				want := []string{target.connect}
				if mode == "broken" {
					want = nil
					if status == 200 {
						t.Errorf("%s answered with the capture broken", target.url)
					}
				} else if status != 200 || body != "hello" {
					t.Errorf("%s = %d %q %v", target.url, status, body, err)
				}
				if !slices.Equal(gotAsked, want) || len(gotDirect) != 0 {
					t.Errorf("%s: global proxy saw %q, direct %v; want %q and none", target.url, gotAsked, gotDirect, want)
				}
			}
		})
	}
}
