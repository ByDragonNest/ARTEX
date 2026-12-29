package egressroute

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRouteStates(t *testing.T) {
	if (Route{}).Mode() != ModeBlocked {
		t.Fatal("an unset route must block")
	}
	for _, c := range []struct {
		proxy string
		exc   []string
		want  Mode
	}{
		{"", nil, ModeDirect},
		{"  ", []string{"not a cidr"}, ModeDirect}, // exceptions only matter behind a proxy
		{"socks5://u:p@proxy.example", nil, ModeProxy},
		{"ftp://u:pw-secret@proxy.example", nil, ModeBlocked},
		{"http://proxy.example", []string{"0.0.0.0/0"}, ModeBlocked},
	} {
		r, err := New(c.proxy, c.exc)
		if r.Mode() != c.want || (err != nil) != (c.want == ModeBlocked) {
			t.Errorf("New(%q, %v) = %v, %v; want %v", c.proxy, c.exc, r.Mode(), err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "pw-secret") {
			t.Errorf("error quotes the address: %v", err)
		}
	}
}

func TestParseExceptions(t *testing.T) {
	for _, s := range []string{"10.0.0.0/8", "10.20.0.0/16", "172.30.66.10/32", "192.168.1.0/24", "fd12:3456::/32"} {
		if _, err := ParseExceptions([]string{s}); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	for _, s := range []string{
		"0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "172.16.0.0/11", "100.64.0.0/10", "127.0.0.0/8", "169.254.169.254/32",
		"::/0", "fe80::/10", "fc00::/7", "fd00:ec2::/32", "fd7a:115c:a1e0::/48", "::ffff:10.0.0.0/104",
		"10.0.0.1", "intranet.example", "10.0.0.1/8", "2001:db8::/32",
	} {
		if _, err := ParseExceptions([]string{s}); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	if _, err := ParseExceptions(make([]string, 200)); err != nil {
		t.Errorf("blank lines refused: %v", err)
	}
}

func refuse(t *testing.T, what string) DialFunc {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("unexpected %s connection to %s", what, addr)
		return nil, errors.New("unexpected")
	}
}

func TestDialNeverFallsBackToDirect(t *testing.T) {
	down := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial tcp 10.9.8.7:3128: connection refused")
	}
	for _, proxy := range []string{"http://u:pw-secret@proxy.example:3128", "https://proxy.example", "socks5://u:pw-secret@proxy.example"} {
		r, err := New(proxy, []string{"10.0.0.0/8"})
		if err != nil {
			t.Fatal(err)
		}
		_, via, err := r.Dial(t.Context(), "tcp", "203.0.113.7:443", refuse(t, "direct"), down)
		if !errors.Is(err, ErrProxy) || via != ViaProxy {
			t.Fatalf("%s: via=%v err=%v", proxy, via, err)
		}
		for _, leak := range []string{"pw-secret", "proxy.example", "10.9.8.7"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("error leaks %q: %v", leak, err)
			}
		}
		if _, _, err := r.Dial(t.Context(), "udp", "203.0.113.7:53", refuse(t, "direct"), refuse(t, "proxy")); !errors.Is(err, ErrProtocol) {
			t.Fatalf("udp: %v", err)
		}
	}
	for _, r := range []Route{{}, Blocked()} {
		if _, _, err := r.Dial(t.Context(), "tcp", "10.0.0.1:80", refuse(t, "direct"), refuse(t, "proxy")); !errors.Is(err, ErrBlocked) {
			t.Fatalf("blocked route: %v", err)
		}
	}
	if _, _, err := Direct().Dial(t.Context(), "tcp", "target.example:80", refuse(t, "direct"), nil); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("name accepted: %v", err)
	}
}

func TestDialExceptionIsDirect(t *testing.T) {
	r, _ := New("http://proxy.example:3128", []string{"10.20.0.0/16"})
	opened := ""
	direct := func(_ context.Context, _, addr string) (net.Conn, error) {
		opened = addr
		c, _ := net.Pipe()
		return c, nil
	}
	for _, target := range []string{"10.20.1.2:22", "[::ffff:10.20.1.2]:22"} {
		conn, via, err := r.Dial(t.Context(), "tcp", target, direct, refuse(t, "proxy"))
		if err != nil || via != ViaException || opened != target {
			t.Fatalf("%s: via=%v opened=%q err=%v", target, via, opened, err)
		}
		conn.Close()
	}
	if via, _ := r.Via(netip.MustParseAddr("10.21.0.1")); via != ViaProxy {
		t.Fatalf("address outside the exception goes %v", via)
	}
}

// fakeProxy accepts one HTTP CONNECT or SOCKS5 connection, reports the address
// asked for, then echoes until the client closes its write side.
func fakeProxy(t *testing.T, socks bool) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	seen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(conn)
		if socks {
			read := func(n int) []byte { b := make([]byte, n); _, _ = io.ReadFull(br, b); return b }
			read(int(read(2)[1]))
			_, _ = conn.Write([]byte{5, 2})
			user := read(int(read(2)[1]))
			pass := read(int(read(1)[0]))
			_, _ = conn.Write([]byte{1, 0})
			req := read(10) // version, connect, reserved, IPv4, address, port
			ip := netip.AddrFrom4([4]byte(req[4:8]))
			seen <- string(user) + ":" + string(pass) + "@" + netip.AddrPortFrom(ip, uint16(req[8])<<8|uint16(req[9])).String()
			_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		} else {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			user, pass, _ := (&http.Request{Header: http.Header{"Authorization": req.Header["Proxy-Authorization"]}}).BasicAuth()
			seen <- user + ":" + pass + "@" + req.Host
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		}
		data, _ := io.ReadAll(br)
		_, _ = conn.Write(data)
	}()
	return ln.Addr().String(), seen
}

func TestDialThroughProxyKeepsHalfClose(t *testing.T) {
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			addr, seen := fakeProxy(t, scheme == "socks5")
			r, err := New(scheme+"://u:p@"+addr, nil)
			if err != nil {
				t.Fatal(err)
			}
			conn, via, err := r.Dial(t.Context(), "tcp", "203.0.113.7:8443", refuse(t, "direct"), nil)
			if err != nil || via != ViaProxy {
				t.Fatalf("via=%v err=%v", via, err)
			}
			defer conn.Close()
			if got := <-seen; got != "u:p@203.0.113.7:8443" {
				t.Fatalf("proxy was asked for %q", got)
			}
			_, _ = io.WriteString(conn, "ping")
			cw, ok := conn.(interface{ CloseWrite() error })
			if !ok {
				t.Fatal("the connection lost CloseWrite")
			}
			_ = cw.CloseWrite()
			if got, err := io.ReadAll(conn); err != nil || string(got) != "ping" {
				t.Fatalf("echo = %q, %v", got, err)
			}
		})
	}
}

func TestProxyEndpoints(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "proxy.example" {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.5"), netip.MustParseAddr("2001:db8::5")}, nil
	}
	r, _ := New("socks5://proxy.example", nil)
	got, err := r.ProxyEndpoints(t.Context(), lookup)
	if err != nil || len(got) != 2 || got[0].String() != "192.0.2.5:1080" || got[1].String() != "[2001:db8::5]:1080" {
		t.Fatalf("endpoints = %v, %v", got, err)
	}
	r, _ = New("http://192.0.2.9:3128", nil)
	if got, err = r.ProxyEndpoints(t.Context(), nil); err != nil || len(got) != 1 || got[0].String() != "192.0.2.9:3128" {
		t.Fatalf("literal endpoint = %v, %v", got, err)
	}
}
