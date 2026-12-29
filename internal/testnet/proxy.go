package testnet

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

// DeadProxy is a proxy address nothing listens on, and BadProxy a setting that
// is not a usable proxy.
const (
	DeadProxy = "http://127.0.0.1:1"
	BadProxy  = "ftp://proxy.invalid:21"
)

// ConnectProxy is a global proxy that only tunnels CONNECT. connects counts the
// tunnels it was asked for.
func ConnectProxy(t testing.TB) (url string, connects *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return "http://" + ln.Addr().String(), serveConnect(t, ln)
}

// TLSConnectProxy is ConnectProxy behind TLS, with a self-signed certificate.
func TLSConnectProxy(t testing.TB) (url string, connects *atomic.Int32) {
	t.Helper()
	srv := httptest.NewTLSServer(nil) // only for its certificate
	certs := srv.TLS.Certificates
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	return "https://" + ln.Addr().String(), serveConnect(t, ln)
}

func serveConnect(t testing.TB, ln net.Listener) *atomic.Int32 {
	connects := &atomic.Int32{}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go tunnel(conn, connects)
		}
	}()
	return connects
}

func tunnel(conn net.Conn, connects *atomic.Int32) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	connects.Add(1)
	up, err := net.Dial("tcp", req.Host)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
	_, _ = io.Copy(conn, up)
}

// Target is a web target that counts the requests reaching it.
func Target(t testing.TB) (url string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "REACHED")
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hits
}

// SOCKSProxy is a SOCKS5 global proxy with no authentication. asked counts the
// connections it was asked for.
func SOCKSProxy(t testing.TB) (url string, asked *atomic.Int32) {
	t.Helper()
	asked = &atomic.Int32{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go socks(conn, asked)
		}
	}()
	return "socks5://" + ln.Addr().String(), asked
}

func socks(conn net.Conn, asked *atomic.Int32) {
	defer conn.Close()
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil
		}
		return b
	}
	hello := read(2)
	if hello == nil || read(int(hello[1])) == nil {
		return
	}
	_, _ = conn.Write([]byte{5, 0})
	head := read(4)
	if head == nil {
		return
	}
	var host string
	switch head[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 4:
		host = net.IP(read(16)).String()
	case 3:
		n := read(1)
		if n == nil {
			return
		}
		host = string(read(int(n[0])))
	}
	port := read(2)
	if port == nil {
		return
	}
	asked.Add(1)
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))))
	if err != nil {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
	_, _ = io.Copy(conn, up)
}
