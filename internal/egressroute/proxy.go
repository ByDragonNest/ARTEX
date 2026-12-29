package egressroute

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	xproxy "golang.org/x/net/proxy"
)

// ParseProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass) and adds the scheme's default port. Its errors never quote the
// address, which may carry a password: callers return them to the client.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("proxy address is not a valid URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, errors.New("proxy address is missing a scheme (use http://, https://, or socks5://)")
	default:
		return nil, errors.New("unsupported proxy scheme (use http, https, or socks5)")
	}
	if u.Hostname() == "" {
		return nil, errors.New("proxy address is missing a host")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	if n, err := strconv.Atoi(u.Port()); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("proxy address port must be between 1 and 65535")
	}
	return u, nil
}

// DialProxy opens addr through the proxy u, reached with connect. addr must be
// the address the caller approved, so the proxy never resolves a target name.
// Every failure wraps ErrProxy and names neither the proxy nor its credentials.
// The connection keeps CloseWrite.
func DialProxy(ctx context.Context, u *url.URL, addr string, connect DialFunc) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if u.Scheme == "socks5" {
		return dialSOCKS5(ctx, u, addr, connect)
	}
	return dialConnect(ctx, u, addr, connect)
}

// hopDialer keeps the connection to the SOCKS proxy: x/net wraps it in a type
// without CloseWrite. The handshake reads no byte past its reply, so the
// connection itself can carry the tunnel.
type hopDialer struct {
	connect DialFunc
	conn    net.Conn
	failed  bool
}

func (h *hopDialer) Dial(network, addr string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, addr)
}

func (h *hopDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := h.connect(ctx, network, addr)
	h.conn, h.failed = conn, err != nil
	return conn, err
}

func dialSOCKS5(ctx context.Context, u *url.URL, addr string, connect DialFunc) (net.Conn, error) {
	var auth *xproxy.Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
	}
	hop := &hopDialer{connect: connect}
	d, err := xproxy.SOCKS5("tcp", u.Host, auth, hop)
	if err != nil {
		return nil, fmt.Errorf("%w (SOCKS5 setup failed)", ErrProxy)
	}
	if _, err := d.(xproxy.ContextDialer).DialContext(ctx, "tcp", addr); err != nil {
		if hop.conn != nil {
			_ = hop.conn.Close()
		}
		if hop.failed {
			return nil, fmt.Errorf("%w (cannot reach the proxy)", ErrProxy)
		}
		return nil, fmt.Errorf("%w (SOCKS5 request refused)", ErrProxy)
	}
	return hop.conn, nil
}

func dialConnect(ctx context.Context, u *url.URL, addr string, connect DialFunc) (net.Conn, error) {
	conn, err := connect(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("%w (cannot reach the proxy)", ErrProxy)
	}
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stop()
	if u.Scheme == "https" {
		// Keep the proxy hop consistent with the recorder, WebFetch and Bash.
		// Supporting private proxy CAs is a separate, shared egress setting.
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w (TLS handshake with the proxy failed)", ErrProxy)
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		pass, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w (CONNECT failed)", ErrProxy)
	}
	// Byte by byte up to the end of the header: nothing of the tunnel is read
	// ahead, so the connection can be handed over as it is.
	resp, err := http.ReadResponse(bufio.NewReaderSize(oneByteReader{conn}, 1), req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w (CONNECT failed)", ErrProxy)
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("%w (CONNECT refused with status %d)", ErrProxy, resp.StatusCode)
	}
	if !stop() {
		conn.Close()
		return nil, fmt.Errorf("%w (timed out)", ErrProxy)
	}
	return conn, nil
}

// oneByteReader hands out one byte per Read, so a bufio.Reader on top of it
// never holds bytes past the ones it has returned.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}
