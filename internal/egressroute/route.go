// Package egressroute decides how traffic to a target leaves ARTEX once the
// target is approved and its address pinned: directly, or through the operator's
// global proxy. The panel and the task egress proxy share it.
//
// A route never decides whether a target is allowed. It fails closed: when the
// global proxy cannot be used, target traffic stops instead of leaving directly.
package egressroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// DialFunc opens a connection, as net.Dialer.DialContext does.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Mode is the state of a route.
type Mode string

// The zero Mode is not ModeDirect: an unset Route blocks.
const (
	ModeDirect  Mode = "direct"  // no global proxy
	ModeProxy   Mode = "proxy"   // through the global proxy
	ModeBlocked Mode = "blocked" // a global proxy is set but unusable
)

// Via names the way one connection takes, for logs.
type Via string

// The ways a connection can take.
const (
	ViaDirect    Via = "direct"
	ViaProxy     Via = "proxy"
	ViaException Via = "exception" // direct, by an operator exception for an internal network
)

// Errors of Dial. Their text never carries the proxy address or credentials.
var (
	// ErrBlocked: the stored global proxy or its exceptions are not valid.
	ErrBlocked = errors.New("the global proxy setting is not usable, so target traffic is stopped; fix it in System settings")
	// ErrProxy: the global proxy did not open the connection. It says nothing
	// about the target, in particular not that a port is closed.
	ErrProxy = errors.New("the global proxy did not open the connection; this is not a result from the target")
	// ErrProtocol: only TCP can cross the global proxy.
	ErrProtocol = errors.New("the global proxy carries TCP only; this traffic is refused, not sent directly")
	// ErrNotPinned: the caller passed a name instead of the address it approved.
	ErrNotPinned = errors.New("egress route: the target address is not pinned")
)

// dialTimeout bounds reaching the proxy and its handshake.
const dialTimeout = 15 * time.Second

// Route is immutable and safe for concurrent use. The zero value blocks.
type Route struct {
	mode   Mode
	proxy  *url.URL
	bypass []netip.Prefix
}

// Direct is the route without a global proxy.
func Direct() Route { return Route{mode: ModeDirect} }

// Blocked is the route that opens nothing.
func Blocked() Route { return Route{mode: ModeBlocked} }

// New builds the route from the stored settings. An empty proxy is Direct, and
// exceptions then have no effect. When either setting is invalid it returns
// Blocked and the reason, which never quotes the proxy address.
func New(rawProxy string, exceptions []string) (Route, error) {
	if strings.TrimSpace(rawProxy) == "" {
		return Direct(), nil
	}
	u, err := ParseProxyURL(rawProxy)
	if err != nil {
		return Blocked(), err
	}
	bypass, err := ParseExceptions(exceptions)
	if err != nil {
		return Blocked(), err
	}
	return Route{mode: ModeProxy, proxy: u, bypass: bypass}, nil
}

// Mode returns the state of the route; the zero Route is blocked.
func (r Route) Mode() Mode {
	if r.mode == ModeDirect || r.mode == ModeProxy {
		return r.mode
	}
	return ModeBlocked
}

// ProxyURL returns the proxy address WITH its credentials, or "". Never log it.
func (r Route) ProxyURL() string {
	if r.Mode() != ModeProxy {
		return ""
	}
	return r.proxy.String()
}

// ProxyHostPort returns the proxy's host and port, or "".
func (r Route) ProxyHostPort() string {
	if r.Mode() != ModeProxy {
		return ""
	}
	return r.proxy.Host
}

// Exceptions returns the internal networks reached without the proxy.
func (r Route) Exceptions() []string {
	out := make([]string, len(r.bypass))
	for i, p := range r.bypass {
		out[i] = p.String()
	}
	return out
}

// ProxyEndpoints resolves the proxy to its addresses. They must never be a
// target, whatever the scope: a CONNECT to the proxy itself would reach any
// host from there. lookup resolves a name; a literal address needs none.
func (r Route) ProxyEndpoints(ctx context.Context, lookup func(ctx context.Context, host string) ([]netip.Addr, error)) ([]netip.AddrPort, error) {
	if r.Mode() != ModeProxy {
		return nil, nil
	}
	port, err := strconv.ParseUint(r.proxy.Port(), 10, 16)
	if err != nil {
		return nil, ErrBlocked
	}
	host := r.proxy.Hostname()
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if addrs, err = lookup(ctx, host); err != nil || len(addrs) == 0 {
		return nil, ErrProxy
	}
	out := make([]netip.AddrPort, len(addrs))
	for i, a := range addrs {
		out[i] = netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(port))
	}
	return out, nil
}

// Via reports the way a connection to addr takes. ok is false when the route
// is blocked.
func (r Route) Via(addr netip.Addr) (via Via, ok bool) {
	switch r.Mode() {
	case ModeDirect:
		return ViaDirect, true
	case ModeProxy:
		addr = addr.Unmap()
		for _, p := range r.bypass {
			if p.Contains(addr) {
				return ViaException, true
			}
		}
		return ViaProxy, true
	}
	return "", false
}

// Dial opens target, the literal ip:port the caller has already approved.
// direct opens the target itself without a proxy or by an exception; hop opens
// the connection to the proxy. A nil dialer is a plain net.Dialer. There is no
// fallback from the proxy to a direct connection.
func (r Route) Dial(ctx context.Context, network, target string, direct, hop DialFunc) (net.Conn, Via, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, "", ErrNotPinned
	}
	via, ok := r.Via(ap.Addr())
	if !ok {
		return nil, "", ErrBlocked
	}
	if via != ViaProxy {
		conn, err := orDefault(direct)(ctx, network, target)
		return conn, via, err
	}
	if !strings.HasPrefix(network, "tcp") {
		return nil, via, ErrProtocol
	}
	conn, err := DialProxy(ctx, r.proxy, target, orDefault(hop))
	return conn, via, err
}

func orDefault(d DialFunc) DialFunc {
	if d != nil {
		return d
	}
	return (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
}

// exceptionRanges are the only networks an exception may name. A public target
// can never match one, whatever its DNS answers.
var exceptionRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// notException are the platform ranges inside exceptionRanges.
var notException = append(managementnet.Prefixes(),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
)

// maxExceptions bounds the setting.
const maxExceptions = 64

// ParseExceptions validates the internal networks reached without the proxy:
// CIDRs only, inside the private ranges.
func ParseExceptions(raw []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("proxy exception %q is not a network in CIDR form, for example 10.20.0.0/16", s)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("proxy exception %q has host bits set; the network is %s", s, p.Masked())
		}
		inside := false
		for _, a := range exceptionRanges {
			inside = inside || (a.Bits() <= p.Bits() && a.Contains(p.Addr()))
		}
		if !inside {
			return nil, fmt.Errorf("proxy exception %q is not a private network (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7)", s)
		}
		for _, n := range notException {
			if n.Overlaps(p) {
				return nil, fmt.Errorf("proxy exception %q covers a management or metadata address", s)
			}
		}
		if out = append(out, p); len(out) > maxExceptions {
			return nil, fmt.Errorf("at most %d proxy exceptions are allowed", maxExceptions)
		}
	}
	return out, nil
}
