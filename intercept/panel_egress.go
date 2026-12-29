package intercept

// The panel's connections to targets. After the target decision, every one of
// them passes PanelDialer: the fixed bans, then the operator's global proxy.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/sandbox"
)

var (
	nat64Targets = netip.MustParsePrefix("64:ff9b::/96")
	// panelOnlyNever adds to the runner's fixed bans: multicast and the local
	// use NAT64 prefix.
	panelOnlyNever = []netip.Prefix{
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}
	loopbackForTest atomic.Bool
)

// AllowLoopbackTargetsForTest lifts the ban on loopback targets, so that tests
// can use local servers. It panics outside a test binary.
func AllowLoopbackTargetsForTest(allow bool) (restore func()) {
	if !testing.Testing() {
		panic("intercept: loopback targets can be allowed only in tests")
	}
	prev := loopbackForTest.Swap(allow)
	return func() { loopbackForTest.Store(prev) }
}

// SetPanelLookupForTest replaces the resolver of PanelDialer. It panics
// outside a test binary.
func SetPanelLookupForTest(lookup func(ctx context.Context, host string) ([]netip.Addr, error)) (restore func()) {
	if !testing.Testing() {
		panic("intercept: the resolver can be replaced only in tests")
	}
	prev := panelLookup
	panelLookup = lookup
	return func() { panelLookup = prev }
}

// PanelNever lists what is never a target of the tools the panel runs, whatever
// the scope or approval: the runner's fixed bans, multicast and the panel's own
// interface addresses, which reach the same services as loopback.
func PanelNever() []netip.Prefix {
	out := append(sandbox.NeverPrefixes(), panelOnlyNever...)
	out = append(out, ownAddresses()...)
	if loopbackForTest.Load() {
		out = slices.DeleteFunc(out, func(p netip.Prefix) bool { return p.Addr().IsLoopback() })
	}
	return out
}

var (
	interfaceAddrs    = net.InterfaceAddrs
	lastOwnAddresses  atomic.Pointer[[]netip.Prefix]
	everyAddressBlock = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
)

// ownAddresses lists the panel's interface addresses. When they cannot be read
// the last list read stands, and with none every address is banned: an unknown
// own address must not pass as a target.
func ownAddresses() []netip.Prefix {
	local, err := interfaceAddrs()
	if err != nil {
		if last := lastOwnAddresses.Load(); last != nil {
			log.Printf("[egress] read interface addresses: %v (keeping the last list)", err)
			return *last
		}
		log.Printf("[egress] read interface addresses: %v (every target is refused until it succeeds)", err)
		return everyAddressBlock
	}
	out := []netip.Prefix{}
	for _, a := range local {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ip = ip.Unmap()
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	lastOwnAddresses.Store(&out)
	return out
}

// PanelBanned reports whether addr is in PanelNever. An IPv4 address inside an
// IPv6 one is judged as IPv4, and an address with a zone is refused.
func PanelBanned(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if nat64Targets.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:]))
	}
	return slices.ContainsFunc(PanelNever(), func(p netip.Prefix) bool { return p.Contains(addr) })
}

func bannedName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return !loopbackForTest.Load() && (h == "localhost" || strings.HasSuffix(h, ".localhost"))
}

// BannedTargetError is the refusal of a banned target: no approval is asked.
func BannedTargetError(target string) error {
	return &dialError{code: TargetRuleBlocked, target: target, reason: bannedReason}
}

const bannedReason = "this address is always refused as a target (loopback, cloud metadata, link-local, multicast or the panel's own address); no approval can open it"

// CheckPanelHost refuses a banned host for a request that another proxy
// connects, where no dial of the panel sees the target. A name that does not
// resolve here is left to the proxy.
func CheckPanelHost(ctx context.Context, host string) error {
	// The other proxy reads 127.1, 2130706433 or fullwidth digits as an
	// address: judge the form it will connect to.
	if _, canonical, ok := normalizeHost(host, true); ok {
		if _, again, ok := normalizeHost(canonical, true); ok {
			host = again
		}
	}
	if bannedName(host) {
		return BannedTargetError(host)
	}
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else if found, err := panelLookup(ctx, host); err == nil {
		ips = found
	}
	if slices.ContainsFunc(ips, PanelBanned) {
		return BannedTargetError(host)
	}
	return nil
}

var panelLookup = systemResolver{}.LookupIPs

// egressSource is the one source of the global proxy route (server.Manager).
var egressSource atomic.Pointer[func() egressroute.Route]

// SetEgressRoute installs the source of the route; nil removes it, and the
// route is then direct.
func SetEgressRoute(source func() egressroute.Route) {
	if source == nil {
		egressSource.Store(nil)
		return
	}
	egressSource.Store(&source)
}

// EgressManaged reports whether a source of the route is installed.
func EgressManaged() bool { return egressSource.Load() != nil }

// EgressRoute is the current route of target traffic.
func EgressRoute() egressroute.Route {
	if source := egressSource.Load(); source != nil {
		return (*source)()
	}
	return egressroute.Direct()
}

type panelHopKey struct{}

// WithPanelHop marks the one address of ctx that is a hop of the platform, the
// recording proxy, and not a target: it is dialled as it is. Use it only where
// the transport dials addr as its proxy, never for the address of a URL.
func WithPanelHop(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, panelHopKey{}, addr)
}

func isPanelHop(ctx context.Context, addr string) bool {
	hop, _ := ctx.Value(panelHopKey{}).(string)
	return hop != "" && hop == addr
}

// PanelDialer opens a target over route with open (nil: a plain dialer). It
// refuses banned addresses and the global proxy itself, resolves a name here and
// dials only what it checked, and never falls back from the proxy to a direct
// connection. A direct hop (a custom tool's own proxy) is checked but not sent
// through the global proxy; a blocked route stops it too.
func PanelDialer(route func() egressroute.Route, open egressroute.DialFunc) egressroute.DialFunc {
	return panelDialer(route, open, true)
}

// guarded is PanelDialer on the current route. routed is false when open already
// leaves through the global proxy (the recording proxy's own way out).
func guarded(open egressroute.DialFunc, routed bool) egressroute.DialFunc {
	return panelDialer(EgressRoute, open, routed)
}

func panelDialer(source func() egressroute.Route, open egressroute.DialFunc, routed bool) egressroute.DialFunc {
	if open == nil {
		open = baseDial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if isPanelHop(ctx, addr) {
			return open(ctx, network, addr)
		}
		generation := egressGeneration()
		route := source()
		if route.Mode() == egressroute.ModeBlocked {
			return nil, egressroute.ErrBlocked
		}
		if DirectHop(ctx) && route.ProxyHostPort() == addr {
			return trackEgress(generation)(open(ctx, network, addr))
		}
		host, portText, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", portText)
		}
		literal, err := netip.ParseAddr(host)
		ips := []netip.Addr{literal}
		if err != nil {
			if bannedName(host) {
				return nil, BannedTargetError(addr)
			}
			if ips, err = panelLookup(ctx, host); err != nil {
				return nil, &net.OpError{Op: "dial", Net: network, Err: err}
			}
			slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
		}
		proxies, err := route.ProxyEndpoints(ctx, panelLookup)
		if err != nil {
			return nil, fmt.Errorf("%w (its name does not resolve)", egressroute.ErrProxy)
		}
		var last error = &net.AddrError{Err: "no suitable address found", Addr: addr}
		// A name with many dead addresses must not hold the caller for the
		// dialer's timeout on each of them.
		dialCtx, cancel := context.WithTimeout(ctx, dialTotalTimeout)
		defer cancel()
		for i, ip := range ips {
			if network == "tcp4" && !ip.Unmap().Is4() || network == "tcp6" && ip.Unmap().Is4() {
				continue
			}
			if PanelBanned(ip) {
				last = BannedTargetError(addr)
				continue
			}
			if slices.Contains(proxies, netip.AddrPortFrom(ip.Unmap(), uint16(port))) {
				last = &dialError{code: TargetRuleBlocked, target: addr, reason: "the global proxy is never a target"}
				continue
			}
			at := addr
			if host != ip.String() {
				at = netip.AddrPortFrom(ip, uint16(port)).String()
			}
			var conn net.Conn
			attempt, done := dialCtx, context.CancelFunc(func() {})
			if i < len(ips)-1 {
				attempt, done = context.WithTimeout(dialCtx, dialAttemptTimeout)
			}
			if routed && !DirectHop(ctx) {
				conn, _, err = route.Dial(attempt, network, at, open, nil)
			} else {
				conn, err = open(attempt, network, at)
			}
			done()
			if err == nil {
				return trackEgress(generation)(conn, nil)
			}
			last = err
		}
		return nil, last
	}
}

// The limits of one PanelDialer call over the addresses of a name.
var (
	dialAttemptTimeout = 10 * time.Second
	dialTotalTimeout   = 45 * time.Second
)

// Open target connections, so that a change of the global proxy can end the
// reused ones and the tunnels, which would stay on the old route.
var egressOpen = struct {
	sync.Mutex
	generation uint64
	conns      map[*egressConn]struct{}
}{conns: map[*egressConn]struct{}{}}

func egressGeneration() uint64 {
	egressOpen.Lock()
	defer egressOpen.Unlock()
	return egressOpen.generation
}

var errRouteChanged = errors.New("the global proxy changed while the connection was opening; retry")

// trackEgress registers a connection opened under generation; one that opened
// across a change of the route is closed.
func trackEgress(generation uint64) func(net.Conn, error) (net.Conn, error) {
	return func(conn net.Conn, err error) (net.Conn, error) {
		if err != nil {
			return nil, err
		}
		egressOpen.Lock()
		if egressOpen.generation != generation {
			// Closed outside the lock: a nested dialer hands over an egressConn,
			// whose Close takes it.
			egressOpen.Unlock()
			_ = conn.Close()
			return nil, errRouteChanged
		}
		defer egressOpen.Unlock()
		if c, ok := conn.(*egressConn); ok {
			return c, nil // already registered by the inner dialer
		}
		c := &egressConn{Conn: conn}
		egressOpen.conns[c] = struct{}{}
		return c, nil
	}
}

// CloseEgressConns closes the target connections the panel holds open.
func CloseEgressConns() {
	egressOpen.Lock()
	egressOpen.generation++
	conns := egressOpen.conns
	egressOpen.conns = map[*egressConn]struct{}{}
	egressOpen.Unlock()
	for c := range conns {
		_ = c.Conn.Close()
	}
}

type egressConn struct{ net.Conn }

func (c *egressConn) Close() error {
	egressOpen.Lock()
	delete(egressOpen.conns, c)
	egressOpen.Unlock()
	return c.Conn.Close()
}

// CloseWrite keeps the half close of a relay.
func (c *egressConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// udpRefused refuses UDP while a global proxy is set or unusable: only TCP can
// cross the proxy.
func udpRefused() error {
	switch EgressRoute().Mode() {
	case egressroute.ModeProxy:
		return egressroute.ErrProtocol
	case egressroute.ModeBlocked:
		return egressroute.ErrBlocked
	}
	return nil
}

// udpChecked refuses a banned UDP destination.
func udpChecked(addr *net.UDPAddr, err error) (*net.UDPAddr, error) {
	if err != nil {
		return nil, err
	}
	if ip, ok := netip.AddrFromSlice(addr.IP); !ok || PanelBanned(ip) {
		return nil, BannedTargetError(addr.String())
	}
	return addr, nil
}
