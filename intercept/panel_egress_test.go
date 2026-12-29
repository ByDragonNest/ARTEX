package intercept

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
)

// stubPanelLookup answers the panel dialer's lookups from names.
func stubPanelLookup(t *testing.T, names map[string]string) {
	t.Helper()
	prev := panelLookup
	panelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := names[host]; ok {
			var out []netip.Addr
			for _, s := range strings.Split(ip, ",") {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
		return prev(ctx, host)
	}
	t.Cleanup(func() { panelLookup = prev })
}

// banLoopback restores the production bans for one test.
func banLoopback(t *testing.T) { t.Cleanup(AllowLoopbackTargetsForTest(false)) }

// bannedAddrs are never targets of a panel tool.
var bannedAddrs = []string{
	"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1",
	"0.0.0.0", "::", "169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16",
	"fe80::1", "fe80::1%eth0", "224.0.0.1", "ff02::1",
}

func TestPanelBanned(t *testing.T) {
	banLoopback(t)
	for _, s := range bannedAddrs {
		if !PanelBanned(netip.MustParseAddr(s)) {
			t.Errorf("%s is not banned", s)
		}
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range local {
		if ip, ok := netip.AddrFromSlice(a.(*net.IPNet).IP); ok && !PanelBanned(ip.Unmap()) {
			t.Errorf("own address %s is not banned", ip)
		}
	}
	for _, s := range []string{"203.0.113.7", "10.0.0.5", "192.168.1.10", "64:ff9b::cb00:7107", "2001:db8::1"} {
		if PanelBanned(netip.MustParseAddr(s)) {
			t.Errorf("%s is banned", s)
		}
	}
}

// Every exit of the dialer refuses a banned address, given as an address or as
// a name, and dials nothing: no scope, gate off, derived exemption.
func TestPanelDialerRefusesBannedTargets(t *testing.T) {
	banLoopback(t)
	g, rec := dialGate(t)
	names := map[string]string{}
	var addrs []string
	for i, s := range bannedAddrs {
		if strings.Contains(s, "%") {
			continue
		}
		name := "banned" + string(rune('a'+i)) + ".example"
		names[name] = s
		addrs = append(addrs, net.JoinHostPort(s, "80"), name+":80")
	}
	addrs = append(addrs, "localhost:80")
	stubPanelLookup(t, names)
	g.ic.SetDerivedExemptions(func() []string {
		var out []string
		for _, a := range addrs {
			out = append(out, "http://"+a)
		}
		return out
	})
	off := TargetScope{TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic}
	for name, ctx := range map[string]context.Context{
		"no scope": context.Background(),
		"gate off": WithTargetScope(context.Background(), off),
		"gate on":  g.ctx(),
	} {
		for _, addr := range addrs {
			dial := PinnedDialer("WebFetch", name != "no scope")
			if conn, err := dial(ctx, "tcp", addr); err == nil {
				conn.Close()
				t.Errorf("%s: %s was dialled", name, addr)
			} else if code, ok := IsTargetBlocked(err); !ok || code != TargetRuleBlocked {
				t.Errorf("%s: %s: %v, want the fixed refusal", name, addr, err)
			}
		}
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialled %v", got)
	}
}

// A banned target opens no approval request, from the hook, the rendered URL or
// a redirect hop.
func TestBannedTargetAsksNoApproval(t *testing.T) {
	banLoopback(t)
	g := newGate(t)
	for _, url := range []string{"http://127.0.0.1:8080/", "http://localhost/", "http://169.254.169.254/latest/"} {
		g.blocked(url, TargetRuleBlocked, g.fetch(url))
		if res := GateRenderedURL(g.ctx(), "custom", url); res.Code != TargetRuleBlocked {
			t.Errorf("rendered %s = %+v", url, res)
		}
		if err := checkRedirectHop(g.ctx(), g.scope, "WebFetch", url, "http://203.0.113.7/"); err == nil {
			t.Errorf("redirect to %s followed", url)
		}
	}
}

func setRoute(t *testing.T, proxy string, exceptions ...string) {
	t.Helper()
	route, err := egressroute.New(proxy, exceptions)
	if (err != nil) != (route.Mode() == egressroute.ModeBlocked) {
		t.Fatal(err)
	}
	SetEgressRoute(func() egressroute.Route { return route })
	t.Cleanup(func() { SetEgressRoute(nil) })
}

// With the proxy off or its setting invalid nothing reaches the target; the
// proxy itself is never a target; UDP is refused.
func TestPanelDialerGlobalProxy(t *testing.T) {
	_, rec := dialGate(t)
	setRoute(t, "http://127.0.0.1:1")
	dial := PinnedDialer("WebFetch", false)
	if _, err := dial(context.Background(), "tcp", "203.0.113.7:80"); !errors.Is(err, egressroute.ErrProxy) {
		t.Fatalf("proxy down: %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "never a target") {
		t.Fatalf("proxy as target: %v", err)
	}
	if _, err := PinnedUDP4Resolver("RawUDP", false)(context.Background(), "203.0.113.7:53"); !errors.Is(err, egressroute.ErrProtocol) {
		t.Fatalf("udp with a proxy: %v", err)
	}
	setRoute(t, "nope://x")
	if _, err := dial(context.Background(), "tcp", "203.0.113.7:80"); !errors.Is(err, egressroute.ErrBlocked) {
		t.Fatalf("invalid proxy: %v", err)
	}
	var i *Interceptor
	if _, err := i.DialSOCKS5(context.Background(), "tcp", "203.0.113.7:80"); !errors.Is(err, egressroute.ErrBlocked) {
		t.Fatalf("socks5 with an invalid proxy: %v", err)
	}
	if _, err := i.ResolveUDP4(context.Background(), "203.0.113.7:53"); !errors.Is(err, egressroute.ErrBlocked) {
		t.Fatalf("udp with an invalid proxy: %v", err)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialled %v", got)
	}
}

// A change of the proxy ends the connections and tunnels of the old route.
func TestCloseEgressConns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	conn, err := PinnedDialer("WebFetch", false)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	CloseEgressConns()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after the change: %v", err)
	}
}

// A dialer nested in another registers the connection once, and a change of the
// route while it opens does not deadlock.
func TestNestedDialersAcrossARouteChange(t *testing.T) {
	inner := PanelDialer(egressroute.Direct, func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		return a, nil
	})
	for _, change := range []bool{false, true} {
		outer := PanelDialer(egressroute.Direct, func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := inner(ctx, network, addr)
			if change {
				CloseEgressConns()
			}
			return conn, err
		})
		done := make(chan error, 1)
		go func() {
			conn, err := outer(context.Background(), "tcp", "203.0.113.7:80")
			if err == nil {
				if _, nested := conn.(*egressConn).Conn.(*egressConn); nested {
					err = errors.New("registered twice")
				}
				_ = conn.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if change != errors.Is(err, errRouteChanged) || (!change && err != nil) {
				t.Fatalf("change=%v: %v", change, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("change=%v: deadlock", change)
		}
	}
}

// Every written form of an address is judged as the address.
func TestCheckPanelHostNumericForms(t *testing.T) {
	banLoopback(t)
	stubPanelLookup(t, map[string]string{})
	for _, host := range []string{"127.1", "2130706433", "0x7f.1", "0177.0.0.1", "169.254.43518",
		"\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14"} {
		if err := CheckPanelHost(context.Background(), host); err == nil {
			t.Errorf("%q passed", host)
		}
	}
	if err := CheckPanelHost(context.Background(), "203.0.113.7"); err != nil {
		t.Error(err)
	}
}

func TestOwnAddressesKeepTheLastListOrRefuseAll(t *testing.T) {
	banLoopback(t)
	old, oldLast := interfaceAddrs, lastOwnAddresses.Load()
	defer func() { interfaceAddrs = old; lastOwnAddresses.Store(oldLast) }()
	lastOwnAddresses.Store(nil)
	public := netip.MustParseAddr("203.0.113.7")
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("unreadable") }
	if !PanelBanned(public) {
		t.Fatal("with no list ever read every address must be refused")
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.9"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	if PanelBanned(public) || !PanelBanned(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("own address list not applied")
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("unreadable") }
	if PanelBanned(public) || !PanelBanned(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("the last list read was not kept")
	}
}

// The addresses of one name share a total time, so dead ones do not add up.
func TestPanelDialerBoundsTheAttempts(t *testing.T) {
	stubPanelLookup(t, map[string]string{})
	old := panelLookup
	panelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")}, nil
	}
	oldAttempt, oldTotal := dialAttemptTimeout, dialTotalTimeout
	dialAttemptTimeout, dialTotalTimeout = 50*time.Millisecond, 200*time.Millisecond
	defer func() { panelLookup, dialAttemptTimeout, dialTotalTimeout = old, oldAttempt, oldTotal }()
	tried := 0
	dial := PanelDialer(egressroute.Direct, func(ctx context.Context, _, _ string) (net.Conn, error) {
		tried++
		<-ctx.Done()
		return nil, ctx.Err()
	})
	start := time.Now()
	if _, err := dial(context.Background(), "tcp", "slow.test:80"); err == nil || tried != 2 || time.Since(start) > 2*time.Second {
		t.Fatalf("err=%v tried=%d after %s", err, tried, time.Since(start))
	}
}

// Proxy exceptions change the way out only: a private address is direct, a name
// that resolves to a public one always crosses the proxy, and a private address
// out of scope stays refused.
func TestPanelDialerProxyExceptions(t *testing.T) {
	g, rec := dialGate(t)
	setRoute(t, testnet.DeadProxy, "10.20.0.0/16")
	stubPanelLookup(t, map[string]string{"public.test": "203.0.113.7", "inside.test": "10.20.1.2"})
	g.res.set("public.test", "203.0.113.7")
	off := WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic})
	dial := PinnedDialer("WebFetch", false)
	for _, addr := range []string{"10.20.1.2:80", "inside.test:80"} {
		_, _ = dial(off, "tcp", addr)
	}
	if got := rec.calls(); len(got) != 2 || got[0] != "10.20.1.2:80" || got[1] != "10.20.1.2:80" {
		t.Fatalf("excepted addresses dialled %v", got)
	}
	if _, err := dial(off, "tcp", "public.test:80"); !errors.Is(err, egressroute.ErrProxy) {
		t.Fatalf("public name: %v", err)
	}
	// The recorder of dials stands for the hop to the proxy, never for the target.
	for _, addr := range rec.calls()[2:] {
		if addr != "127.0.0.1:1" {
			t.Fatalf("direct dial of %s with the proxy down", addr)
		}
	}
	// An excepted address out of scope is still not a granted one.
	if v := g.fetch("http://10.20.9.9/"); len(v.reqs) == 0 && v.res.Code == "" {
		t.Fatal("a private address out of scope passed the gate")
	}
}

// A banned address stays refused when an approved pin covers it, for every tool
// that dials through the panel.
func TestBansOutrankAnApproval(t *testing.T) {
	banLoopback(t)
	g, rec := dialGate(t)
	for i, addr := range []string{"127.0.0.1", "169.254.169.254", "100.64.0.1"} {
		name := fmt.Sprintf("approved%d.example.com", i)
		stubPanelLookup(t, map[string]string{name: addr})
		g.res.set(name, addr)
		g.pin(name, 80, addr)
		for _, tool := range []string{"WebFetch", "RawHTTP", "RaceHTTP", "fingerprint", "enrich", "socks5", "transparent"} {
			if conn, err := PinnedDialer(tool, true)(g.ctx(), "tcp", name+":80"); err == nil {
				conn.Close()
				t.Errorf("%s dialled the approved %s", tool, addr)
			}
		}
		// The recording proxy's way out.
		if _, err := PanelDialer(egressroute.Direct, nil)(context.Background(), "tcp", name+":80"); err == nil {
			t.Errorf("recorder dialled %s", addr)
		}
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialled %v", got)
	}
}

// SOCKS5 through a real interceptor with rules follows the global proxy too.
func TestDialSOCKS5WithAnInterceptor(t *testing.T) {
	g := newGate(t)
	for _, state := range []string{"valid", "down", "invalid"} {
		target, _ := testnet.Target(t)
		proxy, connects := testnet.ConnectProxy(t)
		setRoute(t, map[string]string{"valid": proxy, "down": testnet.DeadProxy, "invalid": testnet.BadProxy}[state])
		conn, err := g.ic.DialSOCKS5(context.Background(), "tcp", strings.TrimPrefix(target, "http://"))
		if (state == "valid") != (err == nil && connects.Load() == 1) {
			t.Fatalf("%s: connects=%d err=%v", state, connects.Load(), err)
		}
		if conn != nil {
			conn.Close()
		}
	}
}
