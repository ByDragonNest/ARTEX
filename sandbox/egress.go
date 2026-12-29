package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
)

// Variables of the task's egress proxy for the parts of a policy an older proxy
// image does not know. With a global proxy or exact domains the scope moves
// here and ARTEX_SCOPE_* stay empty, so an older image denies everything.
const (
	EnvEgressDomains      = "ARTEX_EGRESS_DOMAINS"
	EnvEgressExactDomains = "ARTEX_EGRESS_EXACT_DOMAINS"
	EnvEgressCIDRs        = "ARTEX_EGRESS_CIDRS"
	// EnvEgressRoute is EgressModeDirect or EgressModeProxy. It is set whenever
	// another EnvEgress* variable is, so a lost or misspelt one is not read as
	// "direct".
	EnvEgressRoute = "ARTEX_EGRESS_ROUTE"
	// EnvEgressProxyURL carries the global proxy's credentials.
	EnvEgressProxyURL        = "ARTEX_EGRESS_PROXY_URL"
	EnvEgressProxyExceptions = "ARTEX_EGRESS_PROXY_EXCEPTIONS"
	// EnvEgressProxyForbidden lists the ARTEX networks the global proxy must
	// not resolve into.
	EnvEgressProxyForbidden = "ARTEX_EGRESS_PROXY_FORBIDDEN"
)

// Modes of an EgressRouteSpec.
const (
	EgressModeDirect = "direct"
	EgressModeProxy  = "proxy"
)

// maxProxyURLBytes bounds EgressRouteSpec.ProxyURL.
const maxProxyURLBytes = 2048

// hostGatewayName is how a proxy on the operator's own machine is written.
const hostGatewayName = "host.docker.internal"

// Errors of the egress contract.
var (
	// ErrStalePolicy: the policy is older than the runner's, or was built for
	// an earlier run of the runner.
	ErrStalePolicy = errors.New("stale egress policy")
	// ErrRecovering: the runner has not yet taken over the containers of its
	// previous run.
	ErrRecovering = errors.New("sandbox runner is still recovering the containers of its previous run")
	// ErrUnsupported: the backend cannot honour the policy.
	ErrUnsupported = errors.New("unsupported by this sandbox runner")
	// ErrEgressOpen: the old egress proxy could not be confirmed gone.
	ErrEgressOpen = errors.New("sandbox egress may still be open")
)

// StalePolicyError is ErrStalePolicy with the runner's current boot ID and the
// revision it holds for the task.
type StalePolicyError struct {
	Revision uint64
	Boot     string
}

func (e *StalePolicyError) Error() string {
	return fmt.Sprintf("%v (runner is at revision %d)", ErrStalePolicy, e.Revision)
}

func (e *StalePolicyError) Unwrap() error { return ErrStalePolicy }

// revisionBook holds the newest policy revision accepted per task, for this run
// of the runner. Entries outlive the task's containers: an old request must not
// rebuild them.
type revisionBook struct {
	mu   sync.Mutex
	boot string
	last map[string]uint64
}

// bootID identifies this run: the revisions held here are lost with it.
func (r *revisionBook) bootID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bootLocked()
}

func (r *revisionBook) bootLocked() string {
	if r.boot == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		r.boot = hex.EncodeToString(b[:])
	}
	return r.boot
}

// accept records pol's revision unless a newer one was accepted or pol was not
// built for this run. A request without an EgressSpec is revision 0: refused
// once the task has seen any revision.
func (r *revisionBook) accept(taskID string, pol *taskPolicy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rev, last := pol.revision, r.last[taskID]
	if rev < last || (rev != 0 && pol.boot != r.bootLocked()) {
		return &StalePolicyError{Revision: last, Boot: r.bootLocked()}
	}
	if rev == 0 {
		return nil
	}
	if r.last == nil {
		r.last = map[string]uint64{}
	}
	r.last[taskID] = rev
	return nil
}

// taskPolicy is the normalized network policy of one request.
type taskPolicy struct {
	revision             uint64
	boot                 string
	domains, exact, cidr []string
	deny                 []DenyRule
	route                egressroute.Route
}

// normalizeEgress validates s and puts it in canonical form. It is the only
// validation of an EgressSpec; running it twice changes nothing.
func normalizeEgress(s *EgressSpec) (dropped []string, err error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: egress: "+format, append([]any{ErrBadRequest}, a...)...)
	}
	if s.Revision == 0 {
		return nil, bad("revision must not be 0")
	}
	if s.Route == nil {
		return nil, bad("route is required")
	}
	route := *s.Route
	switch route.Mode {
	case EgressModeDirect:
		if route.ProxyURL != "" {
			return nil, bad("a direct route has no proxy_url")
		}
		route.Exceptions = nil // they only choose the way around a proxy
	case EgressModeProxy:
		if strings.TrimSpace(route.ProxyURL) == "" || len(route.ProxyURL) > maxProxyURLBytes {
			return nil, bad("proxy_url is empty or longer than %d bytes", maxProxyURLBytes)
		}
		r, err := egressroute.New(route.ProxyURL, route.Exceptions)
		if err != nil {
			return nil, bad("%v", err)
		}
		if err := checkProxyHost(r.ProxyHostPort()); err != nil {
			return nil, bad("%v", err)
		}
		route.ProxyURL, route.Exceptions = r.ProxyURL(), r.Exceptions()
	default:
		return nil, bad("route mode must be %q or %q", EgressModeDirect, EgressModeProxy)
	}
	s.Route = &route

	if len(s.Domains) > MaxScopeEntries || len(s.ExactDomains) > MaxScopeEntries || len(s.CIDRs) > MaxScopeEntries {
		return nil, bad("more than %d scope entries", MaxScopeEntries)
	}
	var d1, d2, d3 []string
	s.Domains, d1 = filterScope(s.Domains, canonScopeDomain)
	s.ExactDomains, d2 = filterScope(s.ExactDomains, canonExactDomain)
	s.CIDRs, d3 = filterScope(s.CIDRs, canonScopeCIDR)
	if joinedLen(s.Domains) > MaxScopeBytes || joinedLen(s.ExactDomains) > MaxScopeBytes || joinedLen(s.CIDRs) > MaxScopeBytes {
		return nil, bad("scope lists longer than %d bytes", MaxScopeBytes)
	}
	if err := validateDenyRules(s.DenyRules); err != nil {
		return nil, err
	}
	return slices.Concat(d1, d2, d3), nil
}

// canonExactDomain refuses a wildcard: an exact entry is one name.
func canonExactDomain(d string) (string, bool) {
	if strings.HasPrefix(d, "*") || strings.HasPrefix(d, ".") {
		return d, false
	}
	return canonScopeDomain(d)
}

// checkProxyHost refuses a proxy address that is plainly the sandbox's own or a
// platform one. The task proxy checks what a name resolves to.
func checkProxyHost(hostport string) error {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return errors.New("proxy address has no host and port")
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	local := name == "localhost" || strings.HasSuffix(name, ".localhost")
	if a, err := netip.ParseAddr(host); err == nil {
		local = forbiddenProxyAddr(a, nil)
	}
	if local {
		return fmt.Errorf("the sandbox cannot use a proxy on a loopback, link-local or metadata address; for a proxy on this machine write %s", hostGatewayName)
	}
	return nil
}

// forbiddenProxyAddr reports whether the global proxy must not be reached at a:
// loopback, unspecified, link-local, multicast, metadata, or one of own.
func forbiddenProxyAddr(a netip.Addr, own []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc([]netip.Addr{a, unNAT64(a)}, func(a netip.Addr) bool {
		return a.IsMulticast() || IsNeverAllowedIP(a) ||
			slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(a) })
	})
}

// unNAT64 returns the IPv4 address a NAT64 form of it reaches.
func unNAT64(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if nat64WKP.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

// requestPolicy is the policy of an exec or MCP request: its EgressSpec, or the
// original scope fields with a direct route. Block rules of both places apply.
func requestPolicy(spec *EgressSpec, domains, cidrs []string, deny []DenyRule) (*taskPolicy, error) {
	if spec == nil {
		return &taskPolicy{domains: domains, cidr: cidrs, deny: deny, route: egressroute.Direct()}, nil
	}
	if len(domains) > 0 || len(cidrs) > 0 {
		return nil, fmt.Errorf("%w: scope_domains and scope_cidrs must be empty with egress", ErrBadRequest)
	}
	s := *spec
	if _, err := normalizeEgress(&s); err != nil {
		return nil, err
	}
	rules := slices.Clone(s.DenyRules)
	for _, r := range deny {
		if !slices.Contains(rules, r) {
			rules = append(rules, r)
		}
	}
	if err := validateDenyRules(rules); err != nil {
		return nil, err
	}
	route := egressroute.Direct()
	if s.Route.Mode == EgressModeProxy {
		var err error
		if route, err = egressroute.New(s.Route.ProxyURL, s.Route.Exceptions); err != nil {
			return nil, fmt.Errorf("%w: egress: %v", ErrBadRequest, err)
		}
	}
	return &taskPolicy{revision: s.Revision, boot: s.Boot, domains: s.Domains, exact: s.ExactDomains, cidr: s.CIDRs, deny: rules, route: route}, nil
}

func (p *taskPolicy) proxied() bool { return p.route.Mode() == egressroute.ModeProxy }

// extended reports whether the policy needs an image that knows EnvEgress*.
func (p *taskPolicy) extended() bool { return p.proxied() || len(p.exact) > 0 }

// fingerprint identifies the policy. It holds the proxy's credentials: keep it
// in memory and never publish it or a hash of it.
func (p *taskPolicy) fingerprint() string {
	sh := scopeFingerprint(p.domains, p.cidr, p.deny)
	if p.extended() {
		// The same length-prefixed encoding, over the additional fields.
		sh += "|egress=" + scopeFingerprint(p.exact, p.route.Exceptions(), []DenyRule{{Kind: "proxy", Pattern: p.route.ProxyURL()}})
	}
	return sh
}

// scopeEnv is the scope and route part of the egress proxy's environment.
func (p *taskPolicy) scopeEnv() [][2]string {
	domains, cidrs := strings.Join(p.domains, ","), strings.Join(p.cidr, ",")
	if !p.extended() {
		return [][2]string{{"ARTEX_SCOPE_DOMAINS", domains}, {"ARTEX_SCOPE_CIDRS", cidrs}}
	}
	mode := EgressModeDirect
	if p.proxied() {
		mode = EgressModeProxy
	}
	env := [][2]string{
		{"ARTEX_SCOPE_DOMAINS", ""}, {"ARTEX_SCOPE_CIDRS", ""},
		{EnvEgressDomains, domains}, {EnvEgressExactDomains, strings.Join(p.exact, ",")}, {EnvEgressCIDRs, cidrs}, {EnvEgressRoute, mode},
	}
	if p.proxied() {
		env = append(env, [2]string{EnvEgressProxyURL, p.route.ProxyURL()},
			[2]string{EnvEgressProxyExceptions, strings.Join(p.route.Exceptions(), ",")})
	}
	return env
}

// widens reports whether p only opens more than old: same route, no scope entry
// gone and no block rule added. Such a change need not cut running commands.
func (p *taskPolicy) widens(old *taskPolicy) bool {
	if p.route.ProxyURL() != old.route.ProxyURL() || !slices.Equal(p.route.Exceptions(), old.route.Exceptions()) {
		return false
	}
	name := func(d string) string {
		return strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*."), ".")
	}
	set := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, d := range list {
			m[name(d)] = true
		}
		return m
	}
	domains, exact := set(p.domains), set(p.exact)
	for _, d := range old.domains {
		if !domains[name(d)] {
			return false
		}
	}
	for _, d := range old.exact {
		if !exact[name(d)] && !domains[name(d)] {
			return false
		}
	}
	cidrs := scopePrefixes(p.cidr)
	for _, o := range scopePrefixes(old.cidr) {
		if !slices.ContainsFunc(cidrs, func(n netip.Prefix) bool { return n.Bits() <= o.Bits() && n.Contains(o.Addr()) }) {
			return false
		}
	}
	had := make(map[DenyRule]bool, len(old.deny))
	for _, r := range old.deny {
		had[r] = true
	}
	return !slices.ContainsFunc(p.deny, func(r DenyRule) bool { return !had[r] })
}

// scrub removes the proxy's address and credentials from a message.
func (p *taskPolicy) scrub(msg string) string {
	raw := p.route.ProxyURL()
	if raw == "" {
		return msg
	}
	secrets := []string{raw, p.route.ProxyHostPort()}
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		secrets = append(secrets, u.User.String())
		if pass, ok := u.User.Password(); ok && pass != "" {
			secrets = append(secrets, pass)
		}
	}
	for _, s := range secrets {
		msg = strings.ReplaceAll(msg, s, "***")
	}
	return msg
}

// scrubbedError replaces the text of an error and keeps its identity.
type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// EgressRouteFromEnv reads the global proxy of the task's egress proxy from the
// variables the runner sets; nil means none.
func EgressRouteFromEnv(lookup func(string) (string, bool)) (*egressroute.Route, error) {
	mode, extended := lookup(EnvEgressRoute)
	for _, name := range []string{EnvEgressDomains, EnvEgressExactDomains, EnvEgressCIDRs, EnvEgressProxyURL, EnvEgressProxyExceptions, EnvEgressProxyForbidden} {
		if _, ok := lookup(name); ok {
			extended = true
		}
	}
	if !extended {
		return nil, nil
	}
	raw, _ := lookup(EnvEgressProxyURL)
	switch mode {
	case EgressModeDirect:
		if raw != "" {
			return nil, fmt.Errorf("%s is set with a direct route", EnvEgressProxyURL)
		}
		return nil, nil
	case EgressModeProxy:
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("%s is empty", EnvEgressProxyURL)
		}
		exceptions, _ := lookup(EnvEgressProxyExceptions)
		// The errors of egressroute never quote the proxy address.
		route, err := egressroute.New(raw, ParseCSV(exceptions))
		if err != nil {
			return nil, err
		}
		return &route, nil
	}
	return nil, fmt.Errorf("%s must be %q or %q", EnvEgressRoute, EgressModeDirect, EgressModeProxy)
}

// routed reports whether approved traffic leaves through a global proxy.
func (p *EgressPolicy) routed() bool {
	return p.Route != nil && p.Route.Mode() == egressroute.ModeProxy
}

// proxyMemory holds every address the global proxy's name has resolved to in
// this container's life: with rotating DNS an earlier one still is the proxy.
type proxyMemory struct {
	mu   sync.Mutex
	seen map[netip.AddrPort]bool
}

// isProxy records the proxy's current endpoints and reports whether target is
// one of them or of an earlier answer. A nil memory keeps nothing.
func (m *proxyMemory) isProxy(endpoints []netip.AddrPort, target netip.AddrPort) bool {
	current := func(ep netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(unNAT64(ep.Addr()), ep.Port()) }
	if m == nil {
		return slices.ContainsFunc(endpoints, func(ep netip.AddrPort) bool { return current(ep) == target })
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[netip.AddrPort]bool{}
	}
	for _, ep := range endpoints {
		m.seen[current(ep)] = true
	}
	return m.seen[target]
}

// Route labels of the audit log while a global proxy is configured.
const egressRouteDirect = string(egressroute.ViaDirect)

var errProxyTarget = errors.New("egress denied: the global proxy cannot be a target")

// isRouteError reports a failure of the global proxy, not of the target.
func isRouteError(err error) bool {
	return errors.Is(err, egressroute.ErrProxy) || errors.Is(err, egressroute.ErrBlocked) || errors.Is(err, egressroute.ErrProtocol)
}

// routeLabel is the audit log's route field, empty without a global proxy.
func (p *EgressPolicy) routeLabel(ip string, port int, protocol string) string {
	if p.Route == nil || p.Route.Mode() != egressroute.ModeProxy {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	if strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) {
		return egressRouteDirect
	}
	via, _ := p.Route.Via(addr)
	return string(via)
}

// dialRoute opens target, the already checked and pinned addr:port, the way the
// global proxy setting says. The proxy's own address is never a target: a
// CONNECT to it would reach any host from there.
func (p *EgressPolicy) dialRoute(ctx context.Context, host, target string, addr netip.Addr, port int, protocol string, direct egressroute.DialFunc) (net.Conn, error) {
	// The proxy's name is refused too: it may resolve elsewhere by the next dial.
	if name, proxyPort, err := net.SplitHostPort(p.Route.ProxyHostPort()); err == nil && proxyPort == strconv.Itoa(port) &&
		strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(host, ".")) {
		return nil, errProxyTarget
	}
	endpoints, err := p.Route.ProxyEndpoints(ctx, p.resolve)
	if err != nil {
		return nil, fmt.Errorf("%w (cannot resolve the proxy)", egressroute.ErrProxy)
	}
	if p.proxySeen.isProxy(endpoints, netip.AddrPortFrom(unNAT64(addr), uint16(port))) {
		return nil, errProxyTarget
	}
	// ADB devices are reached over the filtered SOCKS5 path only, never
	// through the proxy.
	if strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) {
		return direct(ctx, "tcp", target)
	}
	for _, ep := range endpoints {
		if forbiddenProxyAddr(ep.Addr(), p.ProxyForbidden) {
			return nil, fmt.Errorf("%w (its address is loopback, link-local, metadata or an ARTEX network)", egressroute.ErrProxy)
		}
	}
	// The hop dials the addresses just checked, never the name again.
	hop := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var last error = egressroute.ErrProxy
		for i, ep := range endpoints {
			dial := p.ProxyHop
			if dial == nil {
				dial = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
			}
			// An address that hangs gets its share of the time, not all of it.
			actx, cancel := context.WithCancel(ctx)
			if deadline, ok := ctx.Deadline(); ok {
				cancel()
				actx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(endpoints)-i))
			}
			conn, err := dial(actx, network, ep.String())
			cancel()
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	conn, _, err := p.Route.Dial(ctx, "tcp", target, direct, hop)
	return conn, err
}
