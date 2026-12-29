package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// The exit IP (D-29.2), as the service the operator named in proxy_check_url
// sees it, once from the panel and once from a sandbox. It runs on the
// operator's click only. There is never a direct fallback: the route decides how
// each side goes, and a side that cannot go that way is not measured. The
// addresses stay in memory and reach the operator only: no agent, report or log.

// netcheckTask is the reserved id of the sandbox a measurement runs in. It is
// no task: its network holds the service alone, no task's scope changes, and
// revocation never sends it a policy.
const netcheckTask = "netcheck"

// netcheckScript takes the service address from the environment and hands it to
// curl on stdin: it can hold a token, and arguments are visible to whoever lists
// the processes (printf is a shell builtin). -q ignores any curlrc, there is no
// -L and no -k, and stderr is never read. --max-filesize does not stop a chunked
// answer: the runner cuts that one and it is refused here.
const netcheckScript = `printf 'url = "%s"\n' "$NETCHECK_URL" | curl -q -sS -g --proto =http,https --max-time 15 --max-filesize 64 -w '\n%{http_code}' -K -`

// netcheckURL keeps the address inside the quotes of the curl config line.
var netcheckURL = strings.NewReplacer(`"`, "%22", `\`, "%5C")

var (
	netcheckMinInterval = 10 * time.Second // the sandbox side is not paced by the governor
	netcheckLookup      = net.DefaultResolver.LookupNetIP
	netcheckDial        = (&net.Dialer{}).DialContext
)

// Why a side has no address.
const (
	ipFailed            = "failed"
	ipRouteBlocked      = "route_blocked"
	ipBlockedByRule     = "blocked_by_rule"
	ipRulesUnread       = "rules_unread"
	ipPrivateAddress    = "private_address"
	ipRunnerUnknown     = "runner_unknown"
	ipRunnerUnsupported = "runner_unsupported"
	ipSandboxOff        = "sandbox_off"
)

// Verdicts of a measurement.
const (
	ipSame          = "same"
	ipDifferent     = "different"
	ipNotComparable = "not_comparable" // IPv4 against IPv6
	ipPanelOnly     = "panel_only"
	ipUnknown       = "unknown"
)

type egressIPSide struct {
	IP     string `json:"ip,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type egressIPResult struct {
	At      time.Time    `json:"at"`
	Panel   egressIPSide `json:"panel"`
	Sandbox egressIPSide `json:"sandbox"`
	Verdict string       `json:"verdict"`
}

// netcheckKey is what a measurement holds for: any change makes it void.
type netcheckKey struct {
	routeGen     uint64
	mode         string
	url, sandbox string
}

type netcheckState struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	started time.Time
	result  *egressIPResult
	key     netcheckKey
}

func (s *Server) netcheckKeyFor(rawURL string) netcheckKey {
	return netcheckKey{routeGen: s.m.routeGen.Load(), mode: string(s.m.EgressRoute().Mode()), url: rawURL, sandbox: s.sandboxMode}
}

// lastEgressIP is the stored measurement while it still holds; one that does not
// is dropped, so going back to an old setting does not bring it back.
func (s *Server) lastEgressIP(rawURL string) *egressIPResult {
	key := s.netcheckKeyFor(rawURL)
	st := &s.netcheck
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.result != nil && st.key != key {
		st.result = nil
	}
	return st.result
}

// cancelNetcheck voids the running and the stored measurement: the route or the
// block rules changed. The measurement removes its own sandbox when it ends.
func (s *Server) cancelNetcheck() {
	st := &s.netcheck
	st.mu.Lock()
	defer st.mu.Unlock()
	st.result = nil
	if st.cancel != nil {
		st.cancel()
	}
}

// removeOrphanNetcheck removes what a measurement cut short by a restart left.
func (s *Server) removeOrphanNetcheck() {
	st := &s.netcheck
	st.mu.Lock()
	running := st.running
	if !running {
		st.running = true // no measurement may start under the removal
	}
	st.mu.Unlock()
	if running {
		return
	}
	s.dropNetcheck()
	st.mu.Lock()
	st.running = false
	st.mu.Unlock()
}

// dropNetcheck deletes the measurement sandbox and its work and audit folders.
func (s *Server) dropNetcheck() {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := s.sandboxClient.Delete(ctx, netcheckTask); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[egress-ip] the measurement sandbox was not removed: %v", err)
		return // its folders may still be mounted
	}
	for _, dir := range []string{"tasks", "egress-audit"} {
		if err := os.RemoveAll(filepath.Join(s.m.dir, dir, netcheckTask)); err != nil {
			log.Printf("[egress-ip] %s/%s not removed: %v", dir, netcheckTask, err)
		}
	}
}

// measureEgressIP: POST /api/egress-ip/measure. The service comes from the
// settings, never from the request.
func (s *Server) measureEgressIP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	raw, _, err := pg.GetSetting(settingProxyCheckURL)
	if err != nil {
		log.Printf("[egress-ip] setting not read: %v", err)
		writeErr(w, 500, "the IP check service setting could not be read")
		return
	}
	service, err := validateProxyCheckURL(raw)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if service == nil {
		writeErr(w, 409, "no IP check service is set")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	st := &s.netcheck
	st.mu.Lock()
	if st.running {
		st.mu.Unlock()
		writeErr(w, 409, "a measurement is already running")
		return
	}
	if wait := netcheckMinInterval - time.Since(st.started); wait > 0 {
		st.mu.Unlock()
		writeErr(w, 429, "a measurement ran a moment ago; try again in a few seconds")
		return
	}
	st.running, st.cancel, st.result = true, cancel, nil
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		// The interval counts from the end: a measurement can outlast it.
		st.running, st.cancel, st.started = false, nil, time.Now()
		st.mu.Unlock()
	}()

	// A route change cancels at once, before its request is done.
	s.m.onRouteBump(s.cancelNetcheck)
	key := s.netcheckKeyFor(raw)
	// still is asked again right before anything leaves this machine.
	still := func() bool { return ctx.Err() == nil && s.netcheckKeyFor(raw) == key }
	res := s.measureBothSides(ctx, pg, service, still)

	// Read before the lock: every global revocation waits for it.
	current, _, err := pg.GetSetting(settingProxyCheckURL)
	unchanged := err == nil && current == raw && s.netcheckKeyFor(raw) == key
	st.mu.Lock()
	changed := !unchanged || ctx.Err() != nil
	if !changed {
		st.result, st.key = res, key
	}
	st.mu.Unlock()
	if changed {
		writeErr(w, 409, "the route or the settings changed during the measurement; nothing was kept")
		return
	}
	log.Printf("[egress-ip] measured: %s", res.Verdict) // never the addresses
	writeJSON(w, 200, res)
}

func (s *Server) measureBothSides(ctx context.Context, pg *db.DB, service *url.URL, still func() bool) *egressIPResult {
	res := &egressIPResult{At: time.Now().UTC(), Verdict: ipUnknown}
	both := func(reason string) *egressIPResult {
		res.Panel.Reason, res.Sandbox.Reason = reason, reason
		return res
	}
	// The global block rules hold for both sides: unread, nothing is measured.
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[egress-ip] block rules not read: %v", err)
		return both(ipRulesUnread)
	}
	if netcheckBlocked(rules, service, nil) {
		return both(ipBlockedByRule)
	}
	host := service.Hostname()
	if a, err := netip.ParseAddr(host); err == nil && intercept.IsNonPublicAddr(a) {
		return both(ipPrivateAddress)
	}
	route := s.m.EgressRoute()
	switch route.Mode() {
	case egressroute.ModeDirect:
		res.Panel = panelDirectIP(ctx, service, rules, still)
	case egressroute.ModeProxy:
		res.Panel = panelProxyIP(ctx, route.ProxyURL(), service, still)
	default:
		return both(ipRouteBlocked)
	}
	// What the panel found out about the service holds for the sandbox too.
	if r := res.Panel.Reason; r == ipPrivateAddress || r == ipBlockedByRule {
		return both(r)
	}
	res.Sandbox = s.sandboxIP(ctx, service, rules, still)

	switch {
	case res.Sandbox.Reason == ipSandboxOff && res.Panel.IP != "":
		res.Verdict = ipPanelOnly
	case res.Panel.IP == "" || res.Sandbox.IP == "":
	default:
		p, _ := netip.ParseAddr(res.Panel.IP)
		b, _ := netip.ParseAddr(res.Sandbox.IP)
		switch {
		case p == b:
			res.Verdict = ipSame
		case p.Is4() != b.Is4():
			res.Verdict = ipNotComparable
		default:
			res.Verdict = ipDifferent
		}
	}
	return res
}

func netcheckBlocked(rules []db.AssetInterceptRule, service *url.URL, ips []string) bool {
	var domains []string
	host := service.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, host)
	} else {
		domains = []string{host}
	}
	_, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, []string{service.String()})
	return hit
}

// ipFrom reads a body that holds an IP address and nothing else.
func ipFrom(body string) egressIPSide {
	a, err := netip.ParseAddr(strings.TrimSpace(body))
	if len(body) > proxyCheckBodyLimit || err != nil || a.Zone() != "" {
		return egressIPSide{Reason: ipFailed}
	}
	return egressIPSide{IP: a.Unmap().String()}
}

func panelProxyIP(ctx context.Context, proxyURL string, service *url.URL, still func() bool) egressIPSide {
	proxy, err := traffic.ValidateProxyURL(proxyURL)
	if err != nil {
		return egressIPSide{Reason: ipRouteBlocked}
	}
	ctx, cancel := context.WithTimeout(ctx, proxyCheckTimeout)
	defer cancel()
	res, err := egress.Do(egress.Current(), ctx, service, func() (proxyCheckResult, error) {
		if !still() { // the route changed while waiting for the slot
			return proxyCheckResult{}, nil
		}
		return probeProxy(ctx, proxy, service), nil
	})
	if err != nil || !res.OK || res.EgressIP == "" {
		return egressIPSide{Reason: ipFailed}
	}
	return ipFrom(res.EgressIP)
}

// panelDirectIP is the direct side, with the limits of a proxy check: 15 s, no
// environment proxy, no redirect, one lookup, and a connection to nothing but
// the public address that lookup was checked to give.
func panelDirectIP(ctx context.Context, service *url.URL, rules []db.AssetInterceptRule, still func() bool) egressIPSide {
	ctx, cancel := context.WithTimeout(ctx, proxyCheckTimeout)
	defer cancel()
	res, err := egress.Do(egress.Current(), ctx, service, func() (egressIPSide, error) {
		// A proxy set while waiting for the slot: not even the lookup.
		if !still() {
			return egressIPSide{Reason: ipFailed}, nil
		}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(service.Hostname()); err == nil {
			addrs = []netip.Addr{a}
		} else if addrs, err = netcheckLookup(ctx, "ip", service.Hostname()); err != nil || len(addrs) == 0 {
			return egressIPSide{Reason: ipFailed}, nil
		}
		ips := make([]string, len(addrs))
		for i, a := range addrs {
			if intercept.IsNonPublicAddr(a) {
				return egressIPSide{Reason: ipPrivateAddress}, nil
			}
			ips[i] = a.Unmap().String()
		}
		if netcheckBlocked(rules, service, ips) {
			return egressIPSide{Reason: ipBlockedByRule}, nil
		}
		target := net.JoinHostPort(ips[0], echoPort(service))
		tr := &http.Transport{Proxy: nil, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: proxyCheckRootCAs},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if !still() { // the route changed during the lookup
					return nil, errors.New("the route changed")
				}
				return netcheckDial(ctx, network, target)
			}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, service.String(), nil)
		if err != nil {
			return egressIPSide{Reason: ipFailed}, nil
		}
		req.Header.Set("User-Agent", "artex-proxy-check")
		resp, err := client.Do(req)
		if err != nil {
			return egressIPSide{Reason: ipFailed}, nil
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, proxyCheckBodyLimit+1))
		if err != nil || resp.StatusCode != http.StatusOK {
			return egressIPSide{Reason: ipFailed}, nil
		}
		return ipFrom(string(body)), nil
	})
	if err != nil { // waited for a pacing slot until the time ran out
		return egressIPSide{Reason: ipFailed}
	}
	return res
}

// sandboxIP runs the fixed command in a sandbox of its own, whose network is
// the service alone, behind the global block rules and the route of the tasks.
func (s *Server) sandboxIP(ctx context.Context, service *url.URL, rules []db.AssetInterceptRule, still func() bool) egressIPSide {
	// Without a sandbox nothing runs on this machine for it.
	if s.sandboxMode != sandbox.ModeRequired {
		return egressIPSide{Reason: ipSandboxOff}
	}
	if s.sandboxClient == nil {
		return egressIPSide{Reason: ipRunnerUnknown}
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	h, err := s.sandboxClient.Health(hctx)
	cancel()
	if err != nil || !h.OK || !h.Docker || h.Recovering {
		return egressIPSide{Reason: ipRunnerUnknown}
	}
	s.m.observeRunner(h)
	// Every route feature of the Docker runner is asked for, also with a direct
	// route: the Kubernetes runner lacks the proxy one and passes the environment,
	// the address included, in the arguments of its API call. Nothing runs there.
	if !hasFeature(h.Features, sandbox.FeatureEgressSpec) || !hasFeature(h.Features, sandbox.FeatureEgressProxy) {
		return egressIPSide{Reason: ipRunnerUnsupported}
	}

	var deny []sandbox.DenyRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		req := assetInterceptRuleReq{Kind: r.Kind, Pattern: r.Pattern}
		if err := validateAssetInterceptRuleReq(&req); err != nil {
			return egressIPSide{Reason: ipRulesUnread} // a rule that cannot be applied
		}
		switch req.Kind {
		case "exact_url", "fuzzy_url", "fuzzy_ip": // matched above; no network form
		default:
			deny = append(deny, sandbox.DenyRule{Kind: req.Kind, Pattern: req.Pattern})
		}
	}

	s.dropNetcheck()
	defer s.dropNetcheck()
	for attempt := 0; ; attempt++ {
		spec := sandbox.EgressSpec{Revision: s.m.egressRevision(), DenyRules: deny}
		var features []string
		features, spec.Boot, _ = s.m.runnerStatus(-1)
		spec.Route = s.m.routeSpec()
		if spec.Route.Mode == agent.EgressRouteBlocked {
			return egressIPSide{Reason: ipRouteBlocked}
		}
		// Asked again: the runner can have restarted as another one.
		if !hasFeature(features, sandbox.FeatureEgressSpec) || !hasFeature(features, sandbox.FeatureEgressProxy) {
			return egressIPSide{Reason: ipRunnerUnsupported}
		}
		// The one host, never its subdomains nor a network around it.
		if a, err := netip.ParseAddr(service.Hostname()); err == nil {
			spec.CIDRs = []string{netip.PrefixFrom(a, a.BitLen()).String()}
		} else {
			spec.ExactDomains = []string{strings.ToLower(strings.TrimSuffix(service.Hostname(), "."))}
		}
		if !still() {
			return egressIPSide{Reason: ipFailed}
		}
		ectx, ecancel := context.WithTimeout(ctx, 90*time.Second)
		resp, err := s.sandboxClient.Exec(ectx, netcheckTask, sandbox.ExecRequest{
			Argv: []string{"sh", "-c", netcheckScript}, Env: map[string]string{"NETCHECK_URL": netcheckURL.Replace(service.String())},
			TimeoutMS: 20000, Egress: &spec,
		})
		ecancel()
		var stale *sandbox.StalePolicyError
		if errors.As(err, &stale) && attempt == 0 {
			s.m.observeStalePolicy(stale)
			s.m.bumpEgressRevision()
			continue
		}
		// Neither the error nor the output is logged or shown: both can hold the
		// address of the service or text of the far end.
		if err != nil || resp.ExitCode != 0 || resp.TimedOut || resp.Truncated {
			return egressIPSide{Reason: ipFailed}
		}
		i := strings.LastIndexByte(resp.Stdout, '\n')
		if i < 0 || resp.Stdout[i+1:] != "200" {
			return egressIPSide{Reason: ipFailed}
		}
		return ipFrom(resp.Stdout[:i])
	}
}

func hasFeature(features []string, want string) bool { return slices.Contains(features, want) }
