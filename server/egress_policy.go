package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/sandbox"
)

// errInvalidRule marks a stored rule that cannot be turned into network policy.
var errInvalidRule = errors.New("invalid network rule")

// runnerRecheck is how old the cached health of the runner may be where the
// operator reads a state from it.
const runnerRecheck = 10 * time.Second

// egressControl is what the panel knows about the runner and the revision it
// stamps on policies.
type egressControl struct {
	revision atomic.Uint64

	mu       sync.Mutex
	client   SandboxClient
	known    bool
	features []string
	boot     string
	checked  time.Time
	failed   time.Time // last health that did not answer
	// The last full list of what runs on the runner, and what was sent to it
	// since: together they say which tasks may have containers.
	listed     bool
	tasks      map[string]bool
	unlisted   bool // workers the runner counts but does not name
	sent       map[string]bool
	fresh      map[string]bool // tasks created by this process
	recovering bool
	blocker    string

	// onRestart runs when the runner is found to have a new boot id, and
	// onPolicyError when a task's policy cannot be built for a command.
	onRestart     func()
	onPolicyError func(taskID string)
	policyErrors  map[string]time.Time
}

// policyErrorEvery limits the revocations an unreadable policy starts: every
// command and check of the task meets it.
const policyErrorEvery = 30 * time.Second

func (m *Manager) policyErrorDue(taskID string) bool {
	c := &m.egress
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.policyErrors[taskID]) < policyErrorEvery {
		return false
	}
	if c.policyErrors == nil {
		c.policyErrors = map[string]time.Time{}
	}
	c.policyErrors[taskID] = time.Now()
	return true
}

// egressRevision starts from the clock, so that a restarted panel stays ahead
// of what the runner already accepted.
func (m *Manager) egressRevision() uint64 {
	m.egress.revision.CompareAndSwap(0, uint64(time.Now().UnixMicro()))
	return m.egress.revision.Load()
}

// bumpEgressRevision follows a committed restriction and precedes its update.
func (m *Manager) bumpEgressRevision() {
	m.egressRevision()
	m.egress.revision.Add(1)
}

func (m *Manager) setRunner(client SandboxClient) {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	m.egress.client, m.egress.known, m.egress.failed = client, false, time.Time{}
}

// observeRunner records a successful health answer.
func (m *Manager) observeRunner(h sandbox.HealthResponse) {
	if !h.OK {
		return
	}
	c := &m.egress
	c.mu.Lock()
	restarted := c.known && h.Boot != "" && h.Boot != c.boot
	c.known, c.features, c.boot, c.checked = true, h.Features, h.Boot, time.Now()
	c.failed, c.recovering, c.blocker = time.Time{}, h.Recovering, h.RecoveryBlocker
	// The list of a recovering runner is incomplete: the last full one is kept.
	if !h.Recovering {
		c.listed, c.unlisted = true, len(h.TaskIDs) == 0 && h.Workers > 0
		c.tasks = map[string]bool{}
		for _, id := range h.TaskIDs {
			c.tasks[id] = true
		}
		// A runner with the update looks for containers: what it does not list
		// has none.
		if slices.Contains(h.Features, sandbox.FeatureEgressUpdate) && !c.unlisted {
			for id := range c.sent {
				if !c.tasks[id] {
					delete(c.sent, id)
				}
			}
		}
	}
	notify := c.onRestart
	c.mu.Unlock()
	if restarted && notify != nil {
		notify()
	}
}

// markSent records that a command of id went to the runner in this run.
func (m *Manager) markSent(id string) {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	if m.egress.sent == nil {
		m.egress.sent = map[string]bool{}
	}
	m.egress.sent[id] = true
}

// hasContainers reports whether something of id may be on the runner, and
// whether the panel has ever had the runner's list to say so.
func (m *Manager) hasContainers(id string) (may, listed bool) {
	c := &m.egress
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent[id] || c.tasks[id] || c.unlisted, c.listed
}

// markFresh records a task created by this process: it has no containers but
// those of commands sent since.
func (m *Manager) markFresh(id string) {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	if m.egress.fresh == nil {
		m.egress.fresh = map[string]bool{}
	}
	m.egress.fresh[id] = true
}

// survivorsUnknown reports that the runner's list was never read and id may have
// run before this process started.
func (m *Manager) survivorsUnknown(id string) bool {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	return !m.egress.listed && !m.egress.fresh[id]
}

// recoveryNote is what the operator is told while the runner is recovering.
func (m *Manager) recoveryNote() string {
	c := &m.egress
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.recovering:
		return ""
	case c.blocker != "":
		return "The sandbox runner is still recovering its containers: " + c.blocker + "."
	}
	return "The sandbox runner is still recovering its containers."
}

// runnerRetryAfter is how long an unanswered health is remembered, so that a
// hung runner does not delay every read.
const runnerRetryAfter = 10 * time.Second

// runnerStatus is the last health of the runner, asked again when there is none
// or it is older than maxAge (maxAge < 0 never expires it, 0 always asks).
func (m *Manager) runnerStatus(maxAge time.Duration) (features []string, boot string, known bool) {
	c := &m.egress
	c.mu.Lock()
	client, fresh := c.client, c.known && (maxAge < 0 || time.Since(c.checked) < maxAge)
	if maxAge != 0 && time.Since(c.failed) < runnerRetryAfter {
		client = nil
	}
	c.mu.Unlock()
	if !fresh && client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		h, err := client.Health(ctx)
		cancel()
		if err == nil {
			m.observeRunner(h)
		} else {
			c.mu.Lock()
			c.failed = time.Now()
			c.mu.Unlock()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.features, c.boot, c.known
}

// runnerReached reports that the runner has answered once. One that never did is
// asked now, whatever failure is remembered: it may just have come back.
func (m *Manager) runnerReached() bool {
	m.egress.mu.Lock()
	known := m.egress.known
	m.egress.mu.Unlock()
	if !known {
		_, _, known = m.runnerStatus(0)
	}
	return known
}

// runnerPolicyStamp is the revision and boot of the next request; both are zero
// for a runner that does not know EgressSpec.
func (m *Manager) runnerPolicyStamp() (uint64, string) {
	// The revision is read before the policy it stamps.
	rev := m.egressRevision()
	features, boot, _ := m.runnerStatus(-1)
	if !slices.Contains(features, sandbox.FeatureEgressSpec) {
		return 0, ""
	}
	return rev, boot
}

// runnerConfirmsNotFound reports whether "not found" from Kill proves that
// nothing of the task runs: only a runner with egress_update looks for the
// containers first, an older one may merely have forgotten a live worker.
func (m *Manager) runnerConfirmsNotFound() bool {
	if m == nil {
		return false
	}
	features, _, _ := m.runnerStatus(30 * time.Second)
	return slices.Contains(features, sandbox.FeatureEgressUpdate)
}

// observeStalePolicy takes what a refusing runner holds.
func (m *Manager) observeStalePolicy(stale *sandbox.StalePolicyError) {
	for {
		cur := m.egressRevision()
		if stale.Revision <= cur || m.egress.revision.CompareAndSwap(cur, stale.Revision) {
			break
		}
	}
	m.runnerStatus(0)
	if stale.Boot == "" {
		return
	}
	c := &m.egress
	c.mu.Lock()
	restarted := c.boot != "" && c.boot != stale.Boot
	c.boot = stale.Boot
	notify := c.onRestart
	c.mu.Unlock()
	if restarted && notify != nil {
		notify()
	}
}

// sandboxed reports that commands run behind a runner.
func (m *Manager) sandboxed() bool {
	m.egress.mu.Lock()
	defer m.egress.mu.Unlock()
	return m.egress.client != nil
}

// routeBlockReason says why no command can use the route, or "".
func (m *Manager) routeBlockReason() string {
	route := m.EgressRoute()
	switch {
	case route.Mode() == egressroute.ModeBlocked:
		return "the global proxy setting is not usable"
	case route.Mode() == egressroute.ModeProxy && m.sandboxed() && proxyOnLoopback(route):
		return "the proxy is on 127.0.0.1, which the sandbox cannot reach: write host.docker.internal"
	}
	return ""
}

// routeSpec is the global proxy setting in the shape of the runner contract.
func (m *Manager) routeSpec() *sandbox.EgressRouteSpec {
	if m.routeBlockReason() != "" {
		return &sandbox.EgressRouteSpec{Mode: agent.EgressRouteBlocked}
	}
	route := m.EgressRoute()
	switch route.Mode() {
	case egressroute.ModeDirect:
		return &sandbox.EgressRouteSpec{Mode: sandbox.EgressModeDirect}
	case egressroute.ModeProxy:
		return &sandbox.EgressRouteSpec{Mode: sandbox.EgressModeProxy, ProxyURL: route.ProxyURL(), Exceptions: route.Exceptions()}
	}
	return &sandbox.EgressRouteSpec{Mode: agent.EgressRouteBlocked}
}

// taskPolicy is the one builder of a task's network policy: scope, exact
// domains, networks and block rules from one database snapshot, the route of the
// global proxy, and the revision, read first. An error leaves the grants empty.
// A nil Manager has no route and no runner.
func (m *Manager) taskPolicy(pg *db.DB, dataDir, taskID string) (agent.SandboxRunInfo, error) {
	var rev uint64
	var boot string
	if m != nil {
		rev, boot = m.runnerPolicyStamp()
	}
	info, err := taskSandboxRunInfoChecked(pg, dataDir, taskID)
	if m != nil {
		info.Route, info.Revision, info.Boot = m.routeSpec(), rev, boot
	}
	return info, err
}

// proxyOnLoopback reports a proxy on the panel's own loopback, which a sandbox
// cannot reach.
func proxyOnLoopback(route egressroute.Route) bool {
	host, _, err := net.SplitHostPort(route.ProxyHostPort())
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback() || ip.IsUnspecified()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// routeSupported refuses to start work whose commands would all be refused.
func routeSupported(route egressroute.Route, features []string) error {
	switch route.Mode() {
	case egressroute.ModeBlocked:
		return errors.New("cannot start task: the global proxy setting is not usable; fix it in Settings")
	case egressroute.ModeProxy:
		if !slices.Contains(features, sandbox.FeatureEgressSpec) || !slices.Contains(features, sandbox.FeatureEgressProxy) {
			return fmt.Errorf("cannot start task: %w: this sandbox runner cannot use the global proxy; update artex-runner", sandbox.ErrUnsupported)
		}
		if proxyOnLoopback(route) {
			return errors.New("cannot start task: the sandbox cannot reach a proxy on 127.0.0.1; write host.docker.internal")
		}
	}
	return nil
}

// Modes of egressState.
const (
	egressDirect        = "direct"
	egressProxy         = "proxy"
	egressBlockedProxy  = "blocked_proxy"
	egressBlockedRunner = "blocked_runner"
	egressPartial       = "partial"
)

// egressState says where target traffic really leaves from, as far as the panel
// can tell (D-13). "proxy" means configured, not verified.
type egressState struct {
	Mode  string   `json:"mode"`
	Notes []string `json:"notes"`
	// ExactDomains reports a runner that enforces exact domains as exact.
	ExactDomains bool `json:"exact_domains"`
}

func (s *Server) egressState() egressState {
	st := egressState{Mode: egressDirect, Notes: []string{}}
	if s.m == nil {
		return st
	}
	var features []string
	var known bool
	required := s.sandboxMode == sandbox.ModeRequired
	if required {
		features, _, known = s.m.runnerStatus(runnerRecheck)
		st.ExactDomains = slices.Contains(features, sandbox.FeatureEgressSpec)
	}
	route := s.m.EgressRoute()
	if route.Mode() == egressroute.ModeDirect {
		return st
	}
	off := s.sandboxMode == sandbox.ModeOff
	if route.Mode() == egressroute.ModeBlocked {
		// Without a sandbox nothing stops the commands of the agents.
		if off {
			st.Mode, st.Notes = egressPartial, []string{"sandbox_off", "proxy_invalid"}
			return st
		}
		st.Mode, st.Notes = egressBlockedProxy, []string{"proxy_invalid"}
		return st
	}
	st.Mode = egressProxy
	st.Notes = append(st.Notes, "dns_local", "adb_direct")
	if len(route.Exceptions()) > 0 {
		st.Notes = append(st.Notes, "exceptions")
	}
	if u, err := url.Parse(route.ProxyURL()); err == nil && u.Scheme == "https" {
		st.Notes = append(st.Notes, "proxy_https_unverified")
	}
	switch {
	case off:
		st.Mode = egressPartial
		st.Notes = append(st.Notes, "sandbox_off")
	case !required:
	case proxyOnLoopback(route):
		st.Mode = egressBlockedProxy
		st.Notes = append(st.Notes, "loopback_proxy")
	case !known:
		st.Mode = egressBlockedRunner
		st.Notes = append(st.Notes, "runner_unreachable")
	case !slices.Contains(features, sandbox.FeatureEgressSpec):
		st.Mode = egressBlockedRunner
	case !slices.Contains(features, sandbox.FeatureEgressProxy):
		st.Mode = egressBlockedRunner
		st.Notes = append(st.Notes, "kube_unsupported")
	}
	return st
}

// taskEgressState is egressState for one task: exact domains on an old runner
// stop it too.
func (s *Server) taskEgressState(taskID string) egressState {
	st := s.egressState()
	if s.sandboxMode == sandbox.ModeRequired && !st.ExactDomains && st.Mode == egressDirect {
		if info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, taskID); err == nil && len(info.ExactDomains) > 0 {
			st.Mode = egressBlockedRunner
			if _, _, known := s.m.runnerStatus(-1); !known {
				st.Notes = append(st.Notes, "runner_unreachable")
			}
		}
	}
	return st
}

// directEgressRefused answers 428 to an operator who starts work without having
// confirmed that part of its traffic leaves directly.
func (s *Server) directEgressRefused(confirmed bool) bool {
	return !confirmed && s.egressState().Mode == egressPartial
}

func writeDirectEgress(w http.ResponseWriter) {
	writeJSON(w, http.StatusPreconditionRequired, map[string]any{"code": "direct_egress",
		"error": "the sandbox is off, so commands leave from this machine's address and not through the global proxy; send confirm_direct_egress to go on"})
}

// confirmedDirectEgress reads the confirmation from the optional body of a
// request that otherwise has none.
func confirmedDirectEgress(r *http.Request) bool {
	var req struct {
		ConfirmDirectEgress bool `json:"confirm_direct_egress"`
	}
	if r.Body == nil || json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&req) != nil {
		return false
	}
	return req.ConfirmDirectEgress
}

// checkExactRulesSupported refuses a new task whose exact domain rules the
// runner would not enforce.
func (s *Server) checkExactRulesSupported(rules []db.TaskInterceptRuleInput) error {
	if s.sandboxMode != sandbox.ModeRequired || s.m == nil {
		return nil
	}
	for _, r := range rules {
		if r.Enabled && r.Action == "allow" && r.Kind == "exact_domain" {
			if features, _, _ := s.m.runnerStatus(-1); !slices.Contains(features, sandbox.FeatureEgressSpec) {
				return fmt.Errorf("cannot start task: %w: this sandbox runner cannot enforce an exact domain; update artex-runner", sandbox.ErrUnsupported)
			}
		}
	}
	return nil
}

// warnDirectEgress records on the task that the global proxy does not cover it.
func (s *Server) warnDirectEgress(t *Task) {
	if s.sandboxMode == sandbox.ModeOff && s.engine != nil && t.Store != nil && s.egressState().Mode == egressPartial {
		s.warnTask(t, "WARNING: the sandbox is off, so commands of this task (Bash, nmap, ping) do not use the global proxy and leave from the address of this machine.")
	}
}
