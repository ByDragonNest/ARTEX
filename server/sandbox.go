package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// pauseTaskForSandboxFailure shares the task-control transition so runtime, UI
// and persisted pause state agree. Deletion/terminal guards still apply.
func (s *Server) pauseTaskForSandboxFailure(taskID string, runnerErr error) {
	retest := strings.HasPrefix(taskID, retestTaskPrefix)
	task, ok := s.m.Task(taskID)
	if !ok && !retest {
		return
	}
	if errors.Is(runnerErr, sandbox.ErrEgressOpen) {
		// The old proxy may still be up: revoke again, stopping if it cannot.
		go s.revokeEgress("system", "the runner could not confirm that the old proxy is gone", taskID)
		return
	}
	if retest {
		// A retest has no pause: it ends.
		s.stopRetest(taskID, runnerErr.Error())
		return
	}
	if errors.Is(runnerErr, sandbox.ErrUnsupported) && !task.lifecycleSnapshot().Paused {
		s.warnTask(task, "The task is paused: "+runnerErr.Error())
	}
	if errors.Is(runnerErr, sandbox.ErrRecovering) {
		if note := s.m.recoveryNote(); note != "" {
			s.warnTask(task, "The task is paused. "+note)
		}
	}
	if errors.Is(runnerErr, context.DeadlineExceeded) {
		// A runner transport timeout says nothing about the task deadline:
		// the caller skips this callback once the task context is done, so a
		// deadline from the runner means the runner is unavailable.
		log.Printf("[sandbox] runner transport timeout for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	} else {
		log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	}
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		log.Printf("[sandbox] task %s pause: %v", taskID, err)
	}
}

// WithSandbox configures the panel's sandbox execution mode ("required" or "off")
// and its artex-runner client (CONTRACT.md §6).
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when ARTEX_SANDBOX=off
// is explicitly selected (CONTRACT.md §6).
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (ARTEX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task artex-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// checkSandboxReady verifies artex-runner is reachable and connected to Docker
// before starting a task in ARTEX_SANDBOX=required mode.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	}
	if !h.OK || !h.Docker {
		return fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	}
	if s.m == nil {
		return nil
	}
	s.m.observeRunner(h)
	if h.Recovering {
		return fmt.Errorf("cannot start task: %w. %s", sandbox.ErrRunnerUnavailable, s.m.recoveryNote())
	}
	return routeSupported(s.m.EgressRoute(), h.Features)
}

// Kill stops commands but keeps the worker's bind/subPath mount and proxy alive.
// Directory staging needs Delete to finish first; an uncertain cleanup must
// leave the task files untouched so the operation can be retried.
func (s *Server) releaseTaskSandbox(ctx context.Context, taskID string) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("release task %s sandbox: %w", taskID, sandbox.ErrRunnerUnavailable)
	}
	// Kubernetes cleanup waits for both worker and proxy Pod deletion.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if _, err := s.sandboxClient.Delete(ctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		return fmt.Errorf("release task %s sandbox: %w", taskID, err)
	}
	return nil
}

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	return (*Manager)(nil).sandboxRunInfo(pg, dataDir, taskID)
}

// sandboxRunInfo is the run info of a task: its policy as taskPolicy builds it,
// read again before every command, and the reader of its declarations.
func (m *Manager) sandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	// A policy error clears the initial grants. Refreshes also return the
	// error so callers can distinguish an unavailable policy from an empty one.
	info, _ := m.taskPolicy(pg, dataDir, taskID)
	info.RefreshScope = func(ctx context.Context) (sandbox.EgressSpec, error) {
		if err := ctx.Err(); err != nil {
			return sandbox.EgressSpec{}, err
		}
		fresh, err := m.taskPolicy(pg, dataDir, taskID)
		if err != nil {
			// The running proxy may still enforce the last good policy: close it.
			if m != nil && m.egress.onPolicyError != nil && ctx.Err() == nil && m.policyErrorDue(taskID) {
				m.egress.onPolicyError(taskID)
			}
			return sandbox.EgressSpec{}, err
		}
		return fresh.Spec(), nil
	}
	info.NetworkAccessRules = func(ctx context.Context) ([]db.AssetInterceptRule, error) {
		if pg == nil {
			return nil, errors.New("no database")
		}
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || tid <= 0 {
			return nil, fmt.Errorf("invalid task id %q", taskID)
		}
		var enabled bool
		if err := pg.QueryRowContext(ctx, `SELECT target_gate FROM tasks WHERE id=$1`, tid).Scan(&enabled); err != nil {
			return nil, err
		}
		// Declarations must not ask an operator to approve an explicitly blocked
		// destination even when runtime target-gate enforcement is disabled.
		rules, err := pg.ListAssetInterceptRules()
		if err != nil {
			return nil, err
		}
		block, _, err := pg.Assets().TaskInterceptRulesSplit(tid)
		if err != nil {
			return nil, err
		}
		return append(rules, block...), nil
	}
	return info
}

// taskSandboxRunInfoChecked is taskSandboxRunInfo plus the read errors it met.
// The returned scope is the same either way; a caller that persists the scope
// (the egress-guard export) uses the error to refuse a partial result.
func taskSandboxRunInfoChecked(pg *db.DB, dataDir, taskID string) (agent.SandboxRunInfo, error) {
	return taskSandboxRunInfoTraced(pg, dataDir, taskID, nil)
}

// taskSandboxRunInfoTraced is taskSandboxRunInfoChecked that also tells trace,
// when set, where each grant comes from. Tracing does not change the result.
func taskSandboxRunInfoTraced(pg *db.DB, dataDir, taskID string, trace func(egressSource)) (agent.SandboxRunInfo, error) {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info, errors.New("no database")
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info, fmt.Errorf("invalid task id %q", taskID)
	}
	snap, err := pg.TaskEgressSnapshot(context.Background(), tid)
	if err != nil {
		return info, err
	}
	var errs []error
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string, from egressVia) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" && trace != nil {
			trace(egressSource{value: d, via: from})
		}
		if d != "" && !seenDom[d] {
			seenDom[d] = true
			info.ScopeDomains = append(info.ScopeDomains, d)
		}
	}
	addCIDR := func(c string, from egressVia) {
		c = strings.TrimSpace(c)
		if c != "" && trace != nil {
			trace(egressSource{cidr: true, value: c, via: from})
		}
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			info.ScopeCIDRs = append(info.ScopeCIDRs, c)
		}
	}
	seenExact := map[string]bool{}
	// An exact rule is one name: a wildcard spelling is not one, and opens nothing.
	addExact := func(d string) {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || strings.HasPrefix(d, "*") || strings.HasPrefix(d, ".") {
			return
		}
		if trace != nil {
			trace(egressSource{value: d, via: egressVia{Type: "allow"}, exact: true})
		}
		if !seenExact[d] {
			seenExact[d] = true
			info.ExactDomains = append(info.ExactDomains, d)
		}
	}
	seenDeny := map[string]bool{}
	ignoredDenyKinds := 0
	addDeny := func(r db.AssetInterceptRule) {
		if !r.Enabled {
			return
		}
		// Apply the same validation as the write path to older stored rules.
		req := assetInterceptRuleReq{Kind: r.Kind, Pattern: r.Pattern}
		if err := validateAssetInterceptRuleReq(&req); err != nil {
			errs = append(errs, fmt.Errorf("%w: deny rule %d: %w", errInvalidRule, r.ID, err))
			return
		}
		switch req.Kind {
		case "exact_url", "fuzzy_url", "fuzzy_ip":
			// URL and fuzzy-IP rules remain enforced by the target gate; they have
			// no safe L3/L4 representation for a raw socket policy.
			ignoredDenyKinds++
			return
		}
		key := req.Kind + "\x00" + req.Pattern
		if seenDeny[key] {
			return
		}
		seenDeny[key] = true
		info.DenyRules = append(info.DenyRules, sandbox.DenyRule{Kind: req.Kind, Pattern: req.Pattern})
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	for _, row := range snap.Scope {
		from := egressVia{Type: "scope"}
		switch row.Kind {
		case "company":
			if row.CompanyID > 0 && !seenComp[row.CompanyID] {
				seenComp[row.CompanyID] = true
				companyIDs = append(companyIDs, row.CompanyID)
			}
		case "domain", "root_domain", "subdomain":
			if row.Domain != "" {
				addDom(row.Domain, from)
			} else {
				addDom(row.Value, from)
			}
		case "cidr", "ip", "ip_range":
			if row.Net != "" {
				addCIDR(row.Net, from)
			} else {
				addCIDR(row.Value, from)
			}
		}
	}
	// Company grants are frozen at operator-approval time in task_scope_egress.
	// Reading live company_scope/assets here let the planner's add_company_scope
	// widen an approved task's egress without a new operator decision.
	for _, cid := range companyIDs {
		for _, e := range snap.Company[cid] {
			switch e.Kind {
			case "domain":
				addDom(e.Value, egressVia{Type: "company", CompanyID: cid})
			case "cidr":
				addCIDR(e.Value, egressVia{Type: "company", CompanyID: cid})
			}
		}
	}
	for _, r := range snap.TaskRules {
		if r.Action != "allow" {
			addDeny(r)
			continue
		}
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "exact_domain":
			addExact(r.Pattern)
		case "domain_suffix":
			addDom(r.Pattern, egressVia{Type: "allow"})
		case "cidr", "exact_ip":
			addCIDR(r.Pattern, egressVia{Type: "allow"})
		}
	}
	// Global asset rules are blocks by definition. Task-level block rules must
	// reach the same egress policy as the target gate; otherwise worker sockets
	// can bypass an operator's deny rule (#802).
	for _, r := range snap.GlobalRules {
		addDeny(r)
	}
	// The same name as a suffix rule already covers it.
	info.ExactDomains = slices.DeleteFunc(info.ExactDomains, func(d string) bool { return seenDom[d] })
	if len(errs) != 0 {
		// The initial caller can use this value without consulting the error.
		// Never expose partial grants if reading or validating the policy failed.
		info.ScopeDomains = nil
		info.ExactDomains = nil
		info.ScopeCIDRs = nil
	}
	if ignoredDenyKinds > 0 {
		log.Printf("[sandbox] task %s: %d block rule(s) have no network-layer equivalent; target gate still enforces them", taskID, ignoredDenyKinds)
	}
	sort.Slice(info.DenyRules, func(i, j int) bool {
		if info.DenyRules[i].Kind != info.DenyRules[j].Kind {
			return info.DenyRules[i].Kind < info.DenyRules[j].Kind
		}
		return info.DenyRules[i].Pattern < info.DenyRules[j].Pattern
	})
	return info, errors.Join(errs...)
}

// emptyEgressScopeWarning describes the chat-spawn scope trap (#830): the task
// carries task_scope rows, but none of them widen the sandbox egress
// allowlist (agent-stamped rows are coverage-only until an operator approves
// them), so the per-task proxy starts empty and denies every connection. ""
// when there is nothing to warn about.
func emptyEgressScopeWarning(pg *db.DB, tid int64, info agent.SandboxRunInfo) string {
	if pg == nil || tid <= 0 || len(info.ScopeDomains) > 0 || len(info.ExactDomains) > 0 || len(info.ScopeCIDRs) > 0 {
		return ""
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, tid).Scan(&n); err != nil || n == 0 {
		return ""
	}
	return fmt.Sprintf("sandbox egress empty: this task has %d scope row(s), but none currently grant egress, so every connection from the sandbox will be denied. Agent-added scope is coverage-only until an operator approves it; once the scope is approved, the egress proxy is recreated with the new allowlist without restarting the task.", n)
}
