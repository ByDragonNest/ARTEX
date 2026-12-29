package server

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/sandbox"
)

// The pre-flight card (D-29.1): what to look at before a task touches a target.
// It only reads. It approves, changes and starts nothing, gives no overall
// verdict, and its answer goes to the operator only: no agent tool has it. A row
// is "ok" only on data read now; a failed read is "unknown" on that row alone,
// with the detail in the log.

const (
	preflightOK        = "ok"
	preflightAttention = "attention"
	preflightUnknown   = "unknown"
	preflightInfo      = "info"
)

type preflightRow struct {
	ID     string         `json:"id"`
	State  string         `json:"state"`
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
}

// preflightReq is a paused task (Task), or the values of the creation form. The
// goal travels in the body: an address line ends up in logs.
type preflightReq struct {
	Task           string                 `json:"task"`
	Description    string                 `json:"description"`
	Goal           string                 `json:"goal"`
	CompanyIDs     []int64                `json:"company_ids"`
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules"`
	TargetGate     *bool                  `json:"target_gate"`
	Turbo          bool                   `json:"turbo"`
	TimeoutSeconds int                    `json:"timeout_seconds"`
}

// preflightSubject is what the rows are about.
type preflightSubject struct {
	preflightReq
	id  int64    // 0 for the form
	row *db.Task // nil for the form, and when the task row was not read
}

func (s *Server) preflight(w http.ResponseWriter, r *http.Request) {
	var req preflightReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad request body")
		return
	}
	sub := preflightSubject{preflightReq: req}
	if req.Task != "" {
		t, ok := s.m.Task(req.Task)
		if !ok {
			writeErr(w, 404, "task not found")
			return
		}
		sub.Task = t.ID
		sub.id, _ = strconv.ParseInt(t.ID, 10, 64)
		if s.m.pg != nil {
			row, err := s.m.pg.GetTask(sub.id)
			if err != nil {
				log.Printf("[preflight] task %s: %v", t.ID, err)
			}
			sub.row = row
		}
	}
	writeJSON(w, 200, map[string]any{"rows": s.preflightRows(r.Context(), sub)})
}

func row(id, state, code string, params ...any) preflightRow {
	out := preflightRow{ID: id, State: state, Code: code}
	for i := 0; i+1 < len(params); i += 2 {
		if out.Params == nil {
			out.Params = map[string]any{}
		}
		out.Params[params[i].(string)] = params[i+1]
	}
	return out
}

// unreadRow logs why a row is unknown.
func unreadRow(id, code string, err error) preflightRow {
	log.Printf("[preflight] %s not read: %v", id, err)
	return row(id, preflightUnknown, code)
}

func (s *Server) preflightRows(ctx context.Context, sub preflightSubject) []preflightRow {
	sandboxRow, runnerKnown := s.preflightRunner(ctx)
	ipRow, measured := s.preflightEgressIP()
	rows := []preflightRow{
		sandboxRow,
		s.preflightIsolation(),
		s.preflightEgress(sub, runnerKnown, measured),
		s.preflightNetwork(sub),
	}
	if sub.id != 0 {
		rows = append(rows, s.preflightPendingScope(sub))
	}
	rows = append(rows, s.preflightBlockRules(sub))
	rows = append(rows, preflightSettings(sub)...)
	rows = append(rows, s.preflightJudge(), s.preflightCapture(sub), preflightLimits(sub), ipRow)
	// A proxy does not move name resolution: the sandbox asks from this machine.
	if s.sandboxMode == sandbox.ModeRequired && s.m.EgressRoute().Mode() == egressroute.ModeProxy {
		rows = append(rows, row("dns", preflightInfo, "dns_from_pc"))
	}
	if sub.id == 0 {
		// Creating a task contacts the address of the goal at once
		// (fingerprintTaskAsync): the same function says which.
		if raw := firstGoalURL(sub.Description + " " + sub.Goal); raw != "" {
			if u, err := url.Parse(raw); err == nil {
				u.User = nil
				rows = append(rows, row("first_contact", preflightInfo, "first_contact", "url", u.String()))
			}
		}
	}
	return rows
}

// preflightRunner asks the runner now: runnerStatus keeps saying "known" after
// a request failed.
func (s *Server) preflightRunner(ctx context.Context) (preflightRow, bool) {
	const id = "sandbox"
	if s.sandboxMode != sandbox.ModeRequired {
		return row(id, preflightAttention, "sandbox_off"), true
	}
	if s.sandboxClient == nil {
		return row(id, preflightUnknown, "runner_unknown"), false
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return unreadRow(id, "runner_unknown", err), false
	}
	s.m.observeRunner(h)
	switch {
	case h.Recovering:
		return row(id, preflightAttention, "runner_recovering"), true
	case !h.OK || !h.Docker:
		return row(id, preflightAttention, "runner_not_ready"), true
	}
	return row(id, preflightOK, "runner_ready"), true
}

func (s *Server) preflightIsolation() preflightRow {
	const id = "isolation"
	switch s.isolation.Mode {
	case IsolationIsolated:
		return row(id, preflightOK, "isolated")
	case IsolationDegraded:
		return row(id, preflightAttention, "isolation_degraded")
	}
	return row(id, preflightUnknown, "isolation_unknown")
}

func (s *Server) preflightEgress(sub preflightSubject, runnerKnown, measured bool) preflightRow {
	const id = "egress"
	// Never a verdict on the route without the runner, direct included.
	if !runnerKnown {
		return row(id, preflightUnknown, "egress_runner_unknown")
	}
	st := s.egressState()
	if sub.id != 0 {
		st = s.taskEgressState(sub.Task)
	}
	switch st.Mode {
	case egressDirect:
		return row(id, preflightInfo, "egress_direct")
	case egressProxy:
		// Configured is not verified: only a measurement shows the way out.
		if measured {
			return row(id, preflightInfo, "proxy_measured")
		}
		return row(id, preflightInfo, "proxy_unverified")
	case egressPartial:
		return row(id, preflightAttention, "egress_partial")
	}
	return row(id, preflightAttention, "egress_blocked")
}

func (s *Server) preflightNetwork(sub preflightSubject) preflightRow {
	const id = "network"
	if s.sandboxMode != sandbox.ModeRequired {
		return row(id, preflightAttention, "no_network_limit")
	}
	count := 0
	if sub.id != 0 {
		info, err := s.m.taskPolicy(s.m.pg, s.m.dir, sub.Task)
		if err != nil {
			return unreadRow(id, "network_unknown", err)
		}
		count = len(info.ScopeDomains) + len(info.ExactDomains) + len(info.ScopeCIDRs)
	} else {
		// What creating the task would open: the frozen network of the
		// companies and the network allow rules.
		for _, cid := range sub.CompanyIDs {
			if s.m.pg == nil {
				return unreadRow(id, "network_unknown", errors.New("no database"))
			}
			entries, err := s.m.pg.CompanyEgressPreview(cid)
			if err != nil {
				return unreadRow(id, "network_unknown", err)
			}
			count += len(entries)
		}
		for _, r := range sub.InterceptRules {
			switch {
			case !r.Enabled || r.Action != "allow" || strings.TrimSpace(r.Pattern) == "":
			case r.Kind == "exact_domain" || r.Kind == "domain_suffix" || r.Kind == "cidr" || r.Kind == "exact_ip":
				count++
			}
		}
	}
	if count == 0 {
		return row(id, preflightAttention, "network_empty")
	}
	return row(id, preflightOK, "network_scope", "count", count)
}

// preflightPendingScope counts the task's own network rows nobody approved.
func (s *Server) preflightPendingScope(sub preflightSubject) preflightRow {
	const id = "scope_pending"
	as := s.m.Assets()
	if as == nil {
		return unreadRow(id, "scope_unknown", errors.New("no database"))
	}
	rows, err := as.ListTaskScope(sub.id)
	if err != nil {
		return unreadRow(id, "scope_unknown", err)
	}
	n := 0
	for _, r := range rows {
		_, _, network := scopeValueOf(r)
		if (network || r.Kind == "company") && !(r.ApprovedByOperator && !r.Expanded) {
			n++
		}
	}
	if n > 0 {
		return row(id, preflightAttention, "scope_pending", "count", n)
	}
	return row(id, preflightOK, "scope_none_pending")
}

func (s *Server) preflightBlockRules(sub preflightSubject) preflightRow {
	const id = "block_rules"
	if s.m.pg == nil {
		return unreadRow(id, "block_rules_unknown", errors.New("no database"))
	}
	global, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		return unreadRow(id, "block_rules_unknown", err)
	}
	var task []db.AssetInterceptRule
	if sub.id != 0 {
		if task, _, err = s.m.pg.Assets().TaskInterceptRulesSplit(sub.id); err != nil {
			return unreadRow(id, "block_rules_unknown", err)
		}
	}
	n := 0
	for _, r := range append(global, task...) {
		if r.Enabled {
			n++
		}
	}
	if sub.id == 0 {
		for _, r := range sub.InterceptRules {
			if r.Enabled && r.Action != "allow" && strings.TrimSpace(r.Pattern) != "" {
				n++
			}
		}
	}
	if n == 0 {
		return row(id, preflightInfo, "no_block_rules")
	}
	return row(id, preflightOK, "block_rules", "count", n)
}

// preflightSettings are the target gate and Turbo of the task or the form.
func preflightSettings(sub preflightSubject) []preflightRow {
	gate, turbo := false, sub.Turbo
	if sub.id != 0 {
		if sub.row == nil {
			return []preflightRow{row("target_gate", preflightUnknown, "task_unknown"), row("turbo", preflightUnknown, "task_unknown")}
		}
		gate, turbo = sub.row.TargetGate, sub.row.Turbo
	} else if sub.TargetGate != nil {
		gate = *sub.TargetGate
	} else {
		// The default of CreateTaskWithOptions: on for scoped tasks.
		gate = len(sub.CompanyIDs) > 0 || len(sub.InterceptRules) > 0
	}
	g := row("target_gate", preflightAttention, "gate_off")
	if gate {
		g = row("target_gate", preflightOK, "gate_on")
	}
	t := row("turbo", preflightOK, "turbo_off")
	if turbo {
		t = row("turbo", preflightAttention, "turbo_on")
	}
	return []preflightRow{g, t}
}

// preflightJudge reads the switch of the fallback judge; a failed read is not "off".
func (s *Server) preflightJudge() preflightRow {
	const id = "judge"
	if s.m.pg == nil || s.m.interceptor == nil {
		return unreadRow(id, "judge_unknown", errors.New("no database"))
	}
	judge, err := s.m.interceptor.ReadJudgeConfig()
	if err != nil {
		return unreadRow(id, "judge_unknown", err)
	}
	if judge.Enabled {
		return row(id, preflightInfo, "judge_on")
	}
	return row(id, preflightInfo, "judge_off")
}

func (s *Server) preflightCapture(sub preflightSubject) preflightRow {
	const id = "capture"
	if !s.m.TrafficEnabled() || s.m.Traffic() == nil {
		return row(id, preflightAttention, "capture_off")
	}
	if sub.id != 0 {
		if s.m.pg == nil {
			return unreadRow(id, "capture_unknown", errors.New("no database"))
		}
		list, err := s.m.pg.ListPassthroughExceptions(sub.id)
		if err != nil {
			return unreadRow(id, "capture_unknown", err)
		}
		n := 0
		for _, e := range list {
			if e.RevokedAt == nil && (e.ExpiresAt == nil || e.ExpiresAt.After(time.Now())) {
				n++
			}
		}
		if n > 0 {
			return row(id, preflightAttention, "capture_excluded", "count", n)
		}
	}
	return row(id, preflightOK, "capture_on")
}

// preflightEgressIP shows the last measurement that still holds. measured: the
// panel and the sandbox showed one way out.
func (s *Server) preflightEgressIP() (out preflightRow, measured bool) {
	const id = "egress_ip"
	if s.m.pg == nil {
		return unreadRow(id, "ip_unknown", errors.New("no database")), false
	}
	raw, _, err := s.m.pg.GetSetting(settingProxyCheckURL)
	if err != nil {
		return unreadRow(id, "ip_unknown", err), false
	}
	if service, err := validateProxyCheckURL(raw); err != nil {
		return row(id, preflightUnknown, "ip_unknown"), false
	} else if service == nil {
		return row(id, preflightAttention, "ip_no_service"), false
	}
	res := s.lastEgressIP(raw)
	if res == nil {
		return row(id, preflightAttention, "ip_never"), false
	}
	side := func(v egressIPSide) string { return cmp.Or(v.IP, v.Reason) }
	params := []any{"panel", side(res.Panel), "sandbox", side(res.Sandbox), "at", res.At.Format(time.RFC3339)}
	switch res.Verdict {
	case ipSame:
		return row(id, preflightOK, "ip_same", params...), true
	case ipDifferent:
		return row(id, preflightAttention, "ip_different", params...), false
	case ipNotComparable:
		return row(id, preflightInfo, "ip_not_comparable", params...), false
	case ipPanelOnly:
		return row(id, preflightInfo, "ip_panel_only", params...), true
	}
	return row(id, preflightUnknown, "ip_failed", params...), false
}

// preflightLimits are the budget of the environment and the time of the task.
func preflightLimits(sub preflightSubject) preflightRow {
	const id = "limits"
	if err := agent.CheckBudgetEnv(); err != nil {
		return unreadRow(id, "limits_unknown", err)
	}
	seconds := max(sub.TimeoutSeconds, 0)
	if sub.id != 0 {
		if sub.row == nil {
			return row(id, preflightUnknown, "task_unknown")
		}
		seconds = sub.row.TimeoutSeconds
	}
	budget, _ := agent.BudgetsFromEnv()
	var tokens, turns int64
	if budget.Tokens != agent.Unlimited {
		tokens = budget.Tokens
	}
	if budget.Turns != agent.Unlimited {
		turns = budget.Turns
	}
	if tokens == 0 && turns == 0 && seconds == 0 {
		return row(id, preflightAttention, "no_limit")
	}
	return row(id, preflightInfo, "limits", "tokens", tokens, "turns", turns, "minutes", seconds/60)
}
