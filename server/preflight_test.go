package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func (f *revFixture) preflightRows(req preflightReq) (map[string]preflightRow, string) {
	f.t.Helper()
	code, raw, _ := f.call(f.s.preflight, "POST", "/api/preflight", req)
	var out struct {
		Rows []preflightRow `json:"rows"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || code != 200 {
		f.t.Fatalf("preflight: %d %s", code, raw)
	}
	// Rows only: no overall verdict.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || len(top) != 1 {
		f.t.Fatalf("more than rows: %s", raw)
	}
	byID := map[string]preflightRow{}
	for _, r := range out.Rows {
		byID[r.ID] = r
	}
	return byID, string(raw)
}

func wantRows(t *testing.T, got map[string]preflightRow, want map[string]string) {
	t.Helper()
	for id, code := range want {
		state, code, _ := strings.Cut(code, ":")
		if r := got[id]; r.State != state || r.Code != code {
			t.Errorf("row %s = %s:%s, want %s:%s", id, r.State, r.Code, state, code)
		}
	}
}

func TestPreflightTaskRows(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	f.s.isolation = IsolationStatus{Mode: IsolationDegraded}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	task := f.task("")
	req := preflightReq{Task: task.ID}

	got, _ := f.preflightRows(req)
	wantRows(t, got, map[string]string{
		"sandbox": "ok:runner_ready", "isolation": "attention:isolation_degraded", "egress": "info:egress_direct",
		"network": "attention:network_empty", "scope_pending": "ok:scope_none_pending",
		"target_gate": "attention:gate_off", "turbo": "ok:turbo_off", "judge": "info:judge_off",
		"capture": "attention:capture_off", "limits": "attention:no_limit",
	})
	if _, ok := got["first_contact"]; ok {
		t.Error("a paused task has no first contact row")
	}

	if _, err := f.as.AddOperatorScope(taskNum(task), "root_domain", "a-"+f.suffix+".test", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AddAgentScope(taskNum(task), "root_domain", "b-"+f.suffix+".test", "found in recon", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE tasks SET target_gate=TRUE, turbo=TRUE, timeout_seconds=600 WHERE id=$1`, taskNum(task)); err != nil {
		t.Fatal(err)
	}
	got, _ = f.preflightRows(req)
	wantRows(t, got, map[string]string{
		"network": "ok:network_scope", "scope_pending": "attention:scope_pending",
		"target_gate": "ok:gate_on", "turbo": "attention:turbo_on", "limits": "info:limits",
	})

	// Every read fails: nothing of the database is "ok", and each row says so.
	if err := f.pg.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "1,000")
	got, _ = f.preflightRows(req)
	wantRows(t, got, map[string]string{
		"network": "unknown:network_unknown", "scope_pending": "unknown:scope_unknown",
		"block_rules": "unknown:block_rules_unknown", "target_gate": "unknown:task_unknown",
		"turbo": "unknown:task_unknown", "judge": "unknown:judge_unknown", "limits": "unknown:limits_unknown",
	})
}

// The runner answers once and then stops: both rows are unknown, although the
// panel still remembers what it said.
func TestPreflightAsksTheRunnerNow(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	got, _ := f.preflightRows(preflightReq{Task: task.ID})
	wantRows(t, got, map[string]string{"sandbox": "ok:runner_ready", "egress": "info:egress_direct"})
	f.runner.mu2.Lock()
	f.runner.down = true
	f.runner.mu2.Unlock()
	got, _ = f.preflightRows(preflightReq{Task: task.ID})
	wantRows(t, got, map[string]string{"sandbox": "unknown:runner_unknown", "egress": "unknown:egress_runner_unknown", "isolation": "unknown:isolation_unknown"})

	f.s.sandboxMode, f.s.sandboxClient = sandbox.ModeOff, nil
	got, _ = f.preflightRows(preflightReq{Task: task.ID})
	wantRows(t, got, map[string]string{"sandbox": "attention:sandbox_off", "network": "attention:no_network_limit"})
}

// The form: the address the creation would contact, without its credentials,
// and a read that contacts and writes nothing.
func TestPreflightForm(t *testing.T) {
	f := newRevFixture(t)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	withPassword := strings.Replace(target.URL, "http://", "http://bob:s3cretpw@", 1) + "/login"
	if err := f.m.SetGlobalProxy("http://proxyuser:proxypw@192.0.2.10:3128"); err != nil {
		t.Fatal(err)
	}
	tasks := len(f.m.List())
	req := preflightReq{Description: "Unnamed", Goal: "test " + withPassword,
		InterceptRules: []taskInterceptRuleReq{
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "a.test"},
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "b.test"},
		}}
	got, raw := f.preflightRows(req)
	wantRows(t, got, map[string]string{
		"first_contact": "info:first_contact", "network": "ok:network_scope", "target_gate": "ok:gate_on",
		"egress": "info:proxy_unverified", "block_rules": "ok:block_rules",
	})
	// What the creation contacts is firstGoalURL of the same text.
	contacted := firstGoalURL(req.Description + " " + req.Goal)
	if want := strings.Replace(contacted, "bob:s3cretpw@", "", 1); got["first_contact"].Params["url"] != want {
		t.Errorf("first contact %v, want %s", got["first_contact"].Params["url"], want)
	}
	for _, secret := range []string{"s3cretpw", "proxypw", "proxyuser", "192.0.2.10"} {
		if strings.Contains(raw, secret) {
			t.Errorf("the answer holds %q: %s", secret, raw)
		}
	}
	if hits.Load() != 0 || len(f.m.List()) != tasks {
		t.Errorf("the read contacted the target %d times or made a task", hits.Load())
	}

	// A company adds its frozen network; an unknown rule read is not "ok".
	cid := f.operatorCreateCompany("pf-"+f.suffix, []map[string]string{{"kind": "domain", "value": "c-" + f.suffix + ".test"}})
	got, _ = f.preflightRows(preflightReq{CompanyIDs: []int64{cid}})
	wantRows(t, got, map[string]string{"network": "ok:network_scope", "target_gate": "ok:gate_on"})
	if n := got["network"].Params["count"]; strconv.Itoa(int(n.(float64))) != "1" {
		t.Errorf("company network count %v", n)
	}
	off := false
	got, _ = f.preflightRows(preflightReq{TargetGate: &off, Turbo: true, TimeoutSeconds: 60})
	wantRows(t, got, map[string]string{"target_gate": "attention:gate_off", "turbo": "attention:turbo_on", "network": "attention:network_empty", "limits": "info:limits"})
}
