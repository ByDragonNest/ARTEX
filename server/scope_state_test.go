package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func (f *companyEgressFixture) rowStates(taskID int64) map[string]scopeRowState {
	f.t.Helper()
	rows, err := f.as.ListTaskScopeWithSources(taskID)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]scopeRowState{}
	for _, st := range f.s.scopeRowStates(taskID, rows) {
		_, value, ok := scopeValueOf(st.TaskScope)
		if st.Kind == "company" {
			value = "company " + strconv.FormatInt(*st.CompanyID, 10)
		} else if !ok {
			value = st.Value
		}
		out[value] = st
	}
	return out
}

// runnerPolicy is the policy the runner builds for the task's next command.
func (f *companyEgressFixture) runnerPolicy(taskID int64) *sandbox.EgressPolicy {
	f.t.Helper()
	info, err := taskSandboxRunInfoChecked(f.pg, f.m.dir, strconv.FormatInt(taskID, 10))
	if err != nil {
		f.t.Fatal(err)
	}
	req := sandbox.ExecRequest{Argv: []string{"true"}, ScopeDomains: info.ScopeDomains,
		ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules}
	if err := sandbox.ValidateExecRequest(&req); err != nil {
		f.t.Fatal(err)
	}
	pol, err := sandbox.NewEgressPolicy("t", req.ScopeDomains, req.ScopeCIDRs, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := pol.SetDeny(req.DenyRules); err != nil {
		f.t.Fatal(err)
	}
	return pol
}

// panelPolicy is the one WebFetch, RawHTTP and the custom HTTP tools build.
func (f *companyEgressFixture) panelPolicy(taskID int64) *sandbox.EgressPolicy {
	f.t.Helper()
	info, err := taskSandboxRunInfoChecked(f.pg, f.m.dir, strconv.FormatInt(taskID, 10))
	if err != nil {
		f.t.Fatal(err)
	}
	return agent.SandboxEgressPolicy(agent.WithSandboxRunInfo(f.t.Context(), agent.SandboxRunInfo{
		ScopeDomains: info.ScopeDomains, ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules}))
}

func (f *companyEgressFixture) post(handler http.HandlerFunc, id int64, body any) (int, map[string]any) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/x", bytes.NewReader(raw))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	handler(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func scopeSuffix() string { return strconv.FormatInt(time.Now().UnixNano(), 36) }

func TestScopeRowStatesMatchRunnerPolicy(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	open, blocked := "open-"+s+".test", "blocked-"+s+".test"
	company := f.operatorCreateCompany("States-"+s, []map[string]string{{"kind": "domain", "value": "co-" + s + ".test"}})
	empty := f.operatorCreateCompany("Empty-"+s, []map[string]string{{"kind": "keyword", "value": "kw" + s}})
	task := f.newTask("states-" + s)

	for _, row := range [][2]string{
		{"root_domain", open}, {"root_domain", blocked}, {"ip", "198.51.100.7"}, {"ip", "127.0.0.1"},
		{"icp", "icp-" + s}, {"company", strconv.FormatInt(company, 10)}, {"company", strconv.FormatInt(empty, 10)},
	} {
		if _, err := f.as.AddOperatorScope(task, row[0], row[1], "operator"); err != nil {
			t.Fatalf("%v: %v", row, err)
		}
	}
	for _, d := range []string{"api." + open, "pending-" + s + ".test"} {
		if _, err := f.as.AddAgentScope(task, "subdomain", d, "agent", "agent"); err != nil {
			t.Fatal(err)
		}
	}
	// Rows older versions accepted.
	for _, d := range []string{"bücher-" + s + ".test", "co.uk"} {
		if _, err := f.pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source,approved_by_operator)
			VALUES ($1,'root_domain',$2,'manual',true)`, task, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.as.CreateTaskInterceptRule(task, "block", "domain_suffix", blocked, "", true); err != nil {
		t.Fatal(err)
	}

	// A row of a source task grants nothing here, approved or not.
	source := f.newTask("states-source-" + s)
	if _, err := f.as.AddOperatorScope(source, "root_domain", "parent-"+s+".test", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`INSERT INTO task_relations(task_id,source_task_id,trusted) VALUES ($1,$2,true)`, task, source); err != nil {
		t.Fatal(err)
	}

	states := f.rowStates(task)
	pol := f.runnerPolicy(task)
	panel := f.panelPolicy(task)
	for _, want := range []struct{ value, state, reason string }{
		{open, egressOpen, ""},
		{blocked, egressClosed, "blocked"},
		{"198.51.100.7/32", egressOpen, ""},
		{"127.0.0.1/32", egressClosed, "blocked"},
		{"icp-" + s, egressCoverage, ""},
		{"api." + open, egressPending, ""},
		{"pending-" + s + ".test", egressPending, ""},
		{"bücher-" + s + ".test", egressClosed, "invalid_name"},
		{"co.uk", egressOpen, ""},
		{"parent-" + s + ".test", egressClosed, "inherited"},
		{"company " + strconv.FormatInt(company, 10), egressOpen, ""},
		{"company " + strconv.FormatInt(empty, 10), egressClosed, "no_frozen_entries"},
	} {
		st, ok := states[want.value]
		if !ok {
			t.Fatalf("no row %q in %v", want.value, states)
		}
		if st.State != want.state || st.Reason != want.reason {
			t.Errorf("%s: state=%q reason=%q, want %v", want.value, st.State, st.Reason, want)
		}
		cidr, v, network := scopeValueOf(st.TaskScope)
		if !network || st.TaskID != task || !st.ApprovedByOperator {
			continue
		}
		var runner, tools bool
		if cidr {
			p, _ := parseEgressPrefix(v)
			// The first address stands for the single hosts used here.
			_, err := pol.ResolveAndCheck(t.Context(), p.Addr().String())
			runner = err == nil && !pol.DeniesPrefix(p)
			_, err = panel.ResolveAndCheck(t.Context(), p.Addr().String())
			tools = err == nil
		} else {
			// The proxy is asked for the punycode name.
			runner = pol.AllowsDomain(db.CanonicalInterceptDomain(v))
			tools = panel.AllowsDomain(db.CanonicalInterceptDomain(v))
		}
		if runner != (st.State == egressOpen) || (tools && !runner) != st.PanelTools {
			t.Errorf("%s: state=%q panel=%v, runner allows=%v, panel tools allow=%v", v, st.State, st.PanelTools, runner, tools)
		}
	}
	if !states["127.0.0.1/32"].PanelTools || states[blocked].PanelTools {
		t.Errorf("panel tools: loopback=%v blocked domain=%v", states["127.0.0.1/32"].PanelTools, states[blocked].PanelTools)
	}
	if !states[open].ExceptBlocks || states["co.uk"].Warning != "public_suffix" {
		t.Errorf("except blocks=%v co.uk warning=%q", states[open].ExceptBlocks, states["co.uk"].Warning)
	}
	if via := states["api."+open].Via; len(via) != 1 || via[0].Value != open {
		t.Errorf("pending row already reachable: via=%+v", via)
	}
	if st := states["bücher-"+s+".test"]; !strings.HasPrefix(st.Display, "xn--") {
		t.Errorf("display=%q, want punycode", st.Display)
	}

	// A rule added to the company after the approval is shown as not open.
	f.operatorAddScope(company, []map[string]string{{"kind": "domain", "value": "later-" + s + ".test"}})
	row := f.rowStates(task)["company "+strconv.FormatInt(company, 10)]
	if len(row.Frozen) != 1 || !row.Frozen[0].Open || len(row.NotFrozen) != 1 || len(row.Stale) != 0 {
		t.Errorf("company row: %+v", row)
	}

	f.s.sandboxMode = sandbox.ModeOff
	if off := f.rowStates(task); off[open].State != "" || off[blocked].State != "" || off["icp-"+s].State != egressCoverage {
		t.Errorf("sandbox off: %q %q %q", off[open].State, off[blocked].State, off["icp-"+s].State)
	}
	f.s.sandboxMode = ""

	// A policy that cannot be built opens nothing.
	if _, err := f.pg.Exec(`INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note)
		VALUES ($1,true,'block','exact_domain','http://x/y','')`, task); err != nil {
		t.Fatal(err)
	}
	for value, st := range f.rowStates(task) {
		if st.Kind != "icp" && (st.State != egressClosed || st.Reason != "policy_error") {
			t.Errorf("%s with an invalid policy: %q %q", value, st.State, st.Reason)
		}
	}
}

func TestScopeWidenedValueAsksFirst(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	root, typed := "wide-"+s+".test", "app.wide-"+s+".test"
	task := f.newTask("widen-" + s)
	_, err := f.as.AddOperatorScope(task, "root_domain", typed, "operator")
	var broad *db.ScopeConfirmError
	if !errors.As(err, &broad) || broad.Value != root || broad.Narrower != typed {
		t.Fatalf("err=%v", err)
	}
	if rows, _ := f.as.ListTaskScope(task); len(rows) != 0 {
		t.Fatalf("saved without confirmation: %+v", rows)
	}
	rec := httptest.NewRecorder()
	writeScopeErr(rec, 400, err)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"confirm_narrower":"`+typed+`"`) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	ts, err := f.as.AddConfirmedOperatorScope(task, "root_domain", typed, "operator", root)
	if err != nil || ts.Domain != root {
		t.Fatalf("confirmed: %+v %v", ts, err)
	}
	// An agent row is not asked: it stays pending and shows the stored value.
	agentTask := f.newTask("widen-agent-" + s)
	ts, err = f.as.AddAgentScope(agentTask, "root_domain", typed, "agent", "agent")
	if err != nil || ts.Domain != root || ts.ApprovedByOperator {
		t.Fatalf("agent: %+v %v", ts, err)
	}
}

func TestAddTestAssetsPreviewAndRemoveClosingNetwork(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	root, host := "assets-"+s+".test", "api.assets-"+s+".test"
	id := f.newTask("assets-" + s)
	task := strconv.FormatInt(id, 10)
	attach := func(body map[string]any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/x", bytes.NewReader(raw))
		req.SetPathValue("id", task)
		rec := httptest.NewRecorder()
		f.s.attachTaskAssets(rec, req)
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	f.m.LoadExisting()
	scope := []map[string]string{{"kind": "domain", "value": "https://" + strings.ToUpper(host) + "/x"}, {"kind": "keyword", "value": "kw" + s}}
	code, out := attach(map[string]any{"scope": scope, "preview": true})
	preview, _ := json.Marshal(out)
	if code != 200 || !strings.Contains(string(preview), `"network":[{"kind":"domain","value":"`+host+`"}]`) {
		t.Fatalf("preview: %d %s", code, preview)
	}
	if rows, _ := f.as.ListTaskScope(id); len(rows) != 0 {
		t.Fatalf("preview wrote %+v", rows)
	}
	if code, out := attach(map[string]any{"scope": []map[string]string{{"kind": "domain", "value": "github.io"}}}); code != 409 || out["confirm_value"] != "github.io" {
		t.Fatalf("shared suffix: %d %v", code, out)
	}
	if code, out := attach(map[string]any{"scope": scope}); code != 200 {
		t.Fatalf("attach: %d %v", code, out)
	}

	assetID := func() int64 {
		var n int64
		if err := f.pg.QueryRow(`SELECT id FROM assets WHERE domain=$1 AND $2=ANY(task_ids)`, host, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM assets WHERE id=$1`, n) })
		return n
	}()
	// The parent domain is approved too: removing the host cannot close it.
	if _, err := f.as.AddOperatorScope(id, "root_domain", root, "operator"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/x?close_network=true", nil)
	req.SetPathValue("id", task)
	req.SetPathValue("assetID", strconv.FormatInt(assetID, 10))
	rec := httptest.NewRecorder()
	f.s.detachTaskAsset(rec, req)
	var removed struct {
		Network assetNetworkClose `json:"network"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &removed); err != nil || rec.Code != 200 {
		t.Fatalf("detach: %d %s", rec.Code, rec.Body.String())
	}
	n := removed.Network
	if !slices.Equal(n.Revoked, []string{"root_domain " + host}) || len(n.StillOpen) != 1 || n.StillOpen[0].Value != root {
		t.Fatalf("network=%+v", n)
	}
}

func TestRemovedCompanyRuleStillReachableThroughTaskRow(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	domain := "kept-" + s + ".test"
	company := f.operatorCreateCompany("Kept-"+s, []map[string]string{{"kind": "domain", "value": domain}})
	task := f.newTask("kept-"+s, company)
	if _, err := f.as.AddOperatorScope(task, "root_domain", domain, "operator"); err != nil {
		t.Fatal(err)
	}
	rules, err := f.pg.Companies().GetScope(company)
	if err != nil {
		t.Fatal(err)
	}
	code, out := f.post(f.s.addCompanyScope, company, map[string]any{"reset": true, "scope": []any{},
		"base_version": db.ScopeVersion(rules), "remove_task_ids": []int64{task}})
	report, _ := json.Marshal(out["removed_from_tasks"])
	if code != 200 || !strings.Contains(string(report), `"still_open":[{"type":"scope","value":"`+domain+`"}]`) {
		t.Fatalf("%d %s", code, report)
	}
}

func TestTwoCompaniesSharingADomain(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	shared := "shared-" + s + ".test"
	rule := []map[string]string{{"kind": "domain", "value": shared}}
	a := f.operatorCreateCompany("SharedA-"+s, rule)
	b := f.operatorCreateCompany("SharedB-"+s, rule)
	key := func(id int64) string { return "company " + strconv.FormatInt(id, 10) }
	for i, order := range [][2]int64{{a, b}, {b, a}} {
		first, second := order[0], order[1]
		task := f.newTask("shared-" + s + strconv.Itoa(i))
		f.operatorApproveCompany(task, first)
		// Pending: approving it would open what is open already.
		if _, err := f.as.AddAgentScope(task, "company", strconv.FormatInt(second, 10), "agent", "agent"); err != nil {
			t.Fatal(err)
		}
		st := f.rowStates(task)[key(second)]
		if st.State != egressPending || len(st.Via) != 1 || st.Via[0].Value != shared {
			t.Fatalf("pending: %+v", st)
		}
		f.operatorApproveCompany(task, second)
		states := f.rowStates(task)
		st = states[key(second)]
		if states[key(first)].State != egressOpen || st.State != egressClosed || len(st.Via) != 1 ||
			len(st.NotFrozen) != 1 || len(st.NotFrozen[0].Via) != 1 || st.Via[0].Name == "" {
			t.Fatalf("second company: %+v", st)
		}
		if _, err := f.as.DeleteTaskScope(task, states[key(first)].ID); err != nil {
			t.Fatal(err)
		}
		st = f.rowStates(task)[key(second)]
		allowed := f.runnerPolicy(task).AllowsDomain(shared)
		if allowed != (st.State == egressOpen || len(st.Via) > 0) {
			t.Errorf("after removing the first: allows=%v row=%+v", allowed, st)
		}
	}
}

func TestScopeRowStatesAllowRulesBlocksAndIPv6(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	exact, allowed, unicode := "exact-"+s+".test", "allowed-"+s+".test", "bücher-"+s+".test"
	task := f.newTask("blocks-" + s)
	add := func(kind, value string) {
		if _, err := f.as.AddOperatorScope(task, kind, value, "operator"); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
	}
	add("root_domain", exact)
	add("ip", "2606:4700::1111")
	add("ip", "::1")
	add("cidr", "198.51.100.0/24")
	if _, err := f.pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source,approved_by_operator)
		VALUES ($1,'root_domain',$2,'manual',true)`, task, unicode); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{
		{"allow", "exact_domain", allowed},
		{"allow", "exact_domain", db.CanonicalInterceptDomain(unicode)},
		// Both names a probe could try are blocked, the others are not.
		{"block", "exact_domain", exact},
		{"block", "fuzzy_domain", "probe"},
		{"block", "cidr", "198.51.100.0/28"},
	} {
		if _, err := f.as.CreateTaskInterceptRule(task, r[0], r[1], r[2], "", true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.as.AddAgentScope(task, "subdomain", allowed, "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	states := f.rowStates(task)
	if st := states[exact]; st.State != egressOpen || !st.ExceptBlocks || !f.runnerPolicy(task).AllowsDomain("api."+exact) {
		t.Errorf("exact block: %+v", st)
	}
	if st := states["198.51.100.0/24"]; st.State != egressOpen || !st.ExceptBlocks {
		t.Errorf("partial network block: %+v", st)
	}
	if st := states["2606:4700::1111/128"]; st.State != egressOpen {
		t.Errorf("IPv6: %+v", st)
	}
	if st := states["::1/128"]; st.State != egressClosed || st.Reason != "blocked" || !st.PanelTools {
		t.Errorf("IPv6 loopback: %+v", st)
	}
	if st := states[allowed]; st.State != egressPending || len(st.Via) != 1 || st.Via[0].Type != "allow" {
		t.Errorf("open through an allow rule: %+v", st)
	}
	if st := states[unicode]; st.State != egressClosed || len(st.Via) != 1 || st.Via[0].Type != "allow" {
		t.Errorf("punycode form open elsewhere: %+v", st)
	}
}

func TestCompanyApprovalNeedsTheListedVersion(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	first, later := "seen-"+s+".test", "unseen-"+s+".test"
	company := f.operatorCreateCompany("Seen-"+s, []map[string]string{{"kind": "domain", "value": first}})
	task := f.newTask("seen-" + s)
	f.m.LoadExisting()
	value := strconv.FormatInt(company, 10)
	body := map[string]any{"kind": "company", "value": value}
	code, out := f.post(f.s.taskScopeAdd, task, map[string]any{"kind": "company", "value": value, "preview": true})
	version, _ := out["version"].(string)
	if code != 200 || version == "" {
		t.Fatalf("preview: %d %v", code, out)
	}
	unwritten := func(step string) {
		rows, _ := f.as.ListTaskScope(task)
		frozen, _ := f.egress(task, company)
		if len(rows) != 0 || len(frozen) != 0 {
			t.Fatalf("%s wrote rows=%+v frozen=%v", step, rows, frozen)
		}
	}
	if code, out := f.post(f.s.taskScopeAdd, task, body); code != http.StatusPreconditionRequired {
		t.Fatalf("no version: %d %v", code, out)
	}
	unwritten("no version")
	f.operatorAddScope(company, []map[string]string{{"kind": "domain", "value": later}})
	body["version"] = version
	code, out = f.post(f.s.taskScopeAdd, task, body)
	now, _ := out["company_preview"].(map[string]any)
	listed, _ := json.Marshal(now)
	if code != http.StatusConflict || out["confirm_value"] != nil || !strings.Contains(string(listed), later) {
		t.Fatalf("changed rules: %d %v", code, out)
	}
	unwritten("stale version")
	// The list on GET /scope carries the same version for a pending row.
	if _, err := f.as.AddAgentScope(task, "company", value, "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	req.SetPathValue("id", strconv.FormatInt(task, 10))
	rec := httptest.NewRecorder()
	f.s.taskScopeList(rec, req)
	if !strings.Contains(rec.Body.String(), `"company_preview_version":{"`+value+`":"`+now["version"].(string)+`"}`) {
		t.Fatalf("list: %s", rec.Body.String())
	}
	body["version"] = now["version"]
	if code, out := f.post(f.s.taskScopeAdd, task, body); code != 200 {
		t.Fatalf("current version: %d %v", code, out)
	}
	if frozen, _ := f.egress(task, company); len(frozen) != 2 {
		t.Fatalf("frozen=%v", frozen)
	}
}

func TestRemoveAndCloseReportsARevokeWithoutDetach(t *testing.T) {
	f := newCompanyEgressFixture(t)
	s := scopeSuffix()
	host := "half-" + s + ".test"
	id := f.newTask("half-" + s)
	task := strconv.FormatInt(id, 10)
	f.m.LoadExisting()
	if code, out := f.post(f.s.attachTaskAssets, id, map[string]any{"scope": []map[string]string{{"kind": "domain", "value": host}}}); code != 200 {
		t.Fatalf("attach: %d %v", code, out)
	}
	var asset int64
	if err := f.pg.QueryRow(`SELECT id FROM assets WHERE domain=$1 AND $2=ANY(task_ids)`, host, id).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	name := "scope_half_" + s
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DROP TRIGGER IF EXISTS ` + name + ` ON assets`)
		_, _ = f.pg.Exec(`DROP FUNCTION IF EXISTS ` + name + `()`)
		_, _ = f.pg.Exec(`DELETE FROM assets WHERE id=$1`, asset)
	})
	// The asset row cannot change: the detach after the revoke fails.
	if _, err := f.pg.Exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'test: asset is frozen'; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`CREATE TRIGGER ` + name + ` BEFORE UPDATE OR DELETE ON assets FOR EACH ROW
		WHEN (OLD.id = ` + strconv.FormatInt(asset, 10) + `) EXECUTE FUNCTION ` + name + `()`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/x?close_network=true", nil)
	req.SetPathValue("id", task)
	req.SetPathValue("assetID", strconv.FormatInt(asset, 10))
	rec := httptest.NewRecorder()
	f.s.detachTaskAsset(rec, req)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"revoked":["root_domain `+host+`"]`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if f.runnerPolicy(id).AllowsDomain(host) {
		t.Fatal("the network stayed open")
	}
}
