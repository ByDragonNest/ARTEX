package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// M. POST /api/tasks takes turbo; omitted means off. It never changes the gate.
func TestCreateTaskAcceptsTurbo(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct {
		field string
		want  bool
	}{
		{`,"turbo":true`, true},
		{`,"turbo":false`, false},
		{``, false},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"turbo create","goal":"`+gateTestGoal+`"`+tc.field+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create %q: %d %v", tc.field, code, body)
		}
		g.cleanupTask(t, id)
		task, ok := g.m.Task(id)
		if !ok || body["turbo"] != tc.want || body["target_gate"] != false || task.targetScope(0).Turbo() != tc.want {
			t.Fatalf("create %q: turbo=%v target_gate=%v, want turbo %v and the gate off", tc.field, body["turbo"], body["target_gate"], tc.want)
		}
		n, _ := strconv.ParseInt(id, 10, 64)
		stored, err := g.m.pg.GetTask(n)
		if err != nil || stored == nil || stored.Turbo != tc.want || stored.TargetGate {
			t.Fatalf("create %q: stored %+v, %v", tc.field, stored, err)
		}
		var activity string
		if err := g.m.pg.QueryRow(`SELECT COALESCE(jsonb_agg(metadata ORDER BY id), '[]')::text FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, task.ExpID).Scan(&activity); err != nil {
			t.Fatal(err)
		}
		want := "[]"
		if tc.want {
			want = fmt.Sprintf(`[{"after": true, "before": false, "task_id": %s, "client_ip": "192.0.2.1", "changed_by": "ARTEX"}]`, id)
		}
		if activity != want {
			t.Fatalf("create %q: activity %s, want %s", tc.field, activity, want)
		}
	}
}

// M. PATCH turbo switches the mode live, returns the DTO and leaves the gate.
func TestPatchTaskTurbo(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	scope := task.targetScope(intercept.DefaultTargetWaitBound)
	if scope.Turbo == nil || scope.Turbo() {
		t.Fatal("a new task must have Turbo off")
	}
	path := "/api/tasks/" + task.ID
	for _, want := range []bool{true, false} {
		code, body := g.do(t, "PATCH", path, fmt.Sprintf(`{"turbo":%v}`, want))
		if code != 200 || body["turbo"] != want || body["target_gate"] != true || body["id"] != task.ID {
			t.Fatalf("turbo %v: %d %v", want, code, body)
		}
		if scope.Turbo() != want || !scope.Enabled() {
			t.Fatalf("turbo %v: scope turbo=%v gate=%v", want, scope.Turbo(), scope.Enabled())
		}
		n, _ := strconv.ParseInt(task.ID, 10, 64)
		if stored, err := g.m.pg.GetTask(n); err != nil || stored == nil || stored.Turbo != want || !stored.TargetGate {
			t.Fatalf("turbo %v: stored %+v, %v", want, stored, err)
		}
	}
	if code, body := g.do(t, "PATCH", path, `{}`); code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "turbo") {
		t.Fatalf("empty patch: %d %v, want 400 naming turbo", code, body)
	}
}

// M. The history filter accepts decided_by=turbo and still rejects anything
// unknown.
func TestInterceptFilterAcceptsTurbo(t *testing.T) {
	if filter, err := interceptFilterParams(url.Values{"decided_by": {"turbo"}}); err != nil || filter.DecidedBy != "turbo" {
		t.Fatalf("decided_by=turbo: %+v, %v", filter, err)
	}
	for _, actor := range []string{"TURBO", "turbo ", "operator"} {
		if _, err := interceptFilterParams(url.Values{"decided_by": {actor}}); err == nil {
			t.Fatalf("decided_by=%q accepted", actor)
		}
	}
	g := newGateServer(t)
	if code, body := g.do(t, "GET", "/api/intercept/history?decided_by=turbo", ""); code != 200 {
		t.Fatalf("history decided_by=turbo: %d %v", code, body)
	}
	if code, _ := g.do(t, "GET", "/api/intercept/history?decided_by=bogus", ""); code != 400 {
		t.Fatalf("history decided_by=bogus: %d, want 400", code)
	}
}

// J. The decide endpoint takes the actor from the session, never from the
// body: a human-only row of a Turbo task decided over HTTP records human, the
// session subject and the peer address.
func TestDecideEndpointIgnoresActorFields(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	id, err := g.m.pg.CreateInterceptPending(0, 0, task.ID, "worker", "Bash", []byte(`{"command":"id"}`), "human only",
		&db.InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"allowed","decided_by":"turbo","approver":"mallory","approver_addr":"203.0.113.66"}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	row, err := g.m.pg.GetInterceptDetail(id)
	if err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != "human" || row.Audit == nil ||
		row.Audit.Approver != "ARTEX" || row.Audit.ApproverAddr != "192.0.2.1" {
		t.Fatalf("row = %+v audit=%+v, %v; want human, ARTEX, 192.0.2.1", row, row.Audit, err)
	}
}

// L. The posture endpoint adds turbo_unfinished_tasks; a Turbo task with the
// gate on changes neither gate count.
func TestTargetGatePostureCountsTurbo(t *testing.T) {
	g := newGateServer(t)
	read := func() (ungated, optOut, turbo float64) {
		t.Helper()
		code, body := g.do(t, "GET", "/api/target-gate/posture", "")
		v, ok := body["turbo_unfinished_tasks"].(float64)
		if code != 200 || !ok {
			t.Fatalf("posture: %d %v", code, body)
		}
		return body["ungated_unfinished_tasks"].(float64), body["explicit_opt_out_tasks"].(float64), v
	}
	u0, o0, t0 := read()
	on := true
	g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	if u, o, tb := read(); u != u0 || o != o0 || tb != t0+1 {
		t.Fatalf("posture after a gated Turbo task = (%v, %v, %v), want (%v, %v, %v)", u, o, tb, u0, o0, t0+1)
	}
}

// N1. D-10: Turbo opens nothing. With the gate on, a new target waits for an
// operator and shows up among the pending approvals; no connection is made;
// agent rows and a repeated switch leave the sandbox scope empty.
func TestTurboNeverOpensTheNetwork(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	scope := task.targetScope(100 * time.Millisecond)
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), task.ID, "worker", nil), scope)
	res := g.m.interceptor.RequestTargets(ctx, scope, "WebFetch", []byte(`{"url":"https://app.example.com/"}`), []intercept.TargetRequest{{
		Host: "app.example.com", Port: 443, Kind: intercept.TargetDomain, ResolvedIPs: []string{"203.0.113.10"}, Resolver: "system",
		ResolvedAt: time.Now().UTC(), Reason: "no_pin",
	}}, nil)
	if res.Code != intercept.TargetApprovalPending || res.PendingID == 0 {
		t.Fatalf("turbo target request: %+v", res)
	}
	code, body := g.do(t, "GET", "/api/intercept/pending", "")
	if code != 200 || !strings.Contains(fmt.Sprint(body), "app.example.com") {
		t.Fatalf("pending list: %d %v; want the target request", code, body)
	}
	if ts, err := g.m.pg.Assets().AddAgentScope(taskID, "ip", "10.20.30.40", "lab target", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("AddAgentScope lab IP: %+v, %v", ts, err)
	}
	for _, value := range []string{"false", "true", "true"} {
		if code, body := g.do(t, "PATCH", "/api/tasks/"+task.ID, `{"turbo":`+value+`}`); code != 200 {
			t.Fatalf("PATCH turbo=%s: %d %v", value, code, body)
		}
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("Turbo task opened sandbox egress: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	out := runHTTPSpec(t, agent.WithSandboxRunInfo(ctx, info), map[string]any{"method": "GET", "url": srv.URL + "/new"})
	if !out.IsError || hits.Load() != 0 {
		t.Fatalf("Turbo task reached a target nobody approved: %d requests, %q", hits.Load(), out.Flatten())
	}
}

// D-10: rows and pins Turbo left behind are listed, and removing them closes
// the network; a row an operator wrote is not listed. A broad value is a 409
// naming what to confirm.
func TestTaskScopeListsWhatTurboOpened(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{Turbo: true})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	path := "/api/tasks/" + task.ID + "/scope"
	if _, err := g.m.pg.Assets().AddOperatorScope(taskID, "subdomain", "mine.example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ domain, source string }{{"old-turbo.example.com", "turbo"}, {"old-auto.example.com", "auto"}} {
		if _, err := g.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1,'subdomain',$2,$3,TRUE)`, taskID, row.domain, row.source); err != nil {
			t.Fatal(err)
		}
	}
	opened := func() []map[string]any {
		t.Helper()
		code, body := g.do(t, "GET", path, "")
		view, _ := body["turbo_opened"].(map[string]any)
		rows, ok := view["rows"].([]any)
		if code != 200 || !ok {
			t.Fatalf("scope: %d %v", code, body)
		}
		out := []map[string]any{}
		for _, r := range rows {
			out = append(out, r.(map[string]any))
		}
		return out
	}
	rows := opened()
	if len(rows) != 2 || rows[0]["domain"] != "old-turbo.example.com" || rows[1]["domain"] != "old-auto.example.com" {
		t.Fatalf("turbo opened = %v", rows)
	}
	for _, r := range rows {
		if code, body := g.do(t, "DELETE", fmt.Sprintf("%s/%.0f", path, r["id"]), ""); code != 200 {
			t.Fatalf("delete: %d %v", code, body)
		}
	}
	if rows := opened(); len(rows) != 0 {
		t.Fatalf("turbo opened after removal = %v", rows)
	}
	if info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID); len(info.ScopeDomains) != 1 || info.ScopeDomains[0] != "mine.example.com" {
		t.Fatalf("sandbox domains = %v, want the operator's row only", info.ScopeDomains)
	}

	code, body := g.do(t, "POST", path, `{"kind":"subdomain","value":"*.GitHub.io."}`)
	if code != 409 || body["confirm_value"] != "github.io" {
		t.Fatalf("broad without confirm: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", path, `{"kind":"subdomain","value":"github.io","confirm":"github.io"}`); code != 200 {
		t.Fatalf("broad with confirm: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", path, `{"kind":"subdomain","value":"co.uk","confirm":"co.uk"}`); code != 400 {
		t.Fatalf("public suffix: %d %v, want 400", code, body)
	}
	rules := "/api/tasks/" + task.ID + "/intercept-rules"
	allow := `{"enabled":true,"action":"allow","kind":"cidr","pattern":"10.0.0.0/8"`
	if code, body := g.do(t, "POST", rules, allow+`}`); code != 409 || body["confirm_value"] != "10.0.0.0/8" {
		t.Fatalf("broad allow rule: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", rules, allow+`,"confirm":"10.0.0.0/8"}`); code != 200 {
		t.Fatalf("confirmed allow rule: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", rules, `{"enabled":true,"action":"block","kind":"cidr","pattern":"0.0.0.0/0"}`); code != 200 {
		t.Fatalf("broad block rule: %d %v", code, body)
	}
}

// D-10: the list also holds Turbo's pins, which can be revoked, and a company
// Turbo promoted together with the network frozen for it.
func TestTaskScopeListsTurboPinsAndCompanies(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{Turbo: true})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	coID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope("Turbo Listed "+task.ID, "",
		[]db.ScopeInput{{Kind: "domain", Value: "listed.example.net"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, coID) })
	if _, err := g.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1,'company',$2,'turbo',TRUE)`, taskID, coID); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Exec(`INSERT INTO task_scope_egress(task_id, company_id, kind, value) VALUES ($1,$2,'domain','listed.example.net')`, taskID, coID); err != nil {
		t.Fatal(err)
	}
	var pinID int64
	if err := g.m.pg.QueryRow(`INSERT INTO target_pins(task_id, host, port, version, pinned_ips, resolver, resolved_at, status, decided_by, decided_from)
VALUES ($1,'pinned.example.net',443,1,'{203.0.113.20}','system',now(),'active','turbo','api') RETURNING id`, taskID).Scan(&pinID); err != nil {
		t.Fatal(err)
	}
	read := func() (rows, pins []any) {
		t.Helper()
		code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/scope", "")
		view, ok := body["turbo_opened"].(map[string]any)
		if code != 200 || !ok {
			t.Fatalf("scope: %d %v", code, body)
		}
		rows, _ = view["rows"].([]any)
		pins, _ = view["pins"].([]any)
		return rows, pins
	}
	rows, pins := read()
	if len(rows) != 1 || !strings.Contains(fmt.Sprint(rows[0]), "listed.example.net") || len(pins) != 1 {
		t.Fatalf("turbo opened = %v / %v", rows, pins)
	}
	if code, body := g.do(t, "POST", fmt.Sprintf("/api/tasks/%s/target-pins/%d/revoke", task.ID, pinID), ""); code != 200 {
		t.Fatalf("revoke: %d %v", code, body)
	}
	if _, pins := read(); len(pins) != 0 {
		t.Fatalf("pins after revoke = %v", pins)
	}

	code, body := g.do(t, "POST", fmt.Sprintf("/api/companies/%d/scope", coID), `{"scope":["github.io"]}`)
	if code != 409 || body["confirm_value"] != "github.io" {
		t.Fatalf("company shared suffix: %d %v", code, body)
	}
	if code, body := g.do(t, "POST", fmt.Sprintf("/api/companies/%d/scope", coID), `{"scope":["github.io"],"confirm":"github.io"}`); code != 200 {
		t.Fatalf("confirmed company shared suffix: %d %v", code, body)
	}
}

// N2. Non-Turbo tasks preserve strict operator-only scope approval: agent and
// auto scope rows stay unapproved and blocked by sandbox egress until an
// operator explicitly approves them.
func TestNonTurboStillRequiresOperatorScopeApproval(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: false})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	if ts, err := g.m.pg.Assets().AddAgentScope(taskID, "subdomain", "agent.example.com", "agent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("non-turbo AddAgentScope = %+v, %v; want unapproved", ts, err)
	}
	if err := g.m.pg.Assets().AddAutoScope(taskID, "subdomain", "auto.example.com", "", ""); err != nil {
		t.Fatal(err)
	}

	sandboxRequired(t)
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("non-turbo task opened sandbox egress without operator approval: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
	ctx := sandbox.WithResolver(agent.WithSandboxRunInfo(context.Background(), info), func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.50")}, nil
	})
	pol := agent.SandboxEgressPolicy(ctx)
	if _, err := pol.ResolveAndCheck(ctx, "agent.example.com"); err == nil {
		t.Fatal("non-turbo unapproved agent domain allowed by sandbox egress")
	}

	// Operator approval opens egress cleanly.
	if _, err := g.m.pg.Assets().AddOperatorScope(taskID, "subdomain", "agent.example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	if addr, err := pol.ResolveAndCheck(ctx, "agent.example.com"); err != nil || addr != netip.MustParseAddr("203.0.113.50") {
		t.Fatalf("operator-approved domain not allowed after reload: addr=%v err=%v", addr, err)
	}
}

// O. Conversation Turbo API (POST/GET/PATCH) and spawn_task inheritance from
// tasks and conversations.
func TestConversationTurboHTTPAndSpawnInheritance(t *testing.T) {
	g := newGateServer(t)

	// POST /api/conversations defaults turbo=false when omitted, honours explicit values.
	code, body := g.do(t, "POST", "/api/conversations", `{"agent_key":"auto","title":"default turbo"}`)
	if code != 200 || body["turbo"] != false {
		t.Fatalf("POST conversation default: %d %v", code, body)
	}
	convID := int64(body["id"].(float64))
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(convID) })

	code, body = g.do(t, "POST", "/api/conversations", `{"agent_key":"auto","title":"turbo off","turbo":false}`)
	if code != 200 || body["turbo"] != false {
		t.Fatalf("POST conversation turbo=false: %d %v", code, body)
	}
	convOffID := int64(body["id"].(float64))
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(convOffID) })

	// PATCH /api/conversations/{id} toggles turbo live.
	code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":true}`)
	if code != 200 || body["turbo"] != true {
		t.Fatalf("PATCH conversation turbo=true: %d %v", code, body)
	}
	code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":false}`)
	if code != 200 || body["turbo"] != false {
		t.Fatalf("PATCH conversation turbo=false: %d %v", code, body)
	}
	if g.m.pg.ConversationTurbo(convID) {
		t.Fatal("ConversationTurbo still true after PATCH false")
	}
	code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":true}`)
	if code != 200 || body["turbo"] != true {
		t.Fatalf("PATCH conversation turbo=true: %d %v", code, body)
	}
	if !g.m.pg.ConversationTurbo(convID) {
		t.Fatal("ConversationTurbo still false after PATCH true")
	}
	// Each switch is in the chat's history with who made it; a PATCH that changes
	// nothing adds no row.
	if code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":true}`); code != 200 {
		t.Fatalf("repeated PATCH: %d %v", code, body)
	}
	var switches int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities
		WHERE conversation_id=$1 AND kind='turbo_changed' AND detail::jsonb->>'changed_by'='ARTEX' AND detail::jsonb->>'client_ip'='192.0.2.1'`,
		convID).Scan(&switches); err != nil || switches != 3 {
		t.Fatalf("turbo_changed rows = %d, %v; want 3", switches, err)
	}

	// spawn_task inherits Turbo from a calling task only.
	turboOnTask := g.newTask(t, db.TaskCreateOptions{Turbo: true})
	turboOffTask := g.newTask(t, db.TaskCreateOptions{Turbo: false})
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"turbo-on task", intercept.WithTargetScope(context.Background(), turboOnTask.targetScope(0)), true},
		{"turbo-off task", intercept.WithTargetScope(context.Background(), turboOffTask.targetScope(0)), false},
		{"turbo-on conversation", intercept.WithTargetScope(context.Background(), intercept.TargetScope{
			ConversationID: convID, Turbo: func() bool { return g.m.pg.ConversationTurbo(convID) },
		}), false},
		{"turbo-off conversation", intercept.WithTargetScope(context.Background(), intercept.TargetScope{
			ConversationID: convOffID, Turbo: func() bool { return g.m.pg.ConversationTurbo(convOffID) },
		}), false},
		{"no scope", context.Background(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, _ := json.Marshal(map[string]any{"description": "spawn " + tc.name, "goal": gateTestGoal})
			res, err := g.s.toolSpawnTask().Call(tc.ctx, in, nil)
			if err != nil {
				t.Fatal(err)
			}
			childID, ok := strings.CutPrefix(res.Flatten(), "task created: ")
			if !ok {
				t.Fatalf("spawn_task result: %q", res.Flatten())
			}
			g.cleanupTask(t, childID)
			child, found := g.m.Task(childID)
			if !found || child.targetScope(0).Turbo() != tc.want {
				t.Fatalf("spawned task turbo=%v, want %v", child.targetScope(0).Turbo(), tc.want)
			}
		})
	}
}
