package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// turboActivity returns the metadata of the turbo_changed activities of an
// exploration, oldest first, as one JSON array.
func turboActivity(t *testing.T, d *DB, explorationID int64) string {
	t.Helper()
	var got string
	if err := d.QueryRow(`SELECT COALESCE(jsonb_agg(metadata ORDER BY id), '[]')::text
		FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, explorationID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func normJSON(t *testing.T, d *DB, raw string) string {
	t.Helper()
	var out string
	if err := d.QueryRow(`SELECT $1::jsonb::text`, raw).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// turboLeavesTarget checks that Turbo neither covers nor decides a target
// request.
func turboLeavesTarget(t *testing.T, d *DB, id int64) {
	t.Helper()
	if covers, err := d.TurboCovers(id); err != nil || covers {
		t.Fatalf("TurboCovers target row %d = %v, %v", id, covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(id); err != nil || ok {
		t.Fatalf("ResolveInterceptTurbo target row %d = %v, %v", id, ok, err)
	}
	if row, err := d.GetInterceptPending(id); err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
		t.Fatalf("target row %d = %+v, %v; want pending", id, row, err)
	}
}

func gateColumns(t *testing.T, d *DB, id int64) string {
	t.Helper()
	var gate, optOut, turbo bool
	if err := d.QueryRow(`SELECT target_gate, target_gate_opt_out, turbo FROM tasks WHERE id=$1`, id).Scan(&gate, &optOut, &turbo); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("target_gate=%v opt_out=%v turbo=%v", gate, optOut, turbo)
}

// K. UpdateTask records one turbo_changed activity per real switch, none for a
// repeat or another field, and never touches the gate columns. A task created
// in Turbo mode stores it and records the activity; the default is off.
func TestTurboSwitchActivity(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_activity"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	plain, err := d.CreateTaskWithOptions("turbo default", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Turbo {
		t.Fatal("a new task starts in Turbo mode")
	}
	if stored, err := d.GetTask(plain.ID); err != nil || stored == nil || stored.Turbo {
		t.Fatalf("stored default = %+v, %v; want turbo false", stored, err)
	}
	if got := turboActivity(t, d, plain.ExplorationID); got != "[]" {
		t.Fatalf("activity of a default task = %s, want none", got)
	}

	on, off, gateOn := true, false, true
	if _, err := d.UpdateTask(plain.ID, TaskPatch{TargetGate: &gateOn, ChangedBy: "alice", ClientIP: "192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	gateBefore := gateColumns(t, d, plain.ID)
	name := "renamed"
	for _, patch := range []TaskPatch{
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Name: &name},
		{Turbo: &off, ChangedBy: "bob", ClientIP: "192.0.2.6"},
	} {
		task, err := d.UpdateTask(plain.ID, patch)
		if err != nil || task == nil {
			t.Fatalf("patch %+v: %+v, %v", patch, task, err)
		}
		if patch.Turbo != nil && task.Turbo != *patch.Turbo {
			t.Fatalf("patch %+v returned turbo=%v", patch, task.Turbo)
		}
		if task.TargetGate != true {
			t.Fatalf("patch %+v changed the gate: %+v", patch, task)
		}
	}
	want := normJSON(t, d, fmt.Sprintf(`[
		{"task_id":%[1]d,"changed_by":"alice","client_ip":"192.0.2.5","before":false,"after":true},
		{"task_id":%[1]d,"changed_by":"bob","client_ip":"192.0.2.6","before":true,"after":false}
	]`, plain.ID))
	if got := turboActivity(t, d, plain.ExplorationID); got != want {
		t.Fatalf("turbo activity = %s, want %s", got, want)
	}
	if after := gateColumns(t, d, plain.ID); after != gateBefore {
		t.Fatalf("gate columns = %s, want %s", after, gateBefore)
	}
	var gateChanges int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='target_gate_changed'`, plain.ExplorationID).Scan(&gateChanges); err != nil || gateChanges != 1 {
		t.Fatalf("target_gate_changed activities = %d, %v; want the one gate switch", gateChanges, err)
	}

	created, err := d.CreateTaskWithOptions("turbo at creation", "goal", TaskCreateOptions{Turbo: true, TurboChangedBy: "carol", TurboClientIP: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	if !created.Turbo {
		t.Fatal("the created task does not report Turbo")
	}
	if stored, err := d.GetTask(created.ID); err != nil || stored == nil || !stored.Turbo {
		t.Fatalf("stored = %+v, %v; want turbo true", stored, err)
	}
	want = normJSON(t, d, fmt.Sprintf(`[{"task_id":%d,"changed_by":"carol","client_ip":"192.0.2.7","before":false,"after":true}]`, created.ID))
	if got := turboActivity(t, d, created.ExplorationID); got != want {
		t.Fatalf("creation activity = %s, want %s", got, want)
	}
}

// L. Posture: a Turbo task with the gate on is neither ungated nor an opt-out;
// with the gate explicitly off it is in all three counts; finished and deleted
// Turbo tasks are not counted.
func TestTurboPosture(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_posture"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	check := func(label string, ungated, optOut, turbo int) {
		t.Helper()
		got, err := d.GetTargetGatePosture(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got.UngatedUnfinishedTasks != ungated || got.ExplicitOptOutTasks != optOut || got.TurboUnfinishedTasks != turbo {
			t.Fatalf("%s: posture = (%d, %d, %d), want (%d, %d, %d)", label,
				got.UngatedUnfinishedTasks, got.ExplicitOptOutTasks, got.TurboUnfinishedTasks, ungated, optOut, turbo)
		}
	}
	on, off := true, false
	check("empty", 0, 0, 0)
	gated, err := d.CreateTaskWithOptions("turbo gated", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	check("turbo, gate on", 0, 0, 1)
	ungated, err := d.CreateTaskWithOptions("turbo ungated", "goal", TaskCreateOptions{TargetGate: &off, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(ungated.ID, TaskPatch{TargetGate: &off}); err != nil {
		t.Fatal(err)
	}
	check("turbo, gate explicitly off", 1, 1, 2)
	if err := d.SetStatus(gated.ID, "done"); err != nil {
		t.Fatal(err)
	}
	check("finished turbo task", 1, 1, 1)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, ungated.ID); err != nil {
		t.Fatal(err)
	}
	check("deleted turbo task", 0, 0, 0)
}

// The two deciding functions accept only a pending request of a task whose
// row says Turbo, never a human-only one, and record turbo with no approver.
func TestTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_resolve"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	on := true
	newTask := func(turbo bool) (int64, string) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("turbo resolve", "goal", TaskCreateOptions{TargetGate: &on, Turbo: turbo})
		if err != nil {
			t.Fatal(err)
		}
		return task.ID, strconv.FormatInt(task.ID, 10)
	}
	classic := func(taskID string, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(taskID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{TaskID: taskID}, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}
	pending := func(id int64) {
		t.Helper()
		row, err := d.GetInterceptPending(id)
		if err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
			t.Fatalf("row %d = %+v, %v; want pending", id, row, err)
		}
	}

	offID, off := newTask(false)
	for _, id := range []int64{classic(off, false)} {
		if covers, err := d.TurboCovers(id); err != nil || covers {
			t.Fatalf("TurboCovers off task = %v, %v", covers, err)
		}
		if _, err := d.ResolveInterceptTurbo(id); !errors.Is(err, ErrTurboNotApplied) {
			t.Fatalf("ResolveInterceptTurbo off task = %v", err)
		}
		pending(id)
	}
	offTarget := targetRow(offID, "off.example.com", false)
	turboLeavesTarget(t, d, offTarget)

	onID, onTask := newTask(true)
	human := classic(onTask, true)
	if covers, err := d.TurboCovers(human); err != nil || covers {
		t.Fatalf("TurboCovers human-only = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(human); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only = %v", err)
	}
	pending(human)
	humanTarget := targetRow(onID, "human.example.com", true)
	turboLeavesTarget(t, d, humanTarget)

	plain := classic(onTask, false)
	if covers, err := d.TurboCovers(plain); err != nil || !covers {
		t.Fatalf("TurboCovers turbo task = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo = %v, %v", ok, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || ok {
		t.Fatalf("second ResolveInterceptTurbo = %v, %v; want not open", ok, err)
	}
	if row, err := d.GetInterceptDetail(plain); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo ||
		row.Audit.Approver != "" || row.Audit.ApproverAddr != "" || row.Audit.DecisionReason != "Turbo approved execution" {
		t.Fatalf("classic row = %+v, %v", row, err)
	}
	tgt := targetRow(onID, "turbo.example.com", false)
	turboLeavesTarget(t, d, tgt)
	// The human path refuses the turbo actor class.
	if _, err := d.ResolveInterceptBy(classic(onTask, false), "allowed", "allow", "x", DecidedByTurbo, "", ""); err == nil {
		t.Fatal("ResolveInterceptBy accepted decided_by turbo")
	}

	// A deleted task: nothing is decided.
	late := classic(onTask, false)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, onID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ResolveInterceptTurbo(late); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo deleted task = %v", err)
	}
	pending(late)
}

func TestConversationTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "conv_turbo"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// A conversation created without asking for Turbo has it off.
	for name, create := range map[string]func() (*Conversation, error){
		"CreateConversation":      func() (*Conversation, error) { return d.CreateConversation("auto", "default chat", nil) },
		"CreateConversationGated": func() (*Conversation, error) { return d.CreateConversationGated("auto", "gated chat", nil, true) },
	} {
		if c, err := create(); err != nil || c.Turbo {
			t.Fatalf("%s = %+v, %v; want turbo off", name, c, err)
		}
	}
	convOn, err := d.CreateConversationWithOptions("auto", "turbo on chat", nil, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if !convOn.Turbo {
		t.Fatal("a conversation created in Turbo mode should have turbo=true")
	}
	// Explicit turbo=false conversation.
	convOff, err := d.CreateConversationWithOptions("auto", "turbo off chat", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if convOff.Turbo || !convOff.TargetGate {
		t.Fatalf("convOff = %+v, want turbo=false target_gate=true", convOff)
	}

	classic := func(convID int64, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, convID, "", "auto", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(convID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: convID}, Host: host, Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}

	// Turbo-off conversation: refuses both classic and target requests.
	offClassic := classic(convOff.ID, false)
	if covers, err := d.TurboCovers(offClassic); err != nil || covers {
		t.Fatalf("TurboCovers off conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(offClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo off conv = %v, want ErrTurboNotApplied", err)
	}
	offTarget := targetRow(convOff.ID, "off.example.com", false)
	turboLeavesTarget(t, d, offTarget)

	// Turbo-on conversation: human-only stays pending; plain classic & target accept.
	humanClassic := classic(convOn.ID, true)
	if covers, err := d.TurboCovers(humanClassic); err != nil || covers {
		t.Fatalf("TurboCovers human-only conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(humanClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only conv = %v", err)
	}
	plainClassic := classic(convOn.ID, false)
	if covers, err := d.TurboCovers(plainClassic); err != nil || !covers {
		t.Fatalf("TurboCovers on conv = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plainClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo on conv = %v, %v", ok, err)
	}
	if row, err := d.GetInterceptDetail(plainClassic); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo {
		t.Fatalf("conv classic row = %+v, %v", row, err)
	}
	onTarget := targetRow(convOn.ID, "chat.example.com", false)
	turboLeavesTarget(t, d, onTarget)

	// Toggle convOff -> turbo=true via UpdateConversationTurbo and verify it accepts now.
	updated, err := d.UpdateConversationTurbo(convOff.ID, true)
	if err != nil || updated == nil || !updated.Turbo {
		t.Fatalf("UpdateConversationTurbo = %+v, %v", updated, err)
	}
	if ok, err := d.ResolveInterceptTurbo(offClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo after toggle on = %v, %v", ok, err)
	}
}

// D-10: with Turbo on, agent rows, asset rows, task creation and a repeated
// switch leave the network of a task exactly as the operator declared it.
func TestTurboNeverApprovesScope(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_scope_never"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Lab Co", "", []ScopeInput{{Kind: "domain", Value: "company.example.net"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	task, err := d.CreateTaskWithOptions("turbo scope task", "goal", TaskCreateOptions{
		TargetGate: &on, Turbo: true, CompanyIDs: []int64{coID}, CompanyScopeByAgent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	grants := func() string {
		t.Helper()
		g, err := d.TaskEgressGrants(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(g)
	}
	if got := grants(); got != "[]" {
		t.Fatalf("a Turbo task created by an agent opens %s", got)
	}
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "declared"); err != nil {
		t.Fatal(err)
	}
	declared := grants()
	for _, in := range []struct{ kind, val string }{
		{"subdomain", "api.example.com"},
		{"subdomain", "outside.example.org"},
		{"ip", "203.0.113.10"},
		{"ip", "10.20.30.40"},
		{"cidr", "198.51.100.0/24"},
		{"company", strconv.FormatInt(coID, 10)},
	} {
		ts, err := as.AddAgentScope(task.ID, in.kind, in.val, "agent", "agent")
		if err != nil || ts.ApprovedByOperator || ts.Source == DecidedByTurbo {
			t.Fatalf("AddAgentScope(%s, %s) = %+v, %v; want unapproved", in.kind, in.val, ts, err)
		}
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "auto.example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "ip", "", "", "203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	off := false
	for _, turbo := range []*bool{&on, &off, &on} {
		if _, err := d.UpdateTask(task.ID, TaskPatch{Turbo: turbo, ChangedBy: "tester"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := grants(); got != declared {
		t.Fatalf("grants changed: %s, want %s", got, declared)
	}
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND approved_by_operator`, task.ID).Scan(&approved); err != nil || approved != 1 {
		t.Fatalf("approved rows = %d, %v; want the operator's root only", approved, err)
	}
	// Revoking the root closes it: no row was approved under it.
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ApprovedByOperator {
			if ok, err := as.DeleteTaskScope(task.ID, r.ID); err != nil || !ok {
				t.Fatalf("delete root: %v %v", ok, err)
			}
		}
	}
	if got := grants(); got != "[]" {
		t.Fatalf("after revoking the root the task still opens %s", got)
	}
}

// D-10: only company links and company rules a person approved make a domain
// count as already in scope.
func TestScopeExpansionIgnoresUnapprovedCompanyData(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_expansion_approved"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Expansion Co", "", []ScopeInput{{Kind: "domain", Value: "mine.example.net"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	if added, _, _, errs := d.Companies().AddScope(coID, []string{"proposed.example.org"}, "agent", false); added != 1 {
		t.Fatalf("propose: %v", errs)
	}
	task, err := d.CreateTaskWithOptions("expansion", "goal", TaskCreateOptions{CompanyIDs: []int64{coID}})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"a.mine.example.net": false, "a.proposed.example.org": true} {
		ts, err := d.Assets().AddAgentScope(task.ID, "subdomain", host, "agent", "agent")
		if err != nil || ts.Expanded != want {
			t.Fatalf("%s: expanded = %v, %v; want %v", host, ts.Expanded, err, want)
		}
	}
	// A company link no person approved covers nothing.
	if _, err := d.Exec(`UPDATE task_scope SET source='turbo' WHERE task_id=$1 AND kind='company'`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ts, err := d.Assets().AddAgentScope(task.ID, "subdomain", "b.mine.example.net", "agent", "agent"); err != nil || !ts.Expanded {
		t.Fatalf("under a Turbo company link: %+v, %v; want expanded", ts, err)
	}
}

func TestTurboAutoScopePreservesSourceAndExcludesOutOfRootCoverage(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_auto_cov"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	task, err := d.CreateTaskWithOptions("turbo coverage", "goal", TaskCreateOptions{
		TargetGate:          &on,
		Turbo:               true,
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	inID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.test/in", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	outID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://outside.example.org/out", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "api.example.test", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "outside.example.org", "", ""); err != nil {
		t.Fatal(err)
	}

	// Both auto rows keep source='auto' and grant nothing, in Turbo mode too.
	for _, dom := range []string{"api.example.test", "outside.example.org"} {
		var src string
		var approved bool
		if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, dom).Scan(&src, &approved); err != nil {
			t.Fatalf("read %s: %v", dom, err)
		}
		if src != "auto" || approved {
			t.Fatalf("%s: got (source=%q, approved=%v), want (auto, false)", dom, src, approved)
		}
	}

	// Out-of-root auto row must NOT enter declared coverage / frontier seeding.
	added, _, err := as.SeedFrontierAssetsInDeclaredScope(task.ID, []int64{inID, outID})
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Fatalf("SeedFrontierAssetsInDeclaredScope added=%d, want 1 (only in-root asset)", added)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OpenCount != 1 || len(rep.TopUncovered) != 1 || rep.TopUncovered[0].Surface != "https://api.example.test/in" {
		t.Fatalf("frontier = %+v, want only https://api.example.test/in", rep.TopUncovered)
	}

	// Toggling a non-Turbo task with an existing auto row to Turbo must preserve source='auto'.
	plain, err := d.CreateTaskWithOptions("toggle auto", "goal", TaskCreateOptions{TargetGate: &on, Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(plain.ID, "subdomain", "pre-auto.example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(plain.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	var src string
	var approved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='pre-auto.example.org'`, plain.ID).Scan(&src, &approved); err != nil {
		t.Fatal(err)
	}
	if src != "auto" || approved {
		t.Fatalf("toggled auto row = (source=%q, approved=%v), want (auto, false)", src, approved)
	}
}

func TestTurboPromoteSingleHostIPPreservesManualCIDRAndReturnSource(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_manual_preserve"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	task, err := d.CreateTaskWithOptions("manual preserve", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()

	// Seed a legacy single-host cidr row with source='manual' + reason alongside an agent ip twin.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'cidr', '198.51.100.7/32'::cidr, 'manual', 'operator approved host', TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'ip', '198.51.100.7/32'::cidr, 'agent', 'agent note', FALSE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	ts, err := as.AddAgentScope(task.ID, "ip", "198.51.100.7", "agent retry", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope ip conflict: %v", err)
	}
	if ts.Source != "manual" || !ts.ApprovedByOperator || ts.Kind != "ip" {
		t.Fatalf("AddAgentScope returned %+v, want kind=ip source=manual approved=true", ts)
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 collapsed ip row, got %+v", rows)
	}
	if rows[0].Kind != "ip" || rows[0].Source != "manual" || rows[0].Reason != "operator approved host" || !rows[0].ApprovedByOperator {
		t.Fatalf("surviving ip row = %+v, want manual provenance and reason preserved", rows[0])
	}

	// Conflicting domain row with source='manual' must also return source='manual', not 'turbo'.
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "keepmanual.example.test", "op"); err != nil {
		t.Fatal(err)
	}
	domTS, err := as.AddAgentScope(task.ID, "subdomain", "keepmanual.example.test", "agent repeat", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope domain conflict: %v", err)
	}
	if domTS.Source != "manual" || !domTS.ApprovedByOperator {
		t.Fatalf("AddAgentScope domain conflict returned %+v, want source=manual approved=true", domTS)
	}
}

func TestTurboAgentRepeatDoesNotRefreshManualCompanySnapshot(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_company_snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Frozen Co", "", []ScopeInput{{Kind: "domain", Value: "initial.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	newCoID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Fresh Co", "", []ScopeInput{{Kind: "domain", Value: "fresh.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	task, err := d.CreateTaskWithOptions("turbo frozen co", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator grant"); err != nil {
		t.Fatal(err)
	}

	// Add a second operator-approved domain to the company AFTER task approval.
	if _, err := d.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'later.example.test', 'later.example.test', TRUE)`, coID); err != nil {
		t.Fatal(err)
	}

	// Agent repeats the already manually approved company in Turbo mode.
	ts, err := as.AddAgentScope(task.ID, "company", strconv.FormatInt(coID, 10), "agent repeat", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope manual company repeat: %v", err)
	}
	if ts.Source != "manual" || !ts.ApprovedByOperator {
		t.Fatalf("manual company repeat returned %+v, want source=manual approved=true", ts)
	}
	grants, err := d.CompanyEgressForTask(task.ID, coID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Value != "initial.example.test" {
		t.Fatalf("manual company snapshot was refreshed on agent repeat: got %+v, want only initial.example.test", grants)
	}

	// A company an agent adds stays unapproved and freezes nothing.
	freshTS, err := as.AddAgentScope(task.ID, "company", strconv.FormatInt(newCoID, 10), "agent new", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope fresh company: %v", err)
	}
	if freshTS.ApprovedByOperator {
		t.Fatalf("fresh company returned %+v, want unapproved", freshTS)
	}
	if freshGrants, err := d.CompanyEgressForTask(task.ID, newCoID); err != nil || len(freshGrants) != 0 {
		t.Fatalf("fresh company snapshot = %+v, %v; want none", freshGrants, err)
	}
}

func TestSpawnDoesNotInheritTurboPromotedCompanyGrant(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_no_inherit"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("TurboParent Co", "", []ScopeInput{{Kind: "domain", Value: "inherit-guard.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	// Parent 1: company was only Turbo-promoted (source='turbo', approved_by_operator=true).
	turboParent, err := d.CreateTaskWithOptions("turbo parent", "goal", TaskCreateOptions{
		CompanyIDs:          []int64{coID},
		CompanyScopeByAgent: true,
		Turbo:               true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_scope SET approved_by_operator=TRUE, source='turbo' WHERE task_id=$1 AND kind='company'`, turboParent.ID); err != nil {
		t.Fatal(err)
	}
	var parentSrc string
	var parentApproved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, turboParent.ID, coID).Scan(&parentSrc, &parentApproved); err != nil {
		t.Fatal(err)
	}
	if parentSrc != DecidedByTurbo || !parentApproved {
		t.Fatalf("turbo parent company scope = (source=%q, approved=%v), want (turbo, true)", parentSrc, parentApproved)
	}

	// Non-Turbo child spawned from turboParent MUST NOT inherit the Turbo-promoted grant.
	childFromTurbo, err := d.CreateTaskWithOptions("non-turbo child", "goal", TaskCreateOptions{
		CompanyIDs:           []int64{coID},
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: turboParent.ID,
		Turbo:                false,
	})
	if err != nil {
		t.Fatal(err)
	}
	var childApproved bool
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, childFromTurbo.ID, coID).Scan(&childApproved); err != nil {
		t.Fatal(err)
	}
	if childApproved {
		t.Fatal("non-Turbo child inherited a Turbo-promoted company grant from parent")
	}
	if grants, err := d.CompanyEgressForTask(childFromTurbo.ID, coID); err != nil || len(grants) != 0 {
		t.Fatalf("non-Turbo child egress = %+v (%v), want none", grants, err)
	}

	// Parent 2: operator-approved manual parent still allows inheritance.
	manualParent, err := d.CreateTaskWithOptions("manual parent", "goal", TaskCreateOptions{
		CompanyIDs: []int64{coID},
	})
	if err != nil {
		t.Fatal(err)
	}
	childFromManual, err := d.CreateTaskWithOptions("child from manual", "goal", TaskCreateOptions{
		CompanyIDs:           []int64{coID},
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: manualParent.ID,
		Turbo:                false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, childFromManual.ID, coID).Scan(&childApproved); err != nil {
		t.Fatal(err)
	}
	if !childApproved {
		t.Fatal("non-Turbo child failed to inherit manual operator-approved company grant")
	}
}

func TestDeleteConversationConcurrentWithResolveInterceptTurbo(t *testing.T) {
	d, err := Open(scratchDSN(t, "conv_delete_lock_order"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	for i := 0; i < 15; i++ {
		conv, err := d.CreateConversationWithOptions("auto", fmt.Sprintf("race-conv-%d", i), nil, false, true)
		if err != nil {
			t.Fatal(err)
		}
		// Seed an active pin so DeleteConversation touches target_pins.
		req1, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: conv.ID}, Host: "seed.example.test", Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
				Targets: []InterceptTarget{{Host: "seed.example.test", Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("iter %d seed req: %d %v %v", i, req1, created, err)
		}
		if _, ok, err := d.ResolveTargetRequestWith(req1, true, "ARTEX", "198.51.100.9", nil); err != nil || !ok {
			t.Fatalf("iter %d seed pin: ok=%v err=%v", i, ok, err)
		}
		// Open a classic ask to race with DeleteConversation.
		req2, err := d.CreateInterceptPending(conv.ID, 0, "", "auto", "Bash", []byte(`{"command":"id"}`), "ask")
		if err != nil {
			t.Fatalf("iter %d race ask: %v", i, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var delErr, resErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			delErr = d.DeleteConversation(conv.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, resErr = d.ResolveInterceptTurbo(req2)
		}()
		close(start)
		wg.Wait()

		if delErr != nil {
			t.Fatalf("iter %d DeleteConversation error (possible deadlock): %v", i, delErr)
		}
		if resErr != nil && !errors.Is(resErr, ErrTurboNotApplied) {
			t.Fatalf("iter %d ResolveInterceptTurbo unexpected error: %v", i, resErr)
		}
		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE conversation_id=$1 AND status='active'`, conv.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("iter %d deleted conversation still has %d active pins", i, activePins)
		}
	}
}
