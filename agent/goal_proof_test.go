package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// prove calls prove_goal on a fresh open goal and returns it with the answer.
func (e *echoTestIntent) prove(evidence int64) (goal int64, refused bool, said string) {
	e.t.Helper()
	goal = addGuardNode(e.t, e.s, db.KindGoal, map[string]any{"text": "get admin"}, "open")
	res := callGuardTool(e.t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(evidence, 10)+`,"reason":"x"}`)
	return goal, res.IsError, res.Flatten()
}

// quoted records a tool_output fact quoting output and returns its id.
func (e *echoTestIntent) quoted(output string) int64 {
	e.t.Helper()
	in, _ := json.Marshal(map[string]string{"summary": "admin session", "evidence": output, "source": "tool_output"})
	out := callGuardTool(e.t, e.tsx.recordFact(), string(in)).Flatten()
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		e.t.Fatalf("record_fact: %q", out)
	}
	return id
}

func (e *echoTestIntent) capability(proving []int64, refs ...string) (id int64, verified bool) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]any{"holder": "attacker", "verb": "administer", "object": "app", "evidence": "admin granted", "confidence": "observed", "proving_ids": proving, "traffic_refs": refs})
	res := callGuardTool(e.t, e.tsx.recordCapability(), string(in))
	var out struct {
		ID       int64 `json:"id"`
		Verified bool  `json:"verified"`
	}
	if res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil {
		e.t.Fatalf("record_capability: %s", res.Flatten())
	}
	return out.ID, out.Verified
}

func goalPayloadProof(t *testing.T, s *db.ExplorationStore, goal int64) *db.GoalProof {
	t.Helper()
	n, err := s.GetNode(goal)
	if err != nil || n == nil {
		t.Fatalf("goal %d: %v", goal, err)
	}
	var p struct {
		Proof *db.GoalProof `json:"proof"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Proof
}

func provesSources(t *testing.T, s *db.ExplorationStore, goal int64) map[int64]bool {
	t.Helper()
	edges, err := s.Edges(5000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]bool{}
	for _, edge := range edges {
		if edge.Rel == db.RelProves && edge.To == goal {
			out[edge.From] = true
		}
	}
	return out
}

// A capability is no proof by itself: its fact or finding must pass the same
// gate as if cited directly, whatever its "verified" flag says (P-063).
func TestProveGoalCapabilityNeedsARealProof(t *testing.T) {
	e := newEchoTestIntent(t)
	planted := addGuardNode(t, e.s, db.KindFact, map[string]any{"summary": "admin granted", "source": "target_response", "confidence": "observed"}, "confirmed")
	weak, verified := e.capability([]int64{planted})
	if !verified {
		t.Fatal("a capability with a proving fact is still shown as verified")
	}
	goal, refused, said := e.prove(weak)
	if !refused || nodeState(t, e.s, goal) != "open" || !strings.Contains(said, "never proves a goal by itself") || !strings.Contains(said, "provenance") {
		t.Fatalf("capability on target text must not close a goal: %q", said)
	}

	// A capability never proves another, directly or around a cycle.
	outer, verified := e.capability([]int64{weak})
	if verified {
		t.Fatal("a capability was verified by another capability")
	}
	cyclic := addGuardNode(t, e.s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verified": true}, "confirmed")
	if _, err := testExec(t, `UPDATE exploration_nodes SET payload = payload || jsonb_build_object('proving_ids', jsonb_build_array($1::bigint, $2::bigint)) WHERE id=$1`, cyclic, outer); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{outer, cyclic} {
		if goal, refused, said := e.prove(id); !refused || nodeState(t, e.s, goal) != "open" || !strings.Contains(said, "never proves another") {
			t.Fatalf("capability %d proved through a capability: %q", id, said)
		}
	}

	// traffic_refs: an invented one is unverified, and none closes a goal.
	e.tsx.SetTaskTrafficChecker(func(_ context.Context, _ int64, id string) (bool, error) { return id == "ex-real", nil })
	if _, verified := e.capability(nil, "ex-invented"); verified {
		t.Fatal("an invented traffic_ref verified a capability")
	}
	real, verified := e.capability(nil, "ex-real")
	if !verified {
		t.Fatal("a traffic_ref of the task did not verify the capability")
	}
	if goal, refused, said := e.prove(real); !refused || nodeState(t, e.s, goal) != "open" || !strings.Contains(said, "traffic_refs alone") {
		t.Fatalf("traffic_refs alone closed a goal: %q", said)
	}

	// An authentic command-output fact behind a capability closes the goal; the
	// proof is the fact, with the note about relevance.
	e.call("Bash", map[string]string{"command": "smbclient -L //10.0.0.5"}, "ADMIN$          Disk      Remote Admin share\n")
	fact := e.quoted("ADMIN$          Disk      Remote Admin share")
	good, _ := e.capability([]int64{planted, fact})
	goal, refused, said = e.prove(good)
	if refused || nodeState(t, e.s, goal) != "met" {
		t.Fatalf("capability with an authentic fact: %q", said)
	}
	proof := goalPayloadProof(t, e.s, goal)
	if proof == nil || proof.EvidenceID != strconv.FormatInt(fact, 10) || proof.Kind != db.KindFact || proof.Note != commandOutputNote {
		t.Fatalf("proof = %+v", proof)
	}
	if from := provesSources(t, e.s, goal); !from[fact] || !from[good] || len(from) != 2 {
		t.Fatalf("proves edges from %v, want the fact %d and the capability %d", from, fact, good)
	}
}

// What the target sent back is target content, whatever source is declared.
func TestProveGoalRefusesTargetContentTools(t *testing.T) {
	e := newEchoTestIntent(t)
	calls := []struct{ tool, wrapped string }{
		{"WebFetch", ""}, {"RawHTTP", ""}, {"RaceHTTP", ""}, {"traffic_get", ""}, {executeExtraToolName, "traffic_search"},
	}
	for i, c := range calls {
		output := "role=administrator granted to session " + strconv.Itoa(i)
		in := map[string]string{"url": "https://app.example.test/"}
		if c.wrapped != "" {
			in = map[string]string{"tool_name": c.wrapped}
		}
		act := e.call(c.tool, in, output)
		fact := e.quoted(output)
		// The same for a fact stored directly, with the tie already made.
		old := addGuardNode(t, e.s, db.KindFact, map[string]any{"summary": "admin", "evidence": output, "confidence": "observed", "source": "tool_output", "provenance": factProvenanceRecorded, "provenance_activity_id": act}, "confirmed")
		for _, id := range []int64{fact, old} {
			goal, refused, said := e.prove(id)
			if !refused || nodeState(t, e.s, goal) != "open" || !strings.Contains(said, "finding") {
				t.Fatalf("%s %s: fact %d closed a goal: %q", c.tool, c.wrapped, id, said)
			}
		}
	}
}

// A write that fails leaves the goal open, without its edge, and says so
// (P-074). A goal that is no longer open is never overwritten.
func TestProveGoalWritesAllOrNothing(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "id"}, "uid=0(root) gid=0(root) groups=0(root)\n")
	fact := e.quoted("uid=0(root) gid=0(root) groups=0(root)")
	goal := addGuardNode(t, e.s, db.KindGoal, map[string]any{"text": "get root"}, "open")
	name := "fail_goal_" + strconv.FormatInt(goal, 10)
	// The edge insert comes after the state change, so failing it shows the
	// state change is rolled back with it.
	if _, err := testExec(t, `CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated write failure'; END $$`); err != nil {
		t.Fatal(err)
	}
	drop := func() { _, _ = testExec(t, `DROP FUNCTION IF EXISTS `+name+`() CASCADE`) }
	t.Cleanup(drop)
	if _, err := testExec(t, `CREATE TRIGGER `+name+` BEFORE INSERT ON exploration_edges FOR EACH ROW WHEN (NEW.dst_id = `+strconv.FormatInt(goal, 10)+`) EXECUTE FUNCTION `+name+`()`); err != nil {
		t.Fatal(err)
	}
	in := `{"goal_id":` + strconv.FormatInt(goal, 10) + `,"evidence_id":` + strconv.FormatInt(fact, 10) + `,"reason":"x"}`
	res := callGuardTool(t, e.tsx.proveGoal(), in)
	if !res.IsError || !strings.Contains(res.Flatten(), "simulated write failure") || e.tsx.GoalMet {
		t.Fatalf("failed write reported as %q", res.Flatten())
	}
	if nodeState(t, e.s, goal) != "open" || len(provesSources(t, e.s, goal)) != 0 {
		t.Fatal("a failed write left the goal met or linked")
	}
	drop()

	if _, err := e.s.WaiveGoal(goal, "out of scope", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ProveGoal(context.Background(), goal, db.GoalProof{Kind: db.KindFact}, fact); err != db.ErrGoalNotOpen {
		t.Fatalf("ProveGoal over a waiver = %v", err)
	}
	if nodeState(t, e.s, goal) != "abandoned" || len(provesSources(t, e.s, goal)) != 0 {
		t.Fatal("a waiver was overwritten")
	}
}

// A database error is an error to the agent, never "no findings" (P-075).
func TestReadToolsReportDatabaseErrors(t *testing.T) {
	ts := guardTaskStore(t)
	d := testDB(t)
	closed := NewToolSet(d.Exploration(ts.ID()), "planner")
	_ = d.Close()
	if res := callGuardTool(t, closed.listFindings(), `{}`); !res.IsError || !strings.Contains(res.Flatten(), "not an empty list") {
		t.Fatalf("list_findings on a failed read = %q", res.Flatten())
	}
	ov := closed.graphOverviewData()
	if _, ok := ov["findings_total"]; ok || ov["findings_error"] == nil || ov["goals_error"] == nil {
		t.Fatalf("overview on a failed read: total=%v findings_error=%v goals_error=%v", ov["findings_total"], ov["findings_error"], ov["goals_error"])
	}
}

func testExec(t *testing.T, query string, args ...any) (sql.Result, error) {
	t.Helper()
	d := testDB(t)
	defer d.Close()
	return d.Exec(query, args...)
}

// Only a command's output proves a goal: target content read back through any
// other tool, an unknown or unnamed one included, does not.
func TestProveGoalAcceptsOnlyCommandOutput(t *testing.T) {
	e := newEchoTestIntent(t)
	line := "role=administrator granted to session 77"
	act := e.call("WebFetch", map[string]string{"url": "https://app.example.test/"}, "<html>\n"+line+"\n</html>")
	trace := ""
	in := `{"intent_id":` + strconv.FormatInt(e.intent, 10) + `,"step_ids":[` + strconv.FormatInt(act, 10) + `]}`
	for _, tool := range e.tsx.WorkerTools() {
		if tool.Name() == "get_worker_trace" {
			trace = callGuardTool(t, tool, in).Flatten()
		}
	}
	if !strings.Contains(trace, line) {
		t.Fatalf("setup: get_worker_trace returned %q", trace)
	}
	e.call("get_worker_trace", map[string]string{"intent_id": "x"}, trace)
	if goal, refused, said := e.prove(e.quoted(line)); !refused || nodeState(t, e.s, goal) != "open" {
		t.Fatalf("WebFetch read back through get_worker_trace closed a goal: %q", said)
	}

	// Custom tools: the kind the server holds decides, whatever the name says.
	suffix := strconv.FormatInt(e.intent, 10)
	custom := func(name, kind string) string {
		name += "_" + suffix
		if _, err := testExec(t, `INSERT INTO tools(key, system, kind, description) VALUES ($1, false, $2, 'test')`, name, kind); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = testExec(t, `DELETE FROM tools WHERE key=$1`, name) })
		return name
	}
	refused := []string{"diff_identity", "web_search", "mcp__browser__browser_snapshot", "mcp__x__Bash", "Read", "bash", "ghidra_fetch", "",
		custom("nmap_like", "http"), custom("ghidra_x", "http"), executeExtraToolName}
	allowed := []string{"Bash", "shell_read", "ghidra_strings", "ingest_scan_output", custom("probe", "command"), custom("probe_py", "script")}
	for i, name := range append(refused, allowed...) {
		output := "uid=0(root) granted to session n" + strconv.Itoa(i)
		e.call(name, map[string]string{"q": "x"}, output)
		fact := e.quoted(output)
		goal, isRefused, said := e.prove(fact)
		if i < len(refused) {
			if !isRefused || nodeState(t, e.s, goal) != "open" || !strings.Contains(said, "verified bound traffic") || !strings.Contains(said, "operator message") {
				t.Errorf("output of %q closed a goal: %q", name, said)
			}
			continue
		}
		if isRefused {
			t.Errorf("output of %q refused: %q", name, said)
		}
		if n, _ := e.s.GetNode(fact); !strings.Contains(string(n.Payload), `"provenance_tool": "`+name+`"`) {
			t.Errorf("fact of %q does not name the tool: %s", name, n.Payload)
		}
	}
}

// What the operator rejected by reopening a goal does not close it again.
func TestProveGoalRefusesRejectedProof(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "id"}, "uid=0(root) gid=0(root) groups=0(root)\n")
	fact := e.quoted("uid=0(root) gid=0(root) groups=0(root)")
	goal, refused, said := e.prove(fact)
	if refused {
		t.Fatal(said)
	}
	if _, _, err := e.s.ReopenGoal(context.Background(), goal); err != nil {
		t.Fatal(err)
	}
	again := e.quoted("uid=0(root) gid=0(root) groups=0(root)") // the same text, recorded anew
	behind, _ := e.capability([]int64{fact})
	for _, id := range []int64{fact, again, behind} {
		res := callGuardTool(t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(id, 10)+`,"reason":"x"}`)
		if !res.IsError || !strings.Contains(res.Flatten(), "rejected") || nodeState(t, e.s, goal) != "open" {
			t.Fatalf("rejected proof %d closed the goal: %q", id, res.Flatten())
		}
	}
	e.call("Bash", map[string]string{"command": "cat /etc/shadow"}, "root:$y$j9T$abcdefgh:19000:0:99999:7:::\n")
	other := e.quoted("root:$y$j9T$abcdefgh:19000:0:99999:7:::")
	both, _ := e.capability([]int64{fact, other})
	res := callGuardTool(t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(both, 10)+`,"reason":"x"}`)
	if res.IsError || nodeState(t, e.s, goal) != "met" {
		t.Fatalf("a new proof must close the goal: %q", res.Flatten())
	}

	said = renderTriggers([]TriggerEvent{{Kind: "goal_reopened", Detail: "get root — rejected: #5"}}, newDataEnvelope(), triggerLookup{})
	if !strings.Contains(said, "operator reopened this goal, proof rejected: get root — rejected: #5") {
		t.Fatalf("planner event: %q", said)
	}
}

// tryProve calls prove_goal on an existing goal.
func (e *echoTestIntent) tryProve(goal, evidence int64) (refused bool, said string) {
	e.t.Helper()
	res := callGuardTool(e.t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(evidence, 10)+`,"reason":"x"}`)
	return res.IsError, res.Flatten()
}

// A rejected fact is its output: any piece of it, or the same call printing the
// same text again. The same text from another command is new proof.
func TestRejectedFactIsItsOutput(t *testing.T) {
	e := newEchoTestIntent(t)
	const id = "uid=0(root) gid=0(root) groups=0(root)"
	const host = "hostname: beta.internal"
	onB := map[string]string{"command": "ssh beta id; ssh beta hostname"}
	e.call("Bash", onB, id+"\n"+host+"\n")
	fact := e.quoted(id + "\n" + host)
	goal, refused, said := e.prove(fact)
	if refused {
		t.Fatal(said)
	}
	if _, _, err := e.s.ReopenGoal(context.Background(), goal); err != nil {
		t.Fatal(err)
	}
	refusedAs := func(what string, evidence int64) {
		t.Helper()
		if refused, said := e.tryProve(goal, evidence); !refused || !strings.Contains(said, "rejected") || nodeState(t, e.s, goal) != "open" {
			t.Fatalf("%s closed the goal: %q", what, said)
		}
	}
	refusedAs("a shorter piece of the same output", e.quoted(host))
	e.call("Bash", map[string]string{"command": onB["command"], "description": "again"}, id+"\n"+host+"\n")
	refusedAs("the same command run again", e.quoted(id+"\n"+host))

	e.call("Bash", map[string]string{"command": "ssh alpha id; ssh alpha hostname"}, id+"\n"+host+"\n")
	if refused, said := e.tryProve(goal, e.quoted(id+"\n"+host)); refused {
		t.Fatalf("the same text from another command is new proof: %q", said)
	}
}

// A rejected finding proves the goal again only with traffic it did not have.
func TestRejectedFindingNeedsNewTraffic(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("rejected-finding", "prove it", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	asset, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://app.rejected-proof.example.test/login", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1 OR domain LIKE '%rejected-proof.example.test'`, asset)
	})
	s := d.Exploration(task.ExplorationID)
	e := &echoTestIntent{t: t, s: s, tsx: NewToolSet(s, "planner")}
	e.tsx.SetTaskID(task.ID)
	e.tsx.SetAssetStore(d.Assets(), d.Companies())
	e.tsx.SetTrafficProofChecker(func(context.Context, string, []string) (bool, error) { return true, nil })
	rec, err := s.RecordFinding(context.Background(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "auth", Name: "bypass", Severity: "high", Summary: "bypass", Worker: "w", AssetIDs: []int64{asset}})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(id, url, role string) {
		t.Helper()
		if err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
			return db.AddFindingTrafficTx(tx, rec.FindingID, []db.PreparedTrafficEvidence{{
				Ref:      db.TrafficRef{TrafficID: id, Role: role},
				Snapshot: seedTestTrafficSnapshot(id, url, "rq-"+id, "rs-"+id),
			}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	const url = "https://app.rejected-proof.example.test/admin"
	bind("ex-weak", url, "proof")
	bind("ex-before", url, "baseline")
	goal, refused, said := e.prove(rec.NodeID)
	if refused {
		t.Fatal(said)
	}
	if _, _, err := s.ReopenGoal(context.Background(), goal); err != nil {
		t.Fatal(err)
	}
	refusedAs := func(what string) {
		t.Helper()
		if refused, said := e.tryProve(goal, rec.NodeID); !refused || !strings.Contains(said, "rejected") || nodeState(t, s, goal) != "open" {
			t.Fatalf("%s lifted the rejection: %q", what, said)
		}
	}
	refusedAs("nothing")
	traffic, err := d.GetFindingTraffic(context.Background(), rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	note := "looks better now"
	if err := d.EditFindingTraffic(context.Background(), rec.FindingID, traffic.Bindings[0].ID, traffic.Version, nil, &note, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET name='renamed', severity='critical' WHERE id=$1`, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	refusedAs("a new note, title or severity")
	if _, err := d.Exec(`UPDATE finding_traffic_bindings b SET role='proof' FROM traffic_evidence_snapshots s
WHERE s.id=b.snapshot_id AND b.finding_id=$1 AND s.source_traffic_id='ex-before'`, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	refusedAs("a baseline it already had, now called proof")
	bind("ex-elsewhere", "https://other.unrelated.test/x", "proof")
	refusedAs("traffic of another host")
	bind("ex-baseline", url, "baseline")
	refusedAs("a new baseline")
	bind("ex-strong", url, "proof")
	if refused, said := e.tryProve(goal, rec.NodeID); refused {
		t.Fatalf("new proving traffic refused: %q", said)
	}
}
