package db

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// A goal stays met only while something still proves it (P-077), also when the
// proof went through a capability, and the operator can take it back.
func TestMetGoalsReopenWhenTheirProofGoes(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("goal-proof", "prove it", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	node := func(kind string, payload map[string]any, state string) int64 {
		id, err := es.AddNode(kind, payload, 0, state, "goals", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	finding := func(name string) (int64, int64) {
		rec, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: name, Severity: "high", Summary: name, Worker: "w"})
		if err != nil {
			t.Fatal(err)
		}
		return rec.FindingID, rec.NodeID
	}
	capability := func(from int64) int64 {
		id := node(KindFact, map[string]any{"subtype": FactSubtypeCapability, "status": "held", "confidence": "observed"}, "confirmed")
		if err := es.Link(from, RelDerivedFrom, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	goal := func(proofs ...int64) int64 {
		id := node(KindGoal, map[string]any{"text": "get admin"}, "open")
		if err := es.ProveGoal(ctx, id, GoalProof{Kind: "finding"}, proofs...); err != nil {
			t.Fatal(err)
		}
		return id
	}
	want := func(id int64, state string) {
		t.Helper()
		n, err := es.GetNode(id)
		if err != nil || n == nil || n.State != state {
			t.Fatalf("goal %d: %+v %v, want %s", id, n, err, state)
		}
		var proof bool
		if err := d.QueryRow(`SELECT payload ? 'proof' FROM exploration_nodes WHERE id=$1`, id).Scan(&proof); err != nil {
			t.Fatal(err)
		}
		if proof != (state == "met") {
			t.Fatalf("goal %d is %s with proof=%v", id, state, proof)
		}
	}

	for name, proofs := range map[string]func(findingNode int64) []int64{
		"direct":               func(f int64) []int64 { return []int64{f} },
		"through a capability": func(f int64) []int64 { return []int64{f, capability(f)} },
		"old, capability only": func(f int64) []int64 { return []int64{capability(f)} },
	} {
		for _, gone := range []string{"deleted", FindingFalsePositive, FindingDuplicate} {
			fid, fnode := finding(name + " " + gone)
			g := goal(proofs(fnode)...)
			if gone == "deleted" {
				_, err = d.DeleteFinding(fid)
			} else {
				_, err = d.SetFindingStatus(fid, gone)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s, %s", name, gone)
			want(g, "open")
		}
	}

	// Another valid finding keeps the goal met.
	first, firstNode := finding("first")
	_, secondNode := finding("second")
	kept := node(KindGoal, map[string]any{"text": "get admin"}, "open")
	if err := es.ProveGoal(ctx, kept, GoalProof{Kind: "finding", EvidenceID: strconv.FormatInt(secondNode, 10)}, secondNode, firstNode); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(first); err != nil {
		t.Fatal(err)
	}
	want(kept, "met")

	cited, citedNode := finding("cited")
	_, spareNode := finding("spare")
	named := node(KindGoal, map[string]any{"text": "get admin"}, "open")
	if err := es.ProveGoal(ctx, named, GoalProof{Kind: "finding", EvidenceID: strconv.FormatInt(citedNode, 10)}, citedNode, spareNode); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(cited); err != nil {
		t.Fatal(err)
	}
	want(named, "met")
	var left string
	if err := d.QueryRow(`SELECT COALESCE(payload->'proof'->>'evidence_id','') FROM exploration_nodes WHERE id=$1`, named).Scan(&left); err != nil || left != "" {
		t.Fatalf("goal still names the deleted proof %q (%v)", left, err)
	}

	// A fact from before the tool rule, quoting WebFetch, keeps no goal met.
	read := func(tool string) int64 {
		act, err := es.AppendActivity(Activity{Worker: "w", Kind: "tool_result", Tool: tool, Detail: "role=admin"})
		if err != nil {
			t.Fatal(err)
		}
		return node(KindFact, map[string]any{"confidence": "observed", "source": "tool_output", "provenance": "recorded_activity", "provenance_activity_id": act}, "confirmed")
	}
	for tool, state := range map[string]string{"WebFetch": "open", "Bash": "met"} {
		gone, goneNode := finding("gone " + tool)
		legacy := goal(goneNode, read(tool))
		if _, err := d.DeleteFinding(gone); err != nil {
			t.Fatal(err)
		}
		want(legacy, state)
	}

	// Cancelling the intent that yielded the proof removes it too.
	intent := node(KindIntent, map[string]any{"text": "scan"}, "open")
	yielded := node(KindFact, map[string]any{"summary": "root", "confidence": "observed"}, "confirmed")
	if err := es.Link(intent, RelYields, yielded); err != nil {
		t.Fatal(err)
	}
	byFact := goal(yielded)
	if _, err := es.CancelIntent(intent); err != nil {
		t.Fatal(err)
	}
	want(byFact, "open")

	// A finding that is no longer valid at write time proves nothing.
	bad, badNode := finding("bad")
	if _, err := d.SetFindingStatus(bad, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	refused := node(KindGoal, map[string]any{"text": "get admin"}, "open")
	if err := es.ProveGoal(ctx, refused, GoalProof{Kind: "finding"}, badNode); err == nil {
		t.Fatal("a duplicate finding proved a goal")
	}
	want(refused, "open")

	// The operator takes the goal back: the rejected proofs are unlinked.
	if text, rejected, err := es.ReopenGoal(ctx, kept); err != nil || text != "get admin" || len(rejected) != 1 || rejected[0] != secondNode {
		t.Fatalf("ReopenGoal = %q, %v", text, err)
	}
	want(kept, "open")
	var edges int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE dst_id=$1 AND rel=$2`, kept, RelProves).Scan(&edges); err != nil || edges != 0 {
		t.Fatalf("proves edges after reopen = %d, %v", edges, err)
	}
	if _, _, err := es.ReopenGoal(ctx, kept); err != ErrGoalNotMet {
		t.Fatalf("reopening an open goal = %v", err)
	}
	// Only the tools of the one list keep a goal met, not every ghidra_ name.
	for tool, state := range map[string]string{"ghidra_fetch": "open", "ghidra_strings": "met"} {
		gone, goneNode := finding("gone " + tool)
		legacy := goal(goneNode, read(tool))
		if _, err := d.DeleteFinding(gone); err != nil {
			t.Fatal(err)
		}
		want(legacy, state)
	}

	// A goal of another exploration is none of this deletion's business.
	other, err := d.CreateTaskWithOptions("goal-proof-other", "other", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	mine, mineNode := finding("mine")
	theirs, err := d.Exploration(other.ExplorationID).AddNode(KindGoal, map[string]any{"text": "theirs", "proof": GoalProof{Kind: "finding", EvidenceID: strconv.FormatInt(mineNode, 10)}}, 0, "met", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(mine); err != nil {
		t.Fatal(err)
	}
	var named2 string
	if err := d.QueryRow(`SELECT COALESCE(payload->'proof'->>'evidence_id','') FROM exploration_nodes WHERE id=$1`, theirs).Scan(&named2); err != nil || named2 == "" {
		t.Fatalf("a goal of another exploration was edited: %q %v", named2, err)
	}

	// What was rejected survives an edit and refuses the write itself.
	if err := es.UpdateGoalPayload(kept, "get admin again", ""); err != nil {
		t.Fatal(err)
	}
	if err := es.ProveGoal(ctx, kept, GoalProof{Kind: "finding"}, secondNode); err != ErrGoalNotOpen {
		t.Fatalf("rejected proof written: %v", err)
	}

	if got, err := d.GoalTaskID(kept); err != nil || got != task.ID {
		t.Fatalf("GoalTaskID = %d, %v", got, err)
	}
}

// A ProveGoal in flight while its fact's intent is cancelled must not leave a
// met goal without the fact.
func TestCancelIntentRacingProveGoal(t *testing.T) {
	d := notifyTestDB(t)
	task, err := d.CreateTaskWithOptions("goal-proof-race", "race", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	node := func(kind, state string) int64 {
		id, err := es.AddNode(kind, map[string]any{"text": "x", "confidence": "observed"}, 0, state, "goals", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	intent, fact, goal := node(KindIntent, "open"), node(KindFact, "confirmed"), node(KindGoal, "open")
	if err := es.Link(intent, RelYields, fact); err != nil {
		t.Fatal(err)
	}
	// Holds ProveGoal open after its edge insert, long enough for the cancel.
	name := fmt.Sprintf("slow_proof_%d", goal)
	if _, err := d.Exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.5); RETURN NULL; END $$`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DROP FUNCTION IF EXISTS ` + name + `() CASCADE`) })
	if _, err := d.Exec(fmt.Sprintf(`CREATE TRIGGER %s AFTER INSERT ON exploration_edges FOR EACH ROW WHEN (NEW.dst_id = %d) EXECUTE FUNCTION %s()`, name, goal, name)); err != nil {
		t.Fatal(err)
	}
	proved := make(chan error, 1)
	go func() { proved <- es.ProveGoal(context.Background(), goal, GoalProof{Kind: "fact"}, fact) }()
	time.Sleep(500 * time.Millisecond)
	if _, err := es.CancelIntent(intent); err != nil {
		t.Fatal(err)
	}
	proveErr := <-proved
	if n, err := es.GetNode(goal); err != nil || n == nil || n.State != "open" {
		t.Fatalf("goal = %+v %v (prove: %v), want open", n, err, proveErr)
	}
}
