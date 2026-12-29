package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A lesson without a company is seen only by a task with its own live evidence
// in it, and shows that evidence only.
func TestGenericLessonStaysWithItsEvidence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cue := fmt.Sprintf("generic-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	var tasks []int64
	var findings []int64
	for range 3 {
		task, err := d.CreateTask(cue, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
		tasks = append(tasks, task.ID)
	}
	for _, task := range tasks[:2] {
		var id int64
		if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
			VALUES ($1,$2,'n','same summary','high','confirmed') RETURNING id`, task, cue).Scan(&id); err != nil {
			t.Fatal(err)
		}
		findings = append(findings, id)
		if _, err := d.ExtractLessonsForTask(t.Context(), task); err != nil {
			t.Fatal(err)
		}
	}
	mine := func(task int64) []Lesson {
		all, err := d.TaskLessons(t.Context(), task, 500)
		if err != nil {
			t.Fatal(err)
		}
		var out []Lesson
		for _, l := range all {
			if l.Cue == cue {
				out = append(out, l)
			}
		}
		return out
	}
	got := mine(tasks[0])
	want := fmt.Sprintf("finding:%d (finding #%d status=confirmed severity=high)", findings[0], findings[0])
	if len(got) != 1 || got[0].Support != 1 || len(got[0].Evidence) != 1 || got[0].Evidence[0] != want {
		t.Fatalf("own lesson = %+v, want only %q", got, want)
	}
	if other := mine(tasks[2]); len(other) != 0 {
		t.Fatalf("a task without evidence sees the lesson: %+v", other)
	}
}

// finishRetestWith runs one retest of fid to completion with verdict.
func finishRetestWith(t *testing.T, d *DB, fid int64, verdict string) *FindingRetest {
	t.Helper()
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(t.Context(), c.ID, verdict, "summary", "proof"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRetestProposalAndDecision(t *testing.T) {
	d, fid := retestDB(t)
	ctx := t.Context()
	proposal := func() *RetestProposal {
		t.Helper()
		all, err := d.RetestProposals(ctx, []int64{fid})
		if err != nil {
			t.Fatal(err)
		}
		return all[fid]
	}
	refused := func(name string, id int64) {
		t.Helper()
		for _, decision := range []string{RetestConfirmed, RetestRejected} {
			if err := d.DecideFindingRetest(ctx, id, decision, "alice"); !errors.Is(err, ErrRetestNotProposed) {
				t.Fatalf("%s: %s = %v, want ErrRetestNotProposed", name, decision, err)
			}
		}
	}
	// The end of a retest changes no status, whatever it was.
	for _, status := range []string{FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted} {
		if _, err := d.SetFindingStatus(fid, status); err != nil {
			t.Fatal(err)
		}
		r := finishRetestWith(t, d, fid, "fixed")
		f, err := d.GetFinding(fid)
		if err != nil || f.Status != status {
			t.Fatalf("status after a fixed retest = %v %v, want %s", f, err, status)
		}
		if p := proposal(); p == nil || p.RetestID != r.ID || p.Summary != "summary" || p.Evidence != "proof" || p.FinishedAt == nil {
			t.Fatalf("%s: proposal = %+v", status, p)
		}
	}

	r := finishRetestWith(t, d, fid, "fixed")
	finishRetestWith(t, d, fid, "reproduced")
	if proposal() != nil {
		t.Fatal("a later reproduced retest left the proposal")
	}
	refused("superseded", r.ID)

	r = finishRetestWith(t, d, fid, "fixed")
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	refused("status changed", r.ID)

	for name, change := range map[string]string{
		"evidence": `UPDATE findings SET evidence=evidence||'.' WHERE id=$1`,
		"legacy":   `UPDATE finding_retests SET decision=NULL WHERE finding_id=$1`,
	} {
		r = finishRetestWith(t, d, fid, "fixed")
		if _, err := d.Exec(change, fid); err != nil {
			t.Fatal(err)
		}
		if proposal() != nil {
			t.Fatalf("%s: proposal still offered", name)
		}
		refused(name, r.ID)
	}

	r = finishRetestWith(t, d, fid, "fixed")
	if err := d.DecideFindingRetest(ctx, r.ID, RetestRejected, "alice"); err != nil {
		t.Fatal(err)
	}
	refused("rejected", r.ID)

	r = finishRetestWith(t, d, fid, "fixed")
	events := func() (n int) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1 AND snapshot->>'to_status'='fixed'`, fid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	before := events()
	if err := d.DecideFindingRetest(ctx, r.ID, RetestConfirmed, "alice"); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f.Status != FindingFixed || events() != before+1 {
		t.Fatalf("after confirm: %+v %v, events %d→%d", f, err, before, events())
	}
	var decision, by string
	var at *time.Time
	if err := d.QueryRow(`SELECT decision,decided_by,decided_at FROM finding_retests WHERE id=$1`, r.ID).Scan(&decision, &by, &at); err != nil || decision != "confirmed" || by != "alice" || at == nil {
		t.Fatalf("decision=%q by=%q at=%v %v", decision, by, at, err)
	}
	refused("already confirmed", r.ID)
	if err := d.DecideFindingRetest(ctx, -1, RetestConfirmed, "alice"); !errors.Is(err, ErrRetestNotFound) {
		t.Fatal(err)
	}
}

func TestUnconfirmedFixedTeachesNothing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cue := fmt.Sprintf("fixed-lesson-%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	task, err := d.CreateTask(cue, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
	fid, err := d.AddFinding(task.ID, 0, cue, "n", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	cautions := func() (n int) {
		t.Helper()
		all, err := d.TaskLessons(t.Context(), task.ID, 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range all {
			if l.Cue == cue && l.Kind == "caution" {
				n++
			}
		}
		return
	}
	r := finishRetestWith(t, d, fid, "fixed")
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatal(err)
	}
	if n := cautions(); n != 0 {
		t.Fatalf("unconfirmed fixed wrote %d lessons", n)
	}
	if err := d.DecideFindingRetest(t.Context(), r.ID, RetestConfirmed, "alice"); err != nil {
		t.Fatal(err)
	}
	if n := cautions(); n != 1 {
		t.Fatalf("confirmed fixed: cautions=%d", n)
	}
}

func TestProofNeedsOwnedNonBaselineTraffic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("proof owners", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
	asset, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://proof-owners.example.test/", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, asset) })
	store := d.Exploration(task.ExplorationID)
	rec, err := store.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, VulnClass: "x", Name: "n", Severity: "low", Summary: "s", AssetIDs: []int64{asset}})
	if err != nil {
		t.Fatal(err)
	}
	snap := TrafficEvidenceSnapshot{SourceTrafficID: "owned", URL: "https://proof-owners.example.test/a", Method: "GET"}
	snap.ID = TrafficSnapshotID(snap)
	if err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		return AddFindingTrafficTx(tx, rec.FindingID, []PreparedTrafficEvidence{{Ref: TrafficRef{TrafficID: "owned", Role: "baseline"}, Snapshot: snap}})
	}); err != nil {
		t.Fatal(err)
	}
	var asked []string
	check := func(_ context.Context, _ string, owners []string) (bool, error) { asked = owners; return true, nil }
	got, err := store.VerifyFindingProofForNode(t.Context(), rec.NodeID, check)
	if err != nil || got.Proven {
		t.Fatalf("a baseline alone proved the finding: %+v %v", got, err)
	}
	cleanupExec(t, d, `UPDATE finding_traffic_bindings SET role='proof' WHERE finding_id=$1`, rec.FindingID)
	_, c, _, err := d.CreateFindingRetest(t.Context(), rec.FindingID, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	got, err = store.VerifyFindingProofForNode(t.Context(), rec.NodeID, check)
	want := []string{fmt.Sprint(task.ID), fmt.Sprintf("retest-%d", c.ID)}
	if err != nil || !got.Proven || !slices.Equal(asked, want) {
		t.Fatalf("proof=%+v %v owners=%v want %v", got, err, asked, want)
	}
	// Found foreign once: no capture can turn it into proof.
	cleanupExec(t, d, `UPDATE finding_traffic_bindings SET proof_owner='' WHERE finding_id=$1`, rec.FindingID)
	if got, err = store.VerifyFindingProofForNode(t.Context(), rec.NodeID, check); err != nil || got.Proven {
		t.Fatalf("foreign binding proved the finding: %+v %v", got, err)
	}
}

func TestTaskVisibilityAndCrossTaskDuplicates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()
	company := func(name string) int64 {
		id, _, err := d.Companies().UpsertCompany(fmt.Sprintf("%s %d", name, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupCompany(d, id) })
		return id
	}
	a, b := company("VisA"), company("VisB")
	task := func(companies ...int64) int64 {
		created, err := d.CreateTaskWithOptions("vis", "goal", TaskCreateOptions{Name: fmt.Sprintf("vis-%d", stamp), CompanyIDs: companies})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(created.ID); _ = d.DeleteTask(created.ID) })
		return created.ID
	}
	me, same, both, other, none, linked, unconfirmed := task(a), task(a), task(a, b), task(b), task(), task(b), task(b)
	for _, l := range []struct {
		source  int64
		trusted any
	}{{linked, true}, {unconfirmed, nil}} {
		cleanupExec(t, d, `INSERT INTO task_relations(task_id,source_task_id,trusted) VALUES($1,$2,$3)`, me, l.source, l.trusted)
	}
	got, err := d.VisibleTaskIDs(t.Context(), me)
	if err != nil || !slices.Equal(got, []int64{me, same, linked}) {
		t.Fatalf("visible = %v %v, want %v (not %d %d %d %d)", got, err, []int64{me, same, linked}, both, other, none, unconfirmed)
	}

	asset, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{URL: fmt.Sprintf("https://vis-%d.example.test/", stamp), TaskID: me})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, asset) })
	for _, id := range []int64{same, other} {
		var exp int64
		if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, id).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exploration(exp).RecordFinding(t.Context(), RecordFindingInput{TaskID: id, VulnClass: "x", Name: "n", Severity: "low", Summary: "s", AssetIDs: []int64{asset}}); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := d.Exploration(0).FindingsSharingAssets([]int64{asset}, me, 10)
	if err != nil || len(nodes) != 1 || nodes[0].SourceTaskID != same {
		t.Fatalf("duplicate pool = %+v %v, want only task %d", nodes, err, same)
	}
	pool := []*Node{{ID: 1}, {ID: 2, Inherited: true, SourceTaskID: unconfirmed}, {ID: 3, Inherited: true, SourceTaskID: linked}}
	if kept := d.Exploration(0).DropUnseenFindings(me, pool); len(kept) != 2 || kept[1].ID != 3 {
		t.Fatalf("kept %+v", kept)
	}
}

// Nothing is confirmed while another retest of the finding is still to end.
func TestNoProposalWhileARetestRuns(t *testing.T) {
	d, fid := retestDB(t)
	r := finishRetestWith(t, d, fid, "fixed")
	next, c, _, err := d.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	for _, state := range []string{"pending", "running"} {
		all, err := d.RetestProposals(t.Context(), []int64{fid})
		if err != nil || all[fid] != nil {
			t.Fatalf("%s: proposal %+v %v", state, all[fid], err)
		}
		if err := d.DecideFindingRetest(t.Context(), r.ID, RetestConfirmed, "alice"); !errors.Is(err, ErrRetestNotProposed) {
			t.Fatalf("%s: confirm = %v", state, err)
		}
		if _, err := d.StartFindingRetest(t.Context(), next.ID); err != nil {
			t.Fatal(err)
		}
	}
	// A run that failed says nothing: the earlier proposal stands again.
	if err := d.FinishFindingRetest(next.ID, "failed", "x"); err != nil {
		t.Fatal(err)
	}
	if err := d.DecideFindingRetest(t.Context(), r.ID, RetestConfirmed, "alice"); err != nil {
		t.Fatal(err)
	}
	history, err := d.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(history[1])
	if !strings.Contains(string(raw), `"decision":"confirmed","decided_by":"alice","decided_at":"`) {
		t.Fatalf("history = %s", raw)
	}
}

// A company lesson outlives the task that produced it; only the details of
// evidence the reader cannot see are hidden.
func TestCompanyLessonOutlivesItsTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()
	co, _, err := d.Companies().UpsertCompany(fmt.Sprintf("LessonCo %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, co) })
	for i, findingsToo := range []bool{false, true} {
		cue := fmt.Sprintf("outlive-%d-%d", i, stamp)
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
		var tasks []int64
		for range 2 {
			task, err := d.CreateTaskWithOptions("outlive", "goal", TaskCreateOptions{Name: cue, CompanyIDs: []int64{co}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
			tasks = append(tasks, task.ID)
		}
		insertOutlived := `INSERT INTO findings(task_id,vulnclass,name,summary,severity,status) VALUES ($1,$2,'n','sum','high','confirmed')`
		cleanupExec(t, d, insertOutlived, tasks[0], cue)
		if _, err := d.ExtractLessonsForTask(t.Context(), tasks[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := d.DeleteTaskCascade(tasks[0], false, findingsToo); err != nil {
			t.Fatal(err)
		}
		all, err := d.TaskLessons(t.Context(), tasks[1], 500)
		if err != nil {
			t.Fatal(err)
		}
		var got []Lesson
		for _, l := range all {
			if l.Cue == cue {
				got = append(got, l)
			}
		}
		if len(got) != 1 || got[0].Support != 1 || len(got[0].Evidence) != 0 {
			t.Fatalf("findings deleted=%v: %+v", findingsToo, got)
		}
	}
}

// The proposal says when the retest recorded no equivalent negative control.
func TestProposalSignalsMissingControl(t *testing.T) {
	d, fid := retestDB(t)
	finishRetestWith(t, d, fid, "fixed")
	all, err := d.RetestProposals(t.Context(), []int64{fid})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(all[fid]); !strings.Contains(string(raw), `"missing_negative_control":true`) {
		t.Fatalf("proposal = %s", raw)
	}
}
