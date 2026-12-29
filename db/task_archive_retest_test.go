package db

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// retestArchiveFixture is a paused task with one finding and three finished
// retests: undecided, decided, and one whose chat is deleted while cold.
func retestArchiveFixture(t *testing.T) (*DB, *Task, int64, []int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	task, err := d.CreateTask("retest archive", "keep the history", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conversations []int64
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		for _, id := range conversations {
			_ = d.DeleteConversation(id)
		}
		d.Close()
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	node, err := d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "finding"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, node, "retest-archive", "title", SeverityHigh, "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "notes")
		if err != nil {
			t.Fatal(err)
		}
		conversations = append(conversations, c.ID)
		if _, err := d.Exec(`UPDATE finding_retests SET status='completed', verdict='fixed', summary='s', evidence='e', finished_at=now() WHERE id=$1`, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	return d, task, fid, conversations
}

func retestRows(t *testing.T, d *DB, fid int64) []string {
	t.Helper()
	rows, err := d.Query(`SELECT row_to_json(r)::text FROM finding_retests r WHERE finding_id=$1 ORDER BY id`, fid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

func claimArchive(t *testing.T, d *DB, taskID int64) *TaskArchive {
	t.Helper()
	if _, err := d.QueueTaskArchive(taskID); err != nil {
		t.Fatal(err)
	}
	job, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || job == nil || job.TaskID != taskID {
		t.Fatalf("claim = %+v, %v", job, err)
	}
	return job
}

func TestTaskArchiveKeepsRetestHistory(t *testing.T) {
	d, task, fid, conversations := retestArchiveFixture(t)
	if _, err := d.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures) VALUES($1,'stalled','r','f',2)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	before := retestRows(t, d, fid)
	job := claimArchive(t, d, task.ID)
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	// A decision changes a row without changing the count.
	if _, err := d.Exec(`UPDATE finding_retests SET decision='rejected', decided_by='operator', decided_at=now() WHERE finding_id=$1 AND conversation_id=$2`, fid, conversations[1]); err != nil {
		t.Fatal(err)
	}
	complete := func() error {
		return d.CompleteTaskArchive(job.ID, snapshot, "/tmp/retest-archive.tar.zst", "fixture", 1, 1)
	}
	if err := complete(); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("compacted over a changed retest: %v", err)
	}
	// A retest started while the package was written.
	if snapshot, err = d.SnapshotTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	running, c, _, err := d.CreateFindingRetest(t.Context(), fid, "late")
	if err != nil {
		t.Fatal(err)
	}
	if err := complete(); !errors.Is(err, ErrTaskArchiveRetestRunning) {
		t.Fatalf("compacted with a running retest: %v", err)
	}
	if _, err := d.SnapshotTaskArchive(task.ID); !errors.Is(err, ErrTaskArchiveRetestRunning) {
		t.Fatalf("snapshot with a running retest: %v", err)
	}
	if got := retestRows(t, d, fid); len(got) != len(before)+1 {
		t.Fatalf("a refused archive removed retests: %d", len(got))
	}
	if _, err := d.Exec(`DELETE FROM finding_retests WHERE id=$1`, running.ID); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteConversation(c.ID) }()

	before = retestRows(t, d, fid)
	if snapshot, err = d.SnapshotTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["finding_retests"] != 3 || snapshot.DataCounts["planner_progress"] != 1 {
		t.Fatalf("counts: %v", snapshot.DataCounts)
	}
	if err := complete(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if claimed, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || claimed == nil || claimed.ID != job.ID {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}

	// A retest of a finding that is not this task's, and a wrong count.
	good := snapshot.Tables["finding_retests"]
	var rows []map[string]any
	if rows, err = decodeArchiveRows(good); err != nil {
		t.Fatal(err)
	}
	rows[0]["finding_id"] = fid + 1000000
	foreign, _ := json.Marshal(rows)
	snapshot.Tables["finding_retests"] = foreign
	if _, err := d.RestoreTaskArchive(job.ID, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
		t.Fatalf("foreign retest: %v", err)
	}
	snapshot.Tables["finding_retests"] = good
	snapshot.DataCounts["finding_retests"] = 2
	if _, err := d.RestoreTaskArchive(job.ID, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
		t.Fatalf("wrong count: %v", err)
	}
	snapshot.DataCounts["finding_retests"] = 3

	if err := d.DeleteConversation(conversations[2]); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(job.ID, snapshot, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "retest history no longer references it") }) {
		t.Fatalf("warnings: %v", warnings)
	}
	after := retestRows(t, d, fid)
	if len(after) != 3 || after[0] != before[0] || after[1] != before[1] || !strings.Contains(after[2], `"conversation_id":null`) {
		t.Fatalf("retests differ:\n%v\n%v", before, after)
	}
	var failures int
	if err := d.QueryRow(`SELECT failures FROM planner_progress WHERE exploration_id=$1`, task.ExplorationID).Scan(&failures); err != nil || failures != 2 {
		t.Fatalf("planner state: %d %v", failures, err)
	}
	owners, err := FindingProofOwners(t.Context(), d, task.ID, fid)
	if err != nil || len(owners) != 3 {
		t.Fatalf("proof owners: %v %v", owners, err)
	}
}

func TestTaskArchiveVersion3RestoresWithNotice(t *testing.T) {
	d, task, fid, _ := retestArchiveFixture(t)
	job := claimArchive(t, d, task.ID)
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(job.ID, snapshot, "/tmp/retest-v3.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	snapshot.FormatVersion = 3
	for _, table := range []string{"finding_retests", "planner_progress"} {
		delete(snapshot.Tables, table)
		delete(snapshot.DataCounts, table)
	}
	if _, err := d.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(job.ID, snapshot, 0)
	if err != nil || !slices.Contains(warnings, "retest history not present in the archive") {
		t.Fatalf("v3 restore: %v %v", warnings, err)
	}
	if got := retestRows(t, d, fid); len(got) != 0 {
		t.Fatalf("v3 restored retests: %v", got)
	}
}

func TestTaskArchiveRefusesRunningRetest(t *testing.T) {
	d, task, fid, _ := retestArchiveFixture(t)
	_, c, _, err := d.CreateFindingRetest(t.Context(), fid, "running")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteConversation(c.ID) }()
	if _, err := d.QueueTaskArchive(task.ID); !errors.Is(err, ErrTaskArchiveRetestRunning) {
		t.Fatalf("queued with a running retest: %v", err)
	}
}

func TestRetestTextsAreStoredWithoutNUL(t *testing.T) {
	d, _, fid, _ := retestArchiveFixture(t)
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "no\x00tes")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(t.Context(), c.ID, "fixed", "su\x00mmary", "evi\x00dence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "stopped", "rea\x00son"); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := d.QueryRow(`SELECT notes || ' ' || summary || ' ' || evidence || ' ' || error FROM finding_retests WHERE id=$1`, r.ID).Scan(&got); err != nil || got != "notes summary evidence reason" {
		t.Fatalf("stored %q %v", got, err)
	}
}

// The final transaction of an archive locks findings then retests, as every
// writer of a retest does. First a writer is held between its two locks, then
// they run together many times: neither may deadlock.
func TestTaskArchiveDoesNotDeadlockWithRetests(t *testing.T) {
	d, task, fid, _ := retestArchiveFixture(t)
	job := claimArchive(t, d, task.ID)
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Stale from the start, so that no round compacts the task, and only in the
	// last table compared, so that every round takes the retest locks too.
	if _, err := d.Exec(`INSERT INTO task_dreamer_state(task_id,input_tokens) VALUES($1,1)
ON CONFLICT (task_id) DO UPDATE SET input_tokens=task_dreamer_state.input_tokens+1`, task.ID); err != nil {
		t.Fatal(err)
	}
	ids := retestIDs(t, d, fid)
	var created []int64
	defer func() {
		for _, id := range created {
			_ = d.DeleteConversation(id)
		}
	}()
	complete := func() error {
		return d.CompleteTaskArchive(job.ID, snapshot, "/tmp/deadlock.tar.zst", "fixture", 1, 1)
	}
	writer, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback() //nolint:errcheck
	if _, err := writer.Exec(`SELECT id FROM findings WHERE id=$1 FOR UPDATE`, fid); err != nil {
		t.Fatal(err)
	}
	archived := make(chan error, 1)
	go func() { archived <- complete() }()
	time.Sleep(500 * time.Millisecond) // the archive is now waiting on a lock
	_, werr := writer.Exec(`UPDATE finding_retests SET summary=summary WHERE finding_id=$1`, fid)
	_ = writer.Rollback()
	if aerr := <-archived; werr != nil || !errors.Is(aerr, ErrTaskArchiveState) {
		t.Fatalf("writer %v, archive %v", werr, aerr)
	}
	for round := range 40 {
		if _, err := d.Exec(`UPDATE finding_retests SET decision=NULL, decided_by='', decided_at=NULL WHERE finding_id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		errs := make([]error, 2+len(ids))
		var conversation int64
		var wg sync.WaitGroup
		wg.Go(func() {
			errs[0] = complete()
		})
		wg.Go(func() {
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "round")
			if err == nil {
				conversation = c.ID
				err = d.FinishFindingRetest(r.ID, "stopped", "round")
			}
			errs[1] = err
		})
		for i, id := range ids {
			wg.Go(func() { errs[2+i] = d.DecideFindingRetest(t.Context(), id, RetestRejected, "operator") })
		}
		wg.Wait()
		if conversation != 0 {
			created = append(created, conversation)
			// Back to the three finished retests of the fixture.
			if _, err := d.Exec(`DELETE FROM finding_retests WHERE conversation_id=$1`, conversation); err != nil {
				t.Fatal(err)
			}
		}
		if errs[0] == nil {
			t.Fatal("a stale snapshot was compacted")
		}
		for _, err := range errs {
			if err != nil && strings.Contains(err.Error(), "40P01") {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
}

func retestIDs(t *testing.T, d *DB, fid int64) []int64 {
	t.Helper()
	list, err := d.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, len(list))
	for i, r := range list {
		ids[i] = r.ID
	}
	return ids
}
