package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestDamagedArchiveJournalHoldsOnlyItsTask(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// A cleanup, not a defer: the task deletions below need the database still open.
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()

	newTask := func(name string) (*Task, int64) {
		task, err := m.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		if err := m.pg.SetPaused(id, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id)
			_ = m.pg.DeleteTask(id)
		})
		return task, id
	}
	broken, brokenID := newTask("damaged journal")
	_, healthyID := newTask("healthy")

	job, err := m.pg.QueueTaskArchive(brokenID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_archives SET state='archiving' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(taskArchiveRoot(m.dir), ".staging", strconv.FormatInt(job.ID, 10))
	kept := filepath.Join(root, "payload", "files", "tasks", broken.ID, "note.txt")
	if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{kept: "real file", filepath.Join(root, "journal.json"): "{not json"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s.recoverTaskArchives()

	if s.archiveRecovery.isPending() {
		t.Fatal("a damaged file must not leave recovery pending")
	}
	if _, held := s.engine.Held(broken.ID); !held {
		t.Fatal("the task of the damaged journal is not held")
	}
	item, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || item.State != pgdb.ArchiveFailed || item.Phase != "blocked" {
		t.Fatalf("job = %+v, %v", item, err)
	}
	if _, err := s.admitTask(broken, "resume"); !errors.Is(err, errTaskHeld) {
		t.Fatalf("admitted a held task: %v", err)
	}
	s.engine.Resume(broken)
	if s.engine.beginTaskOperation(broken.ID) {
		t.Fatal("a held task can run")
	}
	if s.beginTaskDelete(broken.ID) {
		t.Fatal("a held task can be deleted")
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+broken.ID, nil)
	req.SetPathValue("id", broken.ID)
	rec := httptest.NewRecorder()
	s.pgDeleteTask(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "damaged") {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if err := s.archiveRefusal(brokenID); !errors.Is(err, errTaskHeld) {
		t.Fatalf("archive of a held task: %v", err)
	}
	if err := s.archiveRefusalByArchive(job.ID); !errors.Is(err, errTaskHeld) {
		t.Fatalf("restore or delete of its archive: %v", err)
	}
	if err := s.archiveRefusal(healthyID); err != nil {
		t.Fatalf("healthy task: %v", err)
	}
	if len(s.archiveRecovery.warnings()) == 0 {
		t.Fatal("no warning for the operator")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("staging was touched: %v", err)
	}
}

func TestArchiveRecoveryRetriesDatabaseErrors(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// A cleanup, not a defer: the task deletions below need the database still open.
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m, engine: NewEngine(m)}
	root := filepath.Join(taskArchiveRoot(m.dir), ".staging", "999999999")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "journal.json"), []byte(`{"archive_id":999999999,"task_id":"999999999"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Its files are in staging: it must not start while recovery is pending.
	task, err := m.CreateTask("staged", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if err := m.pg.SetPaused(mustTaskID(t, task.ID), true); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "payload", "files", "tasks", task.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	s.ctx = t.Context()
	t.Cleanup(func() { s.engine.StopTask(task.ID) })

	working := m.pg
	closed, err := pgdb.Open(os.Getenv("ARTEX_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	m.pg = closed
	s.recoverTaskArchives()
	m.pg = working
	if !s.archiveRecovery.isPending() || len(s.archiveRecovery.warnings()) != 0 {
		t.Fatalf("database error: pending=%v warnings=%v", s.archiveRecovery.isPending(), s.archiveRecovery.warnings())
	}
	if err := s.archiveRefusal(1); !errors.Is(err, errArchiveRecoveryPending) {
		t.Fatalf("queueing while pending: %v", err)
	}
	rec := httptest.NewRecorder()
	writeArchiveError(rec, errArchiveRecoveryPending)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", rec.Code)
	}
	if _, err := s.admitTask(task, "resume"); !errors.Is(err, errArchiveRecoveryPending) {
		t.Fatalf("admitted with files in staging: %v", err)
	}
	s.recoverTaskArchives()
	if s.archiveRecovery.isPending() {
		t.Fatal("recovery did not succeed on retry")
	}
	if reason, held := s.engine.Held(task.ID); held {
		t.Fatalf("still held after recovery: %s", reason)
	}
}

func TestVerifyArchivedTablesRefusesAlteredPackage(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload")
	if err := os.MkdirAll(payload, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42,
		Tables: map[string]json.RawMessage{"findings": json.RawMessage(`[{"id":1}]`)}, DataCounts: map[string]int64{"findings": 1}}
	path := filepath.Join(dir, "package.tar.zst")
	_, _, sum, err := writeTaskArchivePackage(path, payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyArchivedTables(path, sum, snapshot); err != nil {
		t.Fatal(err)
	}
	// Fewer rows in the package than were counted.
	short := *snapshot
	short.Tables = map[string]json.RawMessage{"findings": json.RawMessage(`[]`)}
	_, _, shortSum, err := writeTaskArchivePackage(path, payload, &short)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyArchivedTables(path, shortSum, snapshot); err == nil {
		t.Fatal("accepted a package with missing rows")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()/2); err != nil {
		t.Fatal(err)
	}
	if err := verifyArchivedTables(path, shortSum, &short); err == nil {
		t.Fatal("accepted a truncated package")
	}
}

// Without its journal a staging folder that holds files may be the only copy.
func TestStagingWithFilesAndNoJournalIsKept(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	staging := filepath.Join(taskArchiveRoot(m.dir), ".staging")
	root := filepath.Join(staging, "999999998")
	kept := filepath.Join(root, "payload", "files", "tasks", "999999997", "note.txt")
	empty := filepath.Join(staging, "999999996", "payload", "files", "tasks")
	unpacked := filepath.Join(taskArchiveRoot(m.dir), ".verify-1", "traffic")
	for _, dir := range []string{filepath.Dir(kept), empty, unpacked} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(kept, []byte("only copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, engine: NewEngine(nil)}
	for range 2 {
		s.recoverTaskArchives()
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("the only copy is gone: %v", err)
		}
	}
	reason, held := s.engine.Held("999999997")
	if !held || !strings.Contains(reason, "delete nothing") || !strings.Contains(reason, root) {
		t.Fatalf("held=%v %q", held, reason)
	}
	for _, gone := range []string{filepath.Join(staging, "999999996"), filepath.Dir(unpacked)} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s was left: %v", gone, err)
		}
	}
	if _, err := stageTaskArchiveFiles(m.dir, 999999998, "999999997", 1); err == nil {
		t.Fatal("staged over the kept files")
	}
}
