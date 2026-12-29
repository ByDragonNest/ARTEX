package server

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A queued activity is stored without a restart, once, and what could not even
// be queued is counted and reported to the task.
func TestActivityOutboxRetriesAfterASuccessfulWrite(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.Close() })
	task, err := m.CreateTask("outbox", "outbox", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	e := NewEngine(m)
	count := func(summary string) (n int) {
		if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary=$2`, task.ExpID, summary).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	wait := func() {
		for range 200 {
			if e.inflightCount(task.ID) == 0 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("flush did not end")
	}
	e.queueActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "queued"}, "injected")

	// The database is unreachable: nothing can be queued, and no attempt is used.
	broken, err := sql.Open("pgx", "postgres://nobody:x@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = broken.Close() })
	down := &Task{ID: task.ID, ExpID: task.ExpID}
	down.Store = (&db.DB{DB: broken}).Exploration(task.ExpID)
	for i := range 6 {
		e.queueActivity(down, db.Activity{Worker: "w", Kind: "text", Summary: fmt.Sprint("down ", i)}, "injected")
		if _, err := down.Store.FlushActivityOutbox(); err == nil {
			t.Fatal("flush on an unreachable database succeeded")
		}
	}

	e.emitActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "back"})
	wait()
	const notice = "6 activities of this task could not be saved and are lost"
	if count("queued") != 1 || count(notice) != 1 {
		t.Fatalf("queued=%d notice=%d", count("queued"), count(notice))
	}
	// Within the gap nothing flushes again.
	e.queueActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "later"}, "injected")
	e.emitActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "again"})
	wait()
	if count("later") != 0 {
		t.Fatal("flushed twice within the gap")
	}
}

// What is queued while a flush runs is flushed by a later one.
func TestActivityQueuedDuringAFlushIsNotForgotten(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.Close() })
	task, err := m.CreateTask("outbox race", "outbox race", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	e := NewEngine(m)
	e.queueActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "first"}, "injected")
	// Hold the queued row, so the flush stops after it has read the queue.
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT id FROM activity_outbox WHERE exploration_id=$1 FOR UPDATE`, task.ExpID); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); e.flushOutbox(task) }()
	time.Sleep(time.Second)
	e.queueActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "second"}, "injected")
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	<-done
	o := e.taskOutbox(task.ID)
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.queued {
		t.Fatal("the row queued during the flush is forgotten")
	}
}
