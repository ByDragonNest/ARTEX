package server

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// outboxRetryGap is the least time between two flushes of one task's queue.
const outboxRetryGap = 30 * time.Second

// taskOutbox is what one task still owes its activity log. The queue is a table
// of the same database, so while the database is unreachable nothing can be
// queued either: those activities are lost, counted, and reported to the task
// once it can be written again.
type taskOutbox struct {
	mu      sync.Mutex
	queued  bool
	lost    int
	running bool
	last    time.Time
}

func (e *Engine) taskOutbox(taskID string) *taskOutbox {
	v, _ := e.outbox.LoadOrStore(taskID, &taskOutbox{})
	return v.(*taskOutbox)
}

// queueActivity keeps an activity that could not be stored.
func (e *Engine) queueActivity(t *Task, r db.Activity, cause string) {
	err := t.Store.EnqueueActivity(r, cause)
	o := e.taskOutbox(t.ID)
	o.mu.Lock()
	defer o.mu.Unlock()
	if err != nil {
		o.lost++
		log.Printf("[activity] task %s outbox: %v (%d activities lost)", t.ID, err, o.lost)
		return
	}
	o.queued = true
}

// retryOutbox runs after a successful write: the database answers again, so the
// task's queue is flushed, one flush at a time.
func (e *Engine) retryOutbox(t *Task) {
	v, ok := e.outbox.Load(t.ID)
	if !ok {
		return
	}
	o := v.(*taskOutbox)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.running || (!o.queued && o.lost == 0) || time.Since(o.last) < outboxRetryGap {
		return
	}
	// Registered as a task operation: a task being deleted takes no more writes.
	if !e.beginTaskOperation(t.ID) {
		return
	}
	o.running, o.last = true, time.Now()
	go func() {
		defer e.decInflight(t.ID)
		e.flushOutbox(t)
	}()
}

// flushOutbox stores the queued activities of a task and writes into its log
// how many could not be saved.
func (e *Engine) flushOutbox(t *Task) {
	o := e.taskOutbox(t.ID)
	// Cleared before the flush reads the queue: what is queued while it runs
	// sets it again.
	o.mu.Lock()
	o.queued = false
	o.mu.Unlock()
	out, err := t.Store.FlushActivityOutboxReport()
	if err != nil {
		log.Printf("[activity] task %s outbox: %v", t.ID, err)
	}
	if out.Stored > 0 {
		log.Printf("[activity] task %s stored %d activities recovered from the outbox", t.ID, out.Stored)
	}
	o.mu.Lock()
	lost := o.lost + out.Discarded
	o.lost, o.queued = 0, o.queued || err != nil || out.Remaining > 0
	o.mu.Unlock()
	if lost > 0 {
		msg := fmt.Sprintf("%d activities of this task could not be saved and are lost", lost)
		log.Printf("[activity] task %s: %s", t.ID, msg)
		notice := db.Activity{Worker: "system", Kind: "system", IsError: true, Summary: msg, Detail: msg, CreatedAt: time.Now()}
		if id, err := t.Store.AppendActivity(notice); err != nil {
			o.mu.Lock()
			o.lost += lost
			o.mu.Unlock()
		} else if e.bc != nil {
			notice.ID = id
			e.bc.Publish(t.ID, notice)
		}
	}
	o.mu.Lock()
	o.running = false
	o.mu.Unlock()
}
