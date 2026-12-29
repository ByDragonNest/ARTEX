package server

import (
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A task whose constraints cannot be read starts no planning round and claims no
// intent (the planner's final round excepted). The wait is kept in memory only,
// because the database is what is failing: it doubles from constraintRetryMin to
// constraintRetryMax, never gives up, and ends at the first successful read.
// Pause, stop, deadline and budget are checked elsewhere and keep applying.
const (
	constraintRetryMin = 30 * time.Second
	constraintRetryMax = 10 * time.Minute
)

// constraintWait is shared by the task's planner and workers, so a failing
// database is read once per interval and one activity reports each change.
type constraintWait struct {
	mu    sync.Mutex
	delay time.Duration // 0 = the last read succeeded
	next  time.Time     // no read before this while delay > 0
}

// constraintsReady reports whether a run that needs the constraints (wanted) may
// start now.
func (e *Engine) constraintsReady(t *Task, wanted bool) bool {
	if !wanted {
		return true
	}
	w := &t.constraints
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.delay > 0 && time.Now().Before(w.next) {
		return false
	}
	if _, err := agent.ConstraintReader(t.Store); err != nil {
		e.constraintsFailedLocked(t, err)
		return false
	}
	if w.delay > 0 {
		w.delay = 0
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "The task constraints are readable again: planning and work resume"})
	}
	return true
}

// constraintsFailed records a read that failed inside a run.
func (e *Engine) constraintsFailed(t *Task, err error) {
	t.constraints.mu.Lock()
	defer t.constraints.mu.Unlock()
	e.constraintsFailedLocked(t, err)
}

func (e *Engine) constraintsFailedLocked(t *Task, err error) {
	w := &t.constraints
	lo, hi := e.constraintMin, e.constraintMax
	if lo <= 0 {
		lo = constraintRetryMin
	}
	if hi <= 0 {
		hi = constraintRetryMax
	}
	now := time.Now()
	switch {
	case w.delay == 0:
		w.delay = lo
		log.Printf("[constraints] task %s unreadable: %v", t.ID, err)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
			Summary: "The task constraints could not be read: planning and new work wait, and the read is retried", Detail: err.Error()})
	case now.Before(w.next):
		return // another run already counted this interval
	default:
		w.delay = min(2*w.delay, hi)
	}
	w.next = now.Add(w.delay)
}

// constraintRetryIn is how long until the constraints are read again.
func (e *Engine) constraintRetryIn(t *Task) time.Duration {
	t.constraints.mu.Lock()
	defer t.constraints.mu.Unlock()
	return max(time.Until(t.constraints.next), 10*time.Millisecond)
}
