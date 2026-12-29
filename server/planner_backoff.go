package server

import (
	"log"
	"slices"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// In quiet mode with work in flight nothing else bounds a failing planner: the
// recovery state is only recorded for a task with no executable work, so every
// worker event would call the unavailable model again. failureWait applies the
// same waits (db.PlanningRetryDelay) in memory. It is owned by the task's
// planner loop.
type failureWait struct {
	failures int
	until    time.Time // next attempt; zero once the waits are used up
	resets   uint64    // Task.planResets when the failed round started
	signals  uint64    // Task.operatorSignals when the failed round started
}

// operatorSpoke records a gesture of the operator (a command of the interface, a
// chat message), which ends the wait after a failed planner round. What agents
// write, goals and hints included, waits like any other event.
func (t *Task) operatorSpoke() {
	t.operatorSignals.Add(1)
	if t.planWaiting.Load() {
		t.Notify()
	}
}

func (e *Engine) endFailureWait(t *Task, w *failureWait) {
	*w = failureWait{}
	t.planWaiting.Store(false)
}

// holdFailedRound reports whether an event round must stay queued because the
// last round failed. A gesture of the operator, a resume or the end of the work
// in flight ends the wait.
func (e *Engine) holdFailedRound(t *Task, w *failureWait) bool {
	if w.failures == 0 {
		return false
	}
	released := !t.PlanQuietMode || t.planResets.Load() != w.resets || t.operatorSignals.Load() != w.signals
	if !released {
		active, err := t.Store.HasRunnableOrRunningIntent()
		released = err == nil && !active
	}
	if released {
		e.endFailureWait(t, w)
		return false
	}
	return w.until.IsZero() || time.Now().Before(w.until)
}

// afterFailedRound starts or lengthens the wait after a round that failed, and
// returns when to try again (0: no attempt is scheduled, the heartbeat still
// runs). A heartbeat round does not lengthen a wait already running.
func (e *Engine) afterFailedRound(t *Task, w *failureWait, src string, quiet bool, resets, signals uint64) time.Duration {
	if t.planResets.Load() != resets || t.operatorSignals.Load() != signals {
		e.endFailureWait(t, w) // the operator acted during the round
		t.Notify()
		return 0
	}
	active, err := t.Store.HasRunnableOrRunningIntent()
	if !quiet || (err == nil && !active) {
		e.endFailureWait(t, w)
		return 0
	}
	if src == "heartbeat" && w.failures > 0 {
		return 0
	}
	w.failures++
	delayOf := e.retryDelay
	if delayOf == nil {
		delayOf = db.PlanningRetryDelay
	}
	delay, ok := delayOf(w.failures)
	w.resets, w.signals, w.until = resets, signals, time.Time{}
	t.planWaiting.Store(true)
	if !ok {
		log.Printf("[planner] task %s: %d rounds failed with work in flight, only the heartbeat tries again", t.ID, w.failures)
		return 0
	}
	w.until = time.Now().Add(delay)
	log.Printf("[planner] task %s: round failed with work in flight, next attempt in %s", t.ID, delay)
	return delay
}

// maxQueuedTriggers bounds the events kept for the next planner round.
const maxQueuedTriggers = 50

// capTriggers bounds evs to limit entries. The oldest events over the limit are
// summarised into one "omitted" event at the head: completed intents and agent
// hints first, then out-of-band callbacks, then findings, whose node ids the
// summary keeps. Goals, deletions and the hints of the operator or the main agent
// are never summarised.
func capTriggers(evs []agent.TriggerEvent, limit int) []agent.TriggerEvent {
	if len(evs) <= limit {
		return evs
	}
	sum := agent.OmittedTriggers{}
	excess := len(evs) - limit
	old := slices.IndexFunc(evs, func(ev agent.TriggerEvent) bool { return ev.Kind == "omitted" })
	if old < 0 {
		excess++ // room for the summary itself
	} else if o := evs[old].Omitted; o != nil {
		sum = *o
		sum.Intents = slices.Clone(o.Intents)
		sum.Findings = slices.Clone(o.Findings)
	}
	drop := make([]bool, len(evs))
	for rank := 0; rank <= 2 && excess > 0; rank++ {
		for i, ev := range evs {
			if excess == 0 {
				break
			}
			if drop[i] || triggerRank(ev) != rank {
				continue
			}
			drop[i] = true
			excess--
			switch ev.Kind {
			case "finding":
				sum.Findings = append(sum.Findings, ev.FindingNodeID)
			case "oob_callback":
				sum.Callbacks++
			case "done":
				sum.Intents = append(sum.Intents, ev.IntentID)
			default:
				sum.Other++
			}
		}
	}
	out := []agent.TriggerEvent{{Kind: "omitted", Omitted: &sum}}
	for i, ev := range evs {
		if !drop[i] && i != old {
			out = append(out, ev)
		}
	}
	return out
}

// triggerRank orders the events by what is given up first; -1 is never.
func triggerRank(ev agent.TriggerEvent) int {
	switch {
	case neverSummarised(ev), ev.Kind == "omitted":
		return -1
	case ev.Kind == "finding":
		return 2
	case ev.Kind == "oob_callback":
		return 1
	}
	return 0
}

func neverSummarised(ev agent.TriggerEvent) bool {
	switch ev.Kind {
	case "goal", "goal_edited", "goal_deleted", "goal_waived", "goal_reopened", "cancelled":
		return true
	case "hint":
		return ev.HintOrigin == "human" || ev.HintOrigin == agent.MainAgentHintOrigin
	}
	return false
}

func (t *Task) capQueuedTriggers() {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	t.pendingTriggers = capTriggers(t.pendingTriggers, maxQueuedTriggers)
}
