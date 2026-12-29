package server

import (
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// Quiet mode lets a finding start a planner round only when it can close a
// goal, at most once per interval and findingWakeLimit times in a row with no
// goal closing, so a target that induces findings cannot spend the budget.
const (
	findingWakeInterval = 5 * time.Minute
	findingWakeLimit    = 3
	// A proof that cannot be read is asked again, this many times in all.
	findingProofRetry    = time.Minute
	findingProofAttempts = 5
)

// findingWake is that limit's state. It is owned by the task's planner loop, so
// it ends with the loop.
type findingWake struct {
	last  time.Time
	count int    // finding rounds since a goal last closed
	goals string // open-goal fingerprint last seen

	failures int       // proof reads failed in a row
	retryAt  time.Time // no proof read before this
}

// noteGoals resets the count when a goal seen open no longer is.
func (w *findingWake) noteGoals(fp string) {
	comma := func(r rune) bool { return r == ',' }
	open := strings.FieldsFunc(fp, comma)
	for _, id := range strings.FieldsFunc(w.goals, comma) {
		if !slices.Contains(open, id) {
			w.count = 0
		}
	}
	w.goals = fp
}

// decide reports whether the pending findings start a round now. wait > 0 means
// keep them queued and ask again after it. proven is only asked when a round
// could start.
func (w *findingWake) decide(now time.Time, fp string, interval time.Duration, proven func() (bool, error)) (run bool, wait time.Duration, err error) {
	w.noteGoals(fp)
	if fp == "" || w.count >= findingWakeLimit {
		return false, 0, nil
	}
	if d := w.last.Add(interval).Sub(now); !w.last.IsZero() && d > 0 {
		return false, d, nil
	}
	if d := w.retryAt.Sub(now); d > 0 {
		return false, d, nil
	}
	ok, err := proven()
	if !ok && err != nil {
		if w.failures++; w.failures < findingProofAttempts {
			w.retryAt = now.Add(findingProofRetry)
			return false, findingProofRetry, err
		}
		w.failures, w.retryAt = 0, time.Time{} // given up: dropped like an unproven one
		return false, 0, err
	}
	w.failures, w.retryAt = 0, time.Time{}
	if !ok {
		return false, 0, nil
	}
	w.last, w.count = now, w.count+1
	return true, 0, nil
}

// quietRound settles an edge round quiet mode would skip. skip=false means the
// round runs (a finding that can close a goal, or an OOB callback); wait > 0
// asks for another look, with the finding triggers still queued.
func (e *Engine) quietRound(ctx context.Context, t *Task, w *findingWake) (skip bool, wait time.Duration) {
	ids := t.pendingFindings()
	if len(ids) == 0 {
		// One queued from here on stays; its own wake-up looks at it.
		return t.drainTriggersIfNoOOBKeeping(func(ev agent.TriggerEvent) bool { return ev.Kind == "finding" }), 0
	}
	fp, err := t.Store.OpenGoalFingerprint()
	if err != nil {
		log.Printf("[planner] task %s: finding wake: goals unreadable: %v", t.ID, err)
		return t.drainTriggersIfNoOOBKeeping(func(ev agent.TriggerEvent) bool { return ev.Kind == "finding" }), 0
	}
	interval := e.findingEvery
	if interval <= 0 {
		interval = findingWakeInterval
	}
	run, wait, err := w.decide(time.Now(), fp, interval, func() (bool, error) { return e.provenFinding(ctx, t.Store, ids) })
	if err != nil {
		log.Printf("[planner] task %s: finding wake: proof unreadable (retry in %s): %v", t.ID, wait, err)
	}
	if run {
		log.Printf("[planner] task %s: a finding can close an open goal, planning despite quiet mode (%d/%d)", t.ID, w.count, findingWakeLimit)
		return false, 0
	}
	// A finding queued since ids was read stays; its own wake-up looks at it.
	return t.drainTriggersIfNoOOBKeeping(func(ev agent.TriggerEvent) bool {
		return ev.Kind == "finding" && (wait > 0 || !slices.Contains(ids, ev.FindingNodeID))
	}), wait
}

// provenFinding reports whether one of the finding nodes can close a goal: not
// triaged away, and proven by the same verification prove_goal runs. It only
// reads; closing a goal stays with prove_goal.
func (e *Engine) provenFinding(ctx context.Context, store *db.ExplorationStore, ids []int64) (bool, error) {
	check := e.proofCheck
	if check == nil {
		check = evidence.New(e.m.pg, e.m.traffic, filepath.Join(e.m.dir, "evidence")).TrafficOwnedBy
	}
	var failed error
	for _, id := range ids {
		n, err := store.GetNode(id)
		if err != nil || n == nil {
			failed = err
			continue
		}
		var p struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if db.FindingStatusInvalidatesGoal(strings.ToLower(strings.TrimSpace(p.Status))) {
			continue
		}
		res, err := store.VerifyFindingProofForNode(ctx, id, check)
		if err != nil {
			failed = err
			continue
		}
		if res.Proven {
			return true, nil
		}
	}
	return false, failed
}

// goalProofPending reports that a goal is open and a recorded finding can close it.
func (e *Engine) goalProofPending(ctx context.Context, t *Task) bool {
	if t.Store == nil || e.m == nil || e.m.pg == nil {
		return false
	}
	if open, err := t.Store.HasOpenGoal(); err != nil || !open {
		return false
	}
	nodes, err := t.Store.ListAllByKind(db.KindFinding, 200)
	if err != nil {
		log.Printf("[budget] task %s: findings unreadable: %v", t.ID, err)
		return false
	}
	ids := make([]int64, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	ok, err := e.provenFinding(ctx, t.Store, ids)
	if err != nil {
		log.Printf("[budget] task %s: finding proof unreadable: %v", t.ID, err)
	}
	return ok
}
