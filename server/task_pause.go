package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A pause succeeds only once the processes of the task are confirmed stopped.
// Until then the task is "stopping": the runs are already cancelled, resume is
// refused and the stop is retried in the background.
var (
	stopRetryMin = 2 * time.Second
	stopRetryMax = time.Minute
)

// retestListTimeout bounds the lookup of the retests to cancel.
const retestListTimeout = 3 * time.Second

// retryStopTimeout covers the runner's fallback: 5s of process scan, then up to
// 30s to remove the worker.
const retryStopTimeout = 45 * time.Second

var (
	errHeldByOperator = errors.New("the task stays paused by the operator's decision")
	errHeldForSafety  = errors.New("the task stays paused for safety; only the operator can resume it")
	errHeldStopping   = errors.New("the task stays paused while its processes are still being stopped; it does not resume by itself afterwards")
)

// pauseOwnerOf maps the cause of a pause to the owner stored with it. An unknown
// cause counts as the operator.
func pauseOwnerOf(cause error) string {
	switch {
	case errors.Is(cause, agent.AbortPausedByOrchestrator):
		return db.PauseOwnerAgent
	case errors.Is(cause, agent.AbortSandboxUnavailable):
		return db.PauseOwnerSystem
	case errors.Is(cause, agent.AbortPausedForSafety):
		return db.PauseOwnerSafety
	}
	return ""
}

// ownerRank orders the owners: agents may lift rank 0 only, and a pause is only
// ever taken over by a higher rank.
func ownerRank(owner string) int {
	switch owner {
	case db.PauseOwnerAgent, db.PauseOwnerSystem:
		return 0
	case db.PauseOwnerSafety:
		return 1
	}
	return 2
}

// pauseOwnerName is the API name of a stored owner.
func pauseOwnerName(owner string) string {
	switch owner {
	case db.PauseOwnerAgent:
		return "agent"
	case db.PauseOwnerSystem:
		return "system"
	case db.PauseOwnerSafety:
		return "safety"
	}
	return "operator"
}

// incomplete: the pause is not finished, so nothing may start the task.
func (l taskLifecycleState) incomplete() bool { return l.Stopping || l.Unsaved }

// strictestOwner keeps the owner that is harder to lift.
func strictestOwner(current, next string) string {
	if ownerRank(current) >= ownerRank(next) {
		return current
	}
	return next
}

// taskHeld reports a pause, settled or not. The engine barrier of a queued task
// is its place in the queue, not a pause.
func (s *Server) taskHeld(t *Task) bool {
	state := t.lifecycleSnapshot()
	return state.Paused || state.incomplete() || (!state.Queued && s.engine.IsPaused(t.ID))
}

// agentHeld is the one place that decides whether an agent may lift a pause.
func (s *Server) agentHeld(t *Task) error {
	if !s.taskHeld(t) {
		return nil
	}
	state := t.lifecycleSnapshot()
	rank := ownerRank(state.PauseOwner)
	// A barrier that was never persisted has no owner on record.
	if !state.Paused && !state.incomplete() {
		rank = 2
	}
	switch {
	case rank == 1:
		return errHeldForSafety
	case rank > 1:
		return errHeldByOperator
	case state.incomplete():
		return errHeldStopping
	}
	return nil
}

// pauseNote is what an agent is told about a refused revival.
func pauseNote(err error) string {
	for _, held := range []error{errHeldByOperator, errHeldForSafety, errHeldStopping} {
		if errors.Is(err, held) {
			return held.Error()
		}
	}
	return ""
}

func (s *Server) warnTask(t *Task, summary string) {
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary})
}

func (s *Server) warnStopFailed(t *Task, err error) {
	if errors.Is(err, errLocalStopUnsupported) {
		s.warnTask(t, "WARNING: the task is paused, but "+err.Error())
		return
	}
	s.warnTask(t, "WARNING: the pause is not complete: the processes of this task could not be stopped ("+err.Error()+"). Retrying; resume is refused until they are stopped.")
}

func markStopping(t *Task, owner string) (seq int) {
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.PauseOwner, state.Stopping = owner, true
		state.StopSeq++
		seq = state.StopSeq
	})
	return seq
}

// beginStop makes the first, short attempt and leaves the rest to retryStop.
func (s *Server) beginStop(t *Task, owner string) error {
	seq := markStopping(t, owner)
	s.holdTriggers()
	if !t.stopMu.TryLock() {
		// An attempt is running. It belongs to the previous pause and stops
		// retrying, so this one needs its own retries.
		go s.retryStop(t, seq, stopRetryMin, true)
		return errLocalPauseIncomplete
	}
	err := s.stopLocked(context.Background(), t, sandboxStopTimeout)
	t.stopMu.Unlock()
	if err != nil {
		s.warnStopFailed(t, err)
	}
	if t.lifecycleSnapshot().Stopping {
		go s.retryStop(t, seq, stopRetryMin, true)
	}
	return err
}

// persistPause writes the pause of a task and returns the owner now in force. A
// row that is already paused (a write whose answer was lost) is taken over, and
// its owner is never replaced by a weaker one. The caller holds concMu.
func (s *Server) persistPause(t *Task, owner string) (string, error) {
	var writeErr error
	if !t.lifecycleSnapshot().Paused {
		if writeErr = s.m.applyTaskPauseAs(t.ID, owner); writeErr == nil {
			return owner, nil
		}
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return owner, err
	}
	row, err := s.m.pg.GetTask(id)
	if err != nil || row == nil || !row.Paused {
		return owner, errors.Join(writeErr, err, fmt.Errorf("the pause of task %s is not saved", t.ID))
	}
	owner = strictestOwner(row.EndReason, owner)
	if owner != row.EndReason {
		if err := s.m.SetTaskPauseOwner(t.ID, owner); err != nil {
			return owner, err
		}
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.Paused, state.Unsaved, state.PauseOwner = true, false, owner
		state.Queued, state.QueuedAt = false, 0
	})
	return owner, nil
}

// keepUnsaved holds a task whose pause could not be written until retryStop has
// saved it: it is not resumed or admitted meanwhile.
func (s *Server) keepUnsaved(t *Task, owner string) {
	var seq int
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.PauseOwner, state.Unsaved = owner, true
		state.StopSeq++
		seq = state.StopSeq
	})
	go s.retryStop(t, seq, stopRetryMin, true)
}

// savePause writes a pause that is in force only in memory.
func (s *Server) savePause(t *Task) error {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	state := t.lifecycleSnapshot()
	if !state.Unsaved {
		return nil
	}
	if isTerminalStatus(state.Status) {
		t.updateLifecycle(func(state *taskLifecycleState) { state.Unsaved = false })
		return nil
	}
	_, err := s.persistPause(t, state.PauseOwner)
	return err
}

// stopLocked runs one attempt and records its outcome. The caller holds stopMu.
func (s *Server) stopLocked(ctx context.Context, t *Task, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t.stopCancel.Store(&cancel) // a deletion cuts the attempt short
	seq := t.lifecycleSnapshot().StopSeq
	// Retests are cancelled before the kill, which may use up the whole timeout.
	retestErr := s.cancelTaskRetests(t)
	err := s.engine.stopProcesses(ctx, t.ID)
	// Where stopping is not supported there is nothing to wait for: the task is
	// paused, with the warning.
	unsupported := errors.Is(err, errLocalStopUnsupported)
	retestErr = errors.Join(retestErr, s.killRetestSandboxes(ctx, t))
	stopping := (err != nil && !unsupported) || retestErr != nil
	err = errors.Join(err, retestErr)
	t.updateLifecycle(func(state *taskLifecycleState) {
		// A newer pause took over meanwhile: its own attempt decides.
		if state.StopSeq != seq {
			return
		}
		state.Stopping = stopping
		state.StopError = ""
		if err != nil {
			state.StopError = err.Error()
		}
	})
	return err
}

// cancelTaskRetests ends the retests that run against the targets of a paused
// task and records their sandboxes for killRetestSandboxes. It does nothing once
// it succeeded, so that a retest confirmed afterwards is left alone.
func (s *Server) cancelTaskRetests(t *Task) error {
	t.retestMu.Lock()
	defer t.retestMu.Unlock()
	if !t.cancelRetests.Load() || s.m.pg == nil {
		return nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), retestListTimeout)
	defer cancel()
	conversations, err := s.m.pg.ActiveTaskRetestConversations(ctx, id)
	if err != nil {
		return fmt.Errorf("cannot list the task's retests: %w", err)
	}
	t.cancelRetests.Store(false)
	for _, conv := range conversations {
		s.cancelConversation(conv)
		if !slices.Contains(t.retestSandboxes, conv) {
			t.retestSandboxes = append(t.retestSandboxes, conv)
		}
	}
	return nil
}

// killRetestSandboxes stops what the cancelled retests left running. The caller
// holds stopMu.
func (s *Server) killRetestSandboxes(ctx context.Context, t *Task) error {
	t.retestMu.Lock()
	pending := slices.Clone(t.retestSandboxes)
	t.retestMu.Unlock()
	var stopped []int64
	var failed error
	for _, conv := range pending {
		// Without a sandbox, cancelling the run is all there is.
		if s.engine.sandboxMode == sandbox.ModeRequired {
			if err := s.engine.killRunner(ctx, "retest-"+strconv.FormatInt(conv, 10)); err != nil {
				failed = fmt.Errorf("retest of conversation %d: %w", conv, err)
				continue
			}
		}
		stopped = append(stopped, conv)
	}
	t.retestMu.Lock()
	t.retestSandboxes = slices.DeleteFunc(t.retestSandboxes, func(conv int64) bool { return slices.Contains(stopped, conv) })
	t.retestMu.Unlock()
	return failed
}

// cancelStopAttempt interrupts the attempt in flight, so that a deletion does
// not wait for it. The retries continue if the deletion fails.
func (t *Task) cancelStopAttempt() {
	if cancel := t.stopCancel.Load(); cancel != nil {
		(*cancel)()
	}
}

// retryStop retries with growing delays until the processes are stopped and the
// pause is saved, the task is gone, or a newer pause takes over.
func (s *Server) retryStop(t *Task, seq int, delay time.Duration, warned bool) {
	lo, hi := stopRetryMin, stopRetryMax
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(max(delay*2, lo), hi)
		if current, ok := s.m.Task(t.ID); !ok || current != t {
			return
		}
		if !s.engine.beginTaskOperation(t.ID) {
			continue // being deleted; the deletion may still fail
		}
		t.stopMu.Lock()
		state := t.lifecycleSnapshot()
		stale := !state.incomplete() || state.StopSeq != seq
		var err error
		if !stale && state.Stopping {
			err = s.stopLocked(s.ctx, t, retryStopTimeout)
		}
		t.stopMu.Unlock()
		if !stale && !t.lifecycleSnapshot().Stopping {
			err = errors.Join(err, s.savePause(t))
		}
		done := !t.lifecycleSnapshot().incomplete()
		switch {
		case stale:
		case !done && err != nil && !warned:
			s.warnStopFailed(t, err)
			warned = true
		case done && warned:
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "Processes stopped and confirmed."})
		}
		s.engine.decInflight(t.ID)
		if stale {
			return
		}
		if done {
			s.reconcileConcurrency()
			return
		}
	}
}

// restorePause reinstates a persisted pause after a restart or a restore. What
// survived is unknown, so the task is stopping until confirmed; the attempts run
// in the background to keep startup going.
func (s *Server) restorePause(t *Task) {
	s.engine.halt(t.ID, agent.AbortPausedOnReload)
	seq := markStopping(t, t.lifecycleSnapshot().PauseOwner)
	t.cancelRetests.Store(true)
	go s.retryStop(t, seq, 0, false)
}
