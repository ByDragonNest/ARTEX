package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A safety stop never replaces the operator's pause with a weaker one, and does
// not warn again at every retry.
func TestSafetyStopKeepsTheOperatorsPause(t *testing.T) {
	noSafetyWarning := func(t *testing.T, task *Task) {
		t.Helper()
		acts, _, err := task.Store.ActivityList(nil, 0, 500)
		if err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(acts); strings.Contains(string(raw), "Safety pause") {
			t.Errorf("safety warning on an operator's pause: %s", raw)
		}
	}
	operators := func(t *testing.T, s *Server, task *Task) {
		t.Helper()
		_, stored := storedPause(t, s, task)
		if state := task.lifecycleSnapshot(); stored != "" || state.PauseOwner != "" || !state.Paused {
			t.Errorf("stored owner %q, state %+v", stored, state)
		}
	}
	t.Run("stop not confirmed yet", func(t *testing.T) {
		s, task := pauseOwnerFixture(t)
		liveServer(t, s)
		s.engine.SetSandbox(&killSandbox{failures: 1000}, sandbox.ModeRequired, t.TempDir())
		if _, err := s.applyTaskControl(task, "pause"); err == nil {
			t.Fatal("pause confirmed with the kill failing")
		}
		s.safetyStop(task.ID, "not confirmed")
		s.safetyStop(task.ID, "not confirmed")
		operators(t, s, task)
		noSafetyWarning(t, task)
	})
	t.Run("saved and confirmed", func(t *testing.T) {
		s, task := pauseOwnerFixture(t)
		liveServer(t, s)
		if _, err := s.applyTaskControl(task, "pause"); err != nil {
			t.Fatal(err)
		}
		s.safetyStop(task.ID, "not confirmed")
		waitStopped(t, task)
		operators(t, s, task)
		noSafetyWarning(t, task)
	})
	t.Run("not saved yet", func(t *testing.T) {
		s, task := pauseOwnerFixture(t)
		liveServer(t, s)
		setHidden := func(hidden bool) {
			t.Helper()
			if _, err := s.m.pg.Exec("UPDATE tasks SET deleted_at=CASE WHEN $1 THEN now() END WHERE id=$2", hidden, task.ID); err != nil {
				t.Fatal(err)
			}
		}
		setHidden(true)
		if _, err := s.applyTaskControl(task, "pause"); err == nil {
			t.Fatal("unsaved pause reported success")
		}
		s.safetyStop(task.ID, "not confirmed")
		setHidden(false)
		waitFor(t, func() bool { return !task.lifecycleSnapshot().incomplete() })
		operators(t, s, task)
		noSafetyWarning(t, task)
	})
}

// The time a task waits for a free worker is not the runner's.
func TestEgressWaitsStartWhenAWorkerTakesTheTask(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	workers := revocationWorkers
	revocationWorkers = 1
	t.Cleanup(func() { revocationWorkers = workers })
	egressRunnerWait, egressStopAfter, revocationWait = 500*time.Millisecond, 600*time.Millisecond, 50*time.Millisecond
	first := f.task("a-" + f.suffix + ".test")
	second := f.task("b-" + f.suffix + ".test")
	hang := make(chan struct{})
	refusals := 3
	f.set(func(r *egressRunner) {
		r.live, r.hang = []string{first.ID, second.ID}, hang
		r.putErr = func(id string, _ *sandbox.EgressSpec) error {
			if id == second.ID && refusals > 0 {
				refusals--
				return sandbox.ErrRunnerUnavailable
			}
			return nil
		}
	})
	f.s.revokeEgress("test", "restriction", first.ID)
	f.s.revokeEgress("test", "restriction", second.ID)
	time.Sleep(800 * time.Millisecond)
	f.set(func(r *egressRunner) { r.hang = nil })
	close(hang)
	waitFor(t, func() bool { return f.s.taskEgressPolicy(second.ID).Status != revPending })
	if st := f.s.taskEgressPolicy(second.ID); st.Status != revApplied || f.s.taskHeld(second) {
		t.Fatalf("queued task: %+v held=%v", st, f.s.taskHeld(second))
	}
}

// A runner that hangs holds the workers: what waits behind them is stopped too.
func TestQueuedTaskIsPausedWhenTheRunnerHangs(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	workers, limit := revocationWorkers, egressQueueStop
	revocationWorkers, egressQueueStop, revocationWait = 1, 200*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { revocationWorkers, egressQueueStop = workers, limit })
	first := f.task("a-" + f.suffix + ".test")
	second := f.task("b-" + f.suffix + ".test")
	hang := make(chan struct{})
	release := sync.OnceFunc(func() { close(hang) })
	t.Cleanup(release)
	f.set(func(r *egressRunner) { r.live, r.hang = []string{first.ID, second.ID}, hang })
	f.s.revokeEgress("test", "restriction", first.ID)
	f.s.revokeEgress("test", "restriction", second.ID)
	waitFor(t, func() bool {
		return f.s.taskHeld(second) && second.lifecycleSnapshot().PauseOwner == db.PauseOwnerSafety
	})
	if f.s.taskHeld(first) {
		t.Error("the task being served has its own, longer limit here")
	}
	f.set(func(r *egressRunner) { r.hang = nil })
	release()
	waitFor(t, func() bool { return f.s.taskEgressPolicy(second.ID).Status == revApplied })
}

// Reopening a closed network while the runner is away stops nothing: it is sent
// again later. If the runner says that the old proxy may be up, the commands are
// stopped.
func TestReopeningStopsOnlyWhatMayBeUp(t *testing.T) {
	open, away := sandbox.ErrEgressOpen, sandbox.ErrRunnerUnavailable
	for _, tc := range []struct {
		name    string
		answers []error
		stops   bool
	}{
		{"away", []error{away}, false},
		{"open", []error{open, open}, true},
		{"open, then away", []error{open, away}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRevFixture(t)
			shortWaits(t)
			task := f.task("a-" + f.suffix + ".test")
			answers := tc.answers
			var kills atomic.Int32
			f.set(func(r *egressRunner) {
				r.live = []string{task.ID}
				r.putErr = func(string, *sandbox.EgressSpec) error {
					if len(answers) == 0 {
						return away
					}
					err := answers[0]
					answers = answers[1:]
					return err
				}
				r.killFn = func(context.Context, string) (sandbox.KillResponse, error) {
					kills.Add(1)
					return sandbox.KillResponse{}, away
				}
			})
			f.s.revocationTargets(nil, false) // reads the runner's list
			res := <-f.s.enqueueRevocation(task.ID, revocationCause{by: "system", what: "reopened"})
			if tc.stops {
				if kills.Load() == 0 || !res.MaybeOpen || !f.s.taskHeld(task) {
					t.Fatalf("%+v kills=%d held=%v", res, kills.Load(), f.s.taskHeld(task))
				}
			} else if kills.Load() != 0 || res.Status != revPending || res.MaybeOpen || f.s.taskHeld(task) {
				t.Fatalf("%+v kills=%d held=%v", res, kills.Load(), f.s.taskHeld(task))
			}
			f.set(func(r *egressRunner) { r.putErr, r.killFn = nil, nil })
			f.s.retryRevocations()
			waitFor(t, func() bool { return f.s.taskEgressPolicy(task.ID).Status == revApplied })
		})
	}
}

// A command that ran under an older policy confirms nothing that is queued.
func TestQueuedRevocationIsNotConfirmedByAnOlderCommand(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	revocationWait = 50 * time.Millisecond
	task := f.task("a-" + f.suffix + ".test")
	f.set(func(r *egressRunner) { r.live = []string{task.ID} })
	f.s.revokeEgress("test", "restriction", task.ID)
	waitFor(t, func() bool { return f.s.taskEgressPolicy(task.ID).Status == revApplied })
	stillOpen := func(older uint64, when string) {
		t.Helper()
		f.s.policyApplied(task.ID, older)
		if st := f.s.taskEgressPolicy(task.ID); st.Status != revPending || !st.MaybeOpen {
			t.Errorf("%s: %+v", when, st)
		}
	}
	first, _ := f.runner.last(task.ID)
	hang := make(chan struct{})
	f.set(func(r *egressRunner) { r.hang = hang })
	f.s.revokeEgress("test", "restriction", task.ID)
	stillOpen(first.Revision, "just queued")
	f.s.revokeEgress("test", "restriction", task.ID)
	hang <- struct{}{} // the second update ends, the third waits
	waitFor(t, func() bool { _, n := f.runner.last(task.ID); return n == 2 })
	time.Sleep(200 * time.Millisecond)
	second, _ := f.runner.last(task.ID)
	stillOpen(second.Revision, "queued behind the one that ended")
	f.set(func(r *egressRunner) { r.hang = nil })
	close(hang)
}

// A panel that never had the runner's list cannot say that a task of an earlier
// run has no containers: it warns, without pausing.
func TestUnlistedRunnerLeavesOldTasksMaybeOpen(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	f.set(func(r *egressRunner) {
		r.down = true
		r.putErr = func(string, *sandbox.EgressSpec) error { return sandbox.ErrRunnerUnavailable }
	})
	fresh := f.task("a-" + f.suffix + ".test")
	row, err := f.m.pg.CreateTaskWithOptions("old-"+f.suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	old := f.m.taskFromPG(row)
	f.m.mu.Lock()
	f.m.tasks[old.ID] = old
	f.m.mu.Unlock()
	t.Cleanup(func() { _, _ = f.m.DeleteTask(old.ID, DeleteTaskOptions{}) })

	rev := f.s.revokeEgress("test", "restriction", old.ID, fresh.ID)
	if got := statusOf(rev, old.ID); got.Status != revPending || !got.MaybeOpen {
		t.Errorf("task of an earlier run: %+v", got)
	}
	if got := statusOf(rev, fresh.ID); got.Status != revPending || got.MaybeOpen {
		t.Errorf("task of this run: %+v", got)
	}
	if f.s.taskHeld(old) {
		t.Error("task paused for containers that are only possible")
	}
	f.set(func(r *egressRunner) { r.down, r.putErr = false, nil })
	f.s.retryRevocations()
	if st := f.s.taskEgressPolicy(old.ID); st.MaybeOpen || st.Status == revPending {
		t.Errorf("after the runner is back: %+v", st)
	}
}

// A runner never reached is unavailable, not out of date, and one that has just
// come back is asked before anything is decided.
func TestUnreachedRunnerIsUnavailableNotOutdated(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	if err := f.m.SetGlobalProxy("http://host.docker.internal:8080"); err != nil {
		t.Fatal(err)
	}
	f.set(func(r *egressRunner) { r.down = true })
	f.m.runnerStatus(-1) // the failure is now remembered
	info, err := f.m.taskPolicy(f.m.pg, f.m.dir, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	info.RefreshScope = func(context.Context) (sandbox.EgressSpec, error) {
		info, err := f.m.taskPolicy(f.m.pg, f.m.dir, task.ID)
		return info.Spec(), err
	}
	ctx := agent.WithSandboxRunInfo(context.Background(), info)
	ex := &agent.SandboxExecutor{RunnerReached: f.m.runnerReached}
	sent := 0
	send := func(agent.SandboxRunInfo, agent.RunnerPolicy) error { sent++; return nil }
	if err := agent.SendWithPolicy(ctx, ex, send); !errors.Is(err, sandbox.ErrRunnerUnavailable) || errors.Is(err, sandbox.ErrUnsupported) || sent != 0 {
		t.Fatalf("runner away: %v", err)
	}
	f.set(func(r *egressRunner) { r.down = false })
	if err := agent.SendWithPolicy(ctx, ex, send); err != nil || sent != 1 {
		t.Fatalf("runner back: %v", err)
	}
}
