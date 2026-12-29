package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func (f *revFixture) set(change func(r *egressRunner)) {
	f.runner.mu2.Lock()
	defer f.runner.mu2.Unlock()
	change(f.runner)
}

func statusOf(rev *revocation, id string) revocationTask {
	for _, r := range rev.Tasks {
		if r.TaskID == id {
			return r
		}
	}
	return revocationTask{}
}

func (f *revFixture) activity(t *Task) string {
	f.t.Helper()
	acts, _, err := t.Store.ActivityList(nil, 0, 500)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := json.Marshal(acts)
	return string(raw)
}

// A runner that is away for a moment pauses only what may run, and only after it
// has been waited for.
func TestRunnerOutagePausesOnlyWhatMayRun(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	running := f.task("a-" + f.suffix + ".test")
	queued := f.task("b-" + f.suffix + ".test")
	done := f.task("c-" + f.suffix + ".test")
	if err := f.m.SetTaskStatus(done.ID, "done"); err != nil {
		t.Fatal(err)
	}
	f.set(func(r *egressRunner) { r.live = []string{running.ID} })
	f.s.revokeEgress("test", "first", running.ID) // the panel learns the list

	// It comes back within the wait: nothing is stopped.
	egressRunnerWait = 3 * time.Second
	calls := 0
	f.set(func(r *egressRunner) {
		r.putErr = func(id string, _ *sandbox.EgressSpec) error {
			if calls++; calls < 5 {
				return sandbox.ErrRunnerUnavailable
			}
			return nil
		}
	})
	rev := f.s.revokeEgress("test", "blip", running.ID)
	if statusOf(rev, running.ID).Status != revApplied || len(f.runner.kills) != 0 {
		t.Fatalf("a short outage stopped work: %+v", rev.Tasks)
	}

	// It stays away.
	egressRunnerWait = 100 * time.Millisecond
	f.set(func(r *egressRunner) {
		r.down = true
		r.putErr = func(string, *sandbox.EgressSpec) error { return sandbox.ErrRunnerUnavailable }
		r.killErr = map[string]error{running.ID: sandbox.ErrRunnerUnavailable}
	})
	rev = f.s.revokeEgress("test", "outage", running.ID, queued.ID, done.ID)
	if r := statusOf(rev, running.ID); r.Status != revFailed || !r.MaybeOpen {
		t.Errorf("running task: %+v", r)
	}
	if r := statusOf(rev, queued.ID); r.Status != revPending || r.MaybeOpen {
		t.Errorf("queued task: %+v", r)
	}
	if r := statusOf(rev, done.ID); r.Status != revRecorded {
		t.Errorf("finished task: %+v", r)
	}
	for _, task := range []*Task{queued, done} {
		if st := task.lifecycleSnapshot(); st.Paused || st.Stopping {
			t.Errorf("task %s with nothing to stop was paused", task.ID)
		}
	}
	if st := running.lifecycleSnapshot(); st.PauseOwner != db.PauseOwnerSafety {
		t.Errorf("running task not paused: %+v", st)
	}
	if st := f.s.unresolvedEgress(running.ID); st == nil || st.Status != revFailed || !st.MaybeOpen {
		t.Errorf("list state: %+v", st)
	}
	if f.s.unresolvedEgress(done.ID) != nil {
		t.Error("a finished task is listed as unresolved")
	}
	f.set(func(r *egressRunner) { r.down, r.putErr, r.killErr = false, nil, nil })
}

// An update that does not answer must not leave commands on the old network.
func TestHungUpdatePausesTheTask(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	revocationWait, egressStopAfter = 300*time.Millisecond, 100*time.Millisecond
	task := f.task("a-" + f.suffix + ".test")
	hang := make(chan struct{})
	f.set(func(r *egressRunner) { r.live, r.hang = []string{task.ID}, hang })
	start := time.Now()
	rev := f.s.revokeEgress("test", "hung", task.ID)
	if r := statusOf(rev, task.ID); r.Status != revPending || !r.MaybeOpen || rev.Pending != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("answer: %+v after %s", rev, time.Since(start))
	}
	waitFor(t, func() bool { return task.lifecycleSnapshot().PauseOwner == db.PauseOwnerSafety })
	f.set(func(r *egressRunner) { r.hang = nil })
	close(hang)
}

// A safety pause after a stop that failed calls no runner while holding concMu.
func TestSafetyPauseDoesNotWaitForTheRunner(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	release := make(chan struct{})
	f.runner.killFn = func(ctx context.Context, _ string) (sandbox.KillResponse, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return sandbox.KillResponse{}, ctx.Err()
	}
	start := time.Now()
	f.s.safetyStop(task.ID, "test")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the pause waited for the runner: %s", took)
	}
	if st := task.lifecycleSnapshot(); !st.Paused || !st.Stopping || st.PauseOwner != db.PauseOwnerSafety {
		t.Fatalf("state: %+v", st)
	}
	close(release)
}

func TestStaleAnswersEndInAStop(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.set(func(r *egressRunner) {
		r.live = []string{task.ID}
		r.putErr = func(_ string, spec *sandbox.EgressSpec) error {
			return &sandbox.StalePolicyError{Revision: spec.Revision + 10, Boot: "boot-1"}
		}
	})
	rev := f.s.revokeEgress("test", "stale", task.ID)
	if statusOf(rev, task.ID).Status != revStopped || !slices.Contains(f.runner.kills, task.ID) {
		t.Fatalf("outcome: %+v", rev.Tasks)
	}
}

func TestMergedCausesKeepTheOperator(t *testing.T) {
	system := revocationCause{by: "system", what: "restart"}
	operator := revocationCause{by: "alice", what: "scope row removed"}
	for _, got := range []revocationCause{system.merge(operator), operator.merge(system)} {
		if got.by != "alice" || !strings.Contains(got.what, "restart") || !strings.Contains(got.what, "scope row removed") {
			t.Errorf("merged = %+v", got)
		}
	}
}

// The wiring of the server: an unreadable policy met by a command reaches the
// running proxy, once every 30 seconds, and the recorded state clears when the
// cause is removed.
func TestUnreadablePolicyClosesAndReopens(t *testing.T) {
	f := newRevFixture(t)
	f.s.wireEgress()
	task := f.task("a-" + f.suffix + ".test")
	rule, err := f.as.CreateTaskInterceptRule(taskNum(task), "allow", "exact_domain", "x-"+f.suffix+".test", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE task_intercept_rules SET kind='cidr', pattern='not-a-cidr', action='block' WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	info := f.m.sandboxRunInfo(f.pg, f.m.dir, task.ID)
	for range 3 {
		if _, err := info.RefreshScope(context.Background()); err == nil {
			t.Fatal("bad rule accepted")
		}
	}
	waitFor(t, func() bool { _, n := f.runner.last(task.ID); return n == 1 })
	waitFor(t, func() bool { return f.s.egressMemory(task.ID).Status == revClosed })
	if st := f.s.taskEgressPolicy(task.ID); !strings.Contains(st.ClosedBy, "rule") {
		t.Fatalf("closed_by = %q", st.ClosedBy)
	}

	id, rid := task.ID, strconv.FormatInt(rule.ID, 10)
	if code, raw, _ := f.call(f.s.taskInterceptDeleteRule, "DELETE", "/x", nil, "id", id, "rid", rid); code != 200 {
		t.Fatalf("delete: %d %s", code, raw)
	}
	waitFor(t, func() bool { return f.s.egressMemory(task.ID).Status == revApplied })
	if st := f.s.taskEgressPolicy(task.ID); st.ClosedBy != "" || st.Status != revApplied {
		t.Fatalf("after the fix: %+v", st)
	}
}

// A command run under the newer policy proves the restriction is in force.
func TestCommandRevisionConfirmsThePolicy(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.s.revocations.state = map[string]egressPolicyState{task.ID: {Status: revClosed, Revision: 7}}
	f.s.revocations.waiting, f.s.revocations.cause, f.s.revocations.busy = map[string][]chan revocationTask{}, map[string]revocationCause{}, map[string]bool{}
	f.runner.execFn = func(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{EgressRevision: req.Egress.Revision}, nil
	}
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: f.runner,
		OnSend: f.m.markSent, OnPolicyApplied: f.s.policyApplied})
	if _, err := agent.ExecInSandbox(f.s.engine.withTaskSandbox(context.Background(), task.ID), []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if st := f.s.egressMemory(task.ID); st.Status != revApplied {
		t.Fatalf("state: %+v", st)
	}
	if may, _ := f.m.hasContainers(task.ID); !may {
		t.Error("a sent command does not count as a possible container")
	}
}

// A proxy the sandbox cannot reach closes the network and pauses active work.
func TestLoopbackProxyClosesAndPauses(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	if !f.s.engine.beginTaskOperation(task.ID) {
		t.Fatal("task unavailable")
	}
	t.Cleanup(func() { f.s.engine.decInflight(task.ID) })
	code, raw, rev := f.call(f.s.putSettings, "PUT", "/x", map[string]any{"global_proxy": "http://127.0.0.1:8080"})
	if code != 200 || rev == nil {
		t.Fatalf("save: %d %s", code, raw)
	}
	if r := statusOf(rev, task.ID); r.Status != revClosed || !strings.Contains(r.Detail, "host.docker.internal") {
		t.Fatalf("outcome: %+v", r)
	}
	if spec, _ := f.runner.last(task.ID); spec.Route.Mode != sandbox.EgressModeDirect || len(spec.Domains) != 0 {
		t.Fatalf("policy sent: %+v", spec)
	}
	waitFor(t, func() bool { return task.lifecycleSnapshot().PauseOwner == db.PauseOwnerSystem })
	if st := f.s.egressState(); st.Mode != egressBlockedProxy || !slices.Contains(st.Notes, "loopback_proxy") {
		t.Errorf("state: %+v", st)
	}
	if st := f.s.taskEgressPolicy(task.ID); strings.Contains(st.ClosedBy, "rule") || st.ClosedBy == "" {
		t.Errorf("closed_by = %q", st.ClosedBy)
	}
}

func TestSandboxOffStates(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.s.sandboxMode = sandbox.ModeOff
	f.s.engine.SetSandbox(nil, sandbox.ModeOff, f.m.dir)
	f.s.engine.localCleanup = func(string, ExecPrivilege) error { return nil }

	// A revocation cancels the commands and wakes the planner.
	for len(task.notify) > 0 {
		<-task.notify
	}
	rev := f.s.revokeEgress("test", "off", task.ID)
	if statusOf(rev, task.ID).Status != revRecorded || len(task.notify) != 1 {
		t.Fatalf("outcome %+v, wake-ups %d", rev.Tasks, len(task.notify))
	}

	// An invalid stored proxy stops nothing here: it is partial, not blocked.
	if _, err := f.pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, 'ftp://bad') ON CONFLICT (key) DO UPDATE SET value=excluded.value`, settingGlobalProxy); err != nil {
		t.Fatal(err)
	}
	if err := f.m.loadGlobalProxy(f.pg); err != nil {
		t.Fatal(err)
	}
	st := f.s.egressState()
	if st.Mode != egressPartial || !slices.Contains(st.Notes, "sandbox_off") || !slices.Contains(st.Notes, "proxy_invalid") {
		t.Fatalf("state: %+v", st)
	}

	// Every operator road that starts work asks for the confirmation.
	id := task.ID
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		body any
	}{
		"resume_planning": {f.s.control, map[string]any{"action": "resume_planning"}},
		"rerun":           {f.s.rerunIntent, nil},
		"rerun_blocked":   {f.s.rerunBlocked, nil},
		"add_goal":        {f.s.addGoal, map[string]any{"text": "g"}},
		"edit_goal":       {f.s.editGoal, map[string]any{"text": "g"}},
	} {
		code, raw, _ := f.call(tc.h, "POST", "/x", tc.body, "id", id, "iid", "1", "gid", "1")
		if code != http.StatusPreconditionRequired || !strings.Contains(string(raw), "direct_egress") {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	code, raw, _ := f.call(f.s.rerunBlocked, "POST", "/x", map[string]any{"confirm_direct_egress": true}, "id", id)
	if code != http.StatusOK {
		t.Errorf("confirmed rerun: %d %s", code, raw)
	}
	// Any admission leaves the trace.
	if _, err := f.s.admitTask(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.activity(task), "do not use the global proxy") {
		t.Error("admission left no warning")
	}
}

func TestUnreachableRunnerIsSaidAndRemembered(t *testing.T) {
	f := newRevFixture(t)
	if err := f.m.SetGlobalProxy("http://192.0.2.10:3128"); err != nil {
		t.Fatal(err)
	}
	f.set(func(r *egressRunner) { r.down, r.healths = true, 0 })
	f.m.setRunner(f.runner)
	for range 3 {
		if st := f.s.egressState(); st.Mode != egressBlockedRunner || !slices.Contains(st.Notes, "runner_unreachable") {
			t.Fatalf("state: %+v", st)
		}
	}
	if f.runner.healths != 1 {
		t.Errorf("health asked %d times", f.runner.healths)
	}
}

// A retest that cannot be confirmed is cancelled and shows on its task.
func TestUnconfirmedRetestIsCancelled(t *testing.T) {
	f := newRevFixture(t)
	shortWaits(t)
	task := f.task("a-" + f.suffix + ".test")
	fid, err := f.pg.AddFinding(taskNum(task), 0, "rev-"+f.suffix, "t", "high", "s", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, conv, _, err := f.pg.CreateFindingRetest(context.Background(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	retest := retestTaskPrefix + strconv.FormatInt(*r.ConversationID, 10)
	cancelled := make(chan struct{})
	key := f.s.convBusyKey(conv.ID)
	f.s.chatBusy[key] = true
	f.s.chatCancel[key] = func(error) { close(cancelled) }
	f.set(func(r *egressRunner) {
		r.live = []string{retest}
		r.putErr = func(id string, _ *sandbox.EgressSpec) error {
			if id == retest {
				return sandbox.ErrEgressOpen
			}
			return nil
		}
		r.killErr = map[string]error{retest: sandbox.ErrRunnerUnavailable}
	})
	rev := f.s.revokeEgress("test", "block", task.ID)
	if statusOf(rev, retest).Status != revFailed {
		t.Fatalf("outcome: %+v", rev.Tasks)
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("the retest was not cancelled")
	}
	if st := f.s.taskEgressPolicy(task.ID); st.Status != revFailed {
		t.Fatalf("the task hides its retest: %+v", st)
	}
	if st := task.lifecycleSnapshot(); st.Paused {
		t.Error("the task was paused for a retest")
	}
	f.set(func(r *egressRunner) { r.putErr, r.killErr = nil, nil })
}

// The change of a route does not wait for a browser that is starting, and the
// browser then started on the old route is discarded.
func TestBrowserStopIsBounded(t *testing.T) {
	b := &sharedBrowser{}
	b.launchMu.Lock()
	before := b.epoch.Load()
	start := time.Now()
	b.StopWithin(50 * time.Millisecond)
	if time.Since(start) > 2*time.Second || b.epoch.Load() == before {
		t.Fatal("StopWithin waited, or left the launch in force")
	}
	b.launchMu.Unlock()
}
