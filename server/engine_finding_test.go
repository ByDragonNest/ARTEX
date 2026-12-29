package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// The limit of finding rounds, on a fake clock.
func TestFindingWakeLimits(t *testing.T) {
	const every = 5 * time.Minute
	yes := func() (bool, error) { return true, nil }
	start := time.Unix(1_000_000, 0)
	var w findingWake
	rounds := 0
	for i := range 21 { // 20 findings in 10 minutes, then the held timer
		run, wait, err := w.decide(start.Add(time.Duration(i)*30*time.Second), "1,2", every, yes)
		if err != nil || (run && wait != 0) {
			t.Fatalf("run=%v wait=%v err=%v", run, wait, err)
		}
		if run {
			rounds++
		} else if i < 20 && wait <= 0 && rounds < findingWakeLimit {
			t.Fatalf("finding %d inside the interval was not held", i)
		}
	}
	if rounds != 3 {
		t.Fatalf("rounds = %d, want 3", rounds)
	}
	if run, wait, _ := w.decide(start.Add(time.Hour), "1,2", every, yes); run || wait != 0 {
		t.Fatalf("fourth round without a closed goal: run=%v wait=%v", run, wait)
	}
	if run, _, _ := w.decide(start.Add(2*time.Hour), "2", every, yes); !run {
		t.Fatal("a closed goal must reset the count")
	}
	var fresh findingWake
	for _, c := range []struct {
		fp     string
		proven func() (bool, error)
	}{
		{"1", func() (bool, error) { return false, nil }},
		{"", yes}, // no open goal
	} {
		if run, wait, _ := fresh.decide(start, c.fp, every, c.proven); run || wait != 0 || fresh.count != 0 {
			t.Fatalf("goals %q: run=%v wait=%v count=%d", c.fp, run, wait, fresh.count)
		}
	}

	// An unreadable proof is kept and asked again each minute, five times,
	// without counting a round; then it is dropped.
	asked := 0
	down := func() (bool, error) { asked++; return false, errors.New("db down") }
	var broken findingWake
	for i := range findingProofAttempts {
		now := start.Add(time.Duration(i) * findingProofRetry)
		run, wait, err := broken.decide(now, "1", every, down)
		last := i == findingProofAttempts-1
		if run || err == nil || (wait == findingProofRetry) == last || broken.count != 0 {
			t.Fatalf("attempt %d: run=%v wait=%v err=%v", i+1, run, wait, err)
		}
		if !last {
			if _, wait, _ := broken.decide(now.Add(time.Second), "1", every, down); wait != findingProofRetry-time.Second || asked != i+1 {
				t.Fatalf("attempt %d: asked again before the delay (wait=%v asked=%d)", i+1, wait, asked)
			}
		}
	}
}

// Only a finding that can close an open goal escapes quiet mode; an OOB
// callback still does, and a triaged finding does not.
func TestQuietRoundFindingGate(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	rec := provenFindingFixture(t, e.m, task, "gate")
	verdict, verdictErr := true, error(nil)
	e.proofCheck = func(context.Context, string, []string) (bool, error) { return verdict, verdictErr }
	quiet := func(w *findingWake) (bool, time.Duration) {
		t.Helper()
		return e.quietRound(t.Context(), task, w)
	}

	var w findingWake
	task.NotifyDone(7)
	task.NotifyFinding(7, rec.NodeID, "f")
	if skip, wait := quiet(&w); skip || wait != 0 || len(task.drainTriggers()) != 2 {
		t.Fatalf("proven finding: skip=%v wait=%v", skip, wait)
	}
	// Inside the interval: held, the rest dropped.
	task.NotifyDone(8)
	task.NotifyFinding(8, rec.NodeID, "g")
	if skip, wait := quiet(&w); !skip || wait <= 0 || len(task.drainTriggers()) != 1 {
		t.Fatalf("inside the interval: skip=%v wait=%v", skip, wait)
	}
	verdict = false
	var unproven findingWake
	task.NotifyFinding(7, rec.NodeID, "f")
	if skip, wait := quiet(&unproven); !skip || wait != 0 || len(task.drainTriggers()) != 0 {
		t.Fatalf("unproven: skip=%v wait=%v", skip, wait)
	}
	verdict, verdictErr = true, errors.New("db down")
	var broken findingWake
	task.NotifyFinding(7, rec.NodeID, "f")
	if skip, wait := quiet(&broken); !skip || wait != findingProofRetry || len(task.drainTriggers()) != 1 {
		t.Fatalf("proof unreadable: skip=%v wait=%v, want the finding kept", skip, wait)
	}
	var fresh findingWake
	task.NotifyFinding(7, rec.NodeID, "f")
	task.NotifyOOB(7, "callback")
	if skip, _ := quiet(&fresh); skip || len(task.drainTriggers()) != 2 {
		t.Fatal("an OOB callback must never be dropped")
	}
	verdict, verdictErr = true, nil
	if _, err := e.m.pg.Exec(`UPDATE exploration_nodes SET payload = payload || '{"status":"false_positive"}' WHERE id=$1`, rec.NodeID); err != nil {
		t.Fatal(err)
	}
	task.NotifyFinding(7, rec.NodeID, "f")
	if skip, _ := quiet(&fresh); !skip {
		t.Fatal("a false positive woke the planner")
	}
}

// The real planner loop: one round for a proven finding while work is in
// flight, and one more when the interval of a second one ends.
func TestPlannerLoopWakesOnProvenFindingPG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	task.PlanQuietMode = true
	e.findingEvery = 2 * time.Second
	e.proofCheck = func(context.Context, string, []string) (bool, error) { return true, nil }
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "in-flight probe"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	rec := provenFindingFixture(t, e.m, task, "loop")
	fp, err := task.Store.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	e.goalFP.Store(task.ID, fp)
	provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningText("acknowledged"), "end_turn", nil
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	e.Run(t.Context(), task)

	task.NotifyFinding(0, rec.NodeID, "first")
	waitPlanning(t, 5*time.Second, func() bool { return provider.calls.Load() > 0 })
	time.Sleep(200 * time.Millisecond)
	first := provider.calls.Load()
	task.NotifyFinding(0, rec.NodeID, "second")
	time.Sleep(200 * time.Millisecond)
	if got := provider.calls.Load(); got != first {
		t.Fatalf("a finding inside the interval planned at once: %d calls", got)
	}
	waitPlanning(t, 8*time.Second, func() bool { return provider.calls.Load() > first })
	e.StopTask(task.ID)
}
