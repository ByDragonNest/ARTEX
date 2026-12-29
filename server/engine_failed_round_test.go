package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func quietPlanner(t *testing.T, e *Engine, p llm.Provider) {
	t.Helper()
	planner := agent.NewPlanner(p, "fixture", t.TempDir(), nil, 100000, 2)
	planner.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	w.SetConstraintInject(func() bool { return false })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, w })
}

// A failed round is still due in quiet mode, although the goals did not change,
// and its events reach the next one (D-55).
func TestFailedRoundStaysDueInQuietModePG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	// A running intent: quiet mode applies and there is nothing to claim.
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "in-flight probe"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	var failing atomic.Bool
	var seen atomic.Value
	model := &planningLoopProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		if failing.Load() {
			return llm.Message{}, "", errors.New("fixture: model unavailable")
		}
		raw, _ := json.Marshal(req.Messages)
		seen.Store(string(raw))
		return planningText("acknowledged"), "end_turn", nil
	}}
	quietPlanner(t, e, model)
	e.Run(t.Context(), task)
	task.NotifyHint("orchestrator", []string{"FIRST_EVENT"})
	waitPlanning(t, 5*time.Second, func() bool { _, ok := e.goalFP.Load(task.ID); return ok })

	// The same goals, and a round that fails.
	failing.Store(true)
	task.PlanQuietMode = false
	task.NotifyHint("orchestrator", []string{"LOST_EVENT"})
	// With work in flight a failure records no recovery wait: the forgotten
	// goals are what keeps the round due.
	waitPlanning(t, 10*time.Second, func() bool {
		_, ok := e.goalFP.Load(task.ID)
		return !ok && model.calls.Load() >= 2
	})
	calls := model.calls.Load()
	time.Sleep(500 * time.Millisecond)
	if model.calls.Load() != calls {
		t.Fatal("the failed round woke itself")
	}

	failing.Store(false)
	task.PlanQuietMode = true
	task.NotifyHint("orchestrator", []string{"NEXT_EVENT"})
	waitPlanning(t, 10*time.Second, func() bool {
		s, _ := seen.Load().(string)
		return strings.Contains(s, "NEXT_EVENT") && strings.Contains(s, "LOST_EVENT")
	})
	e.StopTask(task.ID)
}

// A model that keeps failing on unchanged data is called MaxPlanningFailures+1
// times in all, however often the loop is woken.
func TestFailedRoundsKeepTheRecoveryBoundPG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	model := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("fixture: model unavailable")
	}}
	quietPlanner(t, e, model)
	progress := func() pgdb.PlanningProgress {
		p, err := task.Store.PlanningProgress(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	e.Run(t.Context(), task) // no intent: the first round starts at once
	for round := 1; round <= pgdb.MaxPlanningFailures+1; round++ {
		waitPlanning(t, 10*time.Second, func() bool { return progress().Failures == round })
		calls := model.calls.Load()
		task.NotifyHint("orchestrator", []string{"EARLY"})
		time.Sleep(300 * time.Millisecond)
		if model.calls.Load() != calls {
			t.Fatalf("round %d: a wake-up inside the recovery wait called the model", round)
		}
		if round <= pgdb.MaxPlanningFailures {
			// The wait is over.
			if _, err := e.m.pg.Exec(`UPDATE planner_progress SET next_check_at=now() WHERE exploration_id=$1`, task.ExpID); err != nil {
				t.Fatal(err)
			}
			task.Notify()
		}
	}
	if p := progress(); p.State != "needs_attention" || p.Failures != pgdb.MaxPlanningFailures+1 {
		t.Fatalf("progress %+v", p)
	}
	e.StopTask(task.ID)
}

// blockedModel holds its first call until the round is cancelled.
type blockedModel struct {
	planningLoopProvider
	started atomic.Bool
}

func (m *blockedModel) Complete(ctx context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if !m.started.Swap(true) {
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	return m.planningLoopProvider.Complete(ctx, r)
}

func (m *blockedModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

// Pausing is not a failure and does not restart anything; the resumed task gets
// the events of the cancelled round.
func TestPausedRoundIsNotAFailurePG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "in-flight probe"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	var seen atomic.Value
	model := &blockedModel{}
	model.response = func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		raw, _ := json.Marshal(req.Messages)
		seen.Store(string(raw))
		return planningText("acknowledged"), "end_turn", nil
	}
	quietPlanner(t, e, model)
	e.Run(t.Context(), task)
	task.NotifyHint("orchestrator", []string{"PAUSED_EVENT"})
	waitPlanning(t, 5*time.Second, model.started.Load)
	e.Pause(task.ID, agent.AbortPausedRaceGuard)
	time.Sleep(500 * time.Millisecond)
	if model.calls.Load() != 0 {
		t.Fatal("a paused task planned again")
	}
	if p, err := task.Store.PlanningProgress(t.Context()); err != nil || p.Failures != 0 {
		t.Fatalf("the pause counted as a failure: %+v %v", p, err)
	}
	e.Resume(task)
	waitPlanning(t, 10*time.Second, func() bool { s, _ := seen.Load().(string); return strings.Contains(s, "PAUSED_EVENT") })
	e.StopTask(task.ID)
}
