package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// A pause, a deletion and the end of the task all stop the summary call that a
// planner round started, even when the round itself is over.
func TestStoppingATaskStopsItsCompaction(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(*testing.T, *Engine, *Task)
		want error
	}{
		{"pause", func(t *testing.T, e *Engine, task *Task) { e.halt(task.ID, agent.AbortPausedByUser) }, agent.AbortPausedByUser},
		{"delete", func(t *testing.T, e *Engine, task *Task) { e.BeginDelete(task.ID) }, agent.AbortTaskDeleted},
		{"goals met", func(t *testing.T, e *Engine, task *Task) { e.cancelExec(task.ID, agent.AbortGoalMet) }, agent.AbortGoalMet},
		{"last goal waived", func(t *testing.T, e *Engine, task *Task) {
			goals, err := task.Store.ListByKind(db.KindGoal, 10)
			if err != nil || len(goals) != 1 {
				t.Fatalf("goals: %v %v", goals, err)
			}
			if err := task.Store.SetNodeState(goals[0].ID, "abandoned"); err != nil {
				t.Fatal(err)
			}
			task.Notify()
		}, agent.AbortTaskEnded},
		// Saving the model settings rebuilds the planner, and its compactor with it.
		{"time over, planner rebuilt", func(t *testing.T, e *Engine, task *Task) {
			fresh := agent.NewPlanner(ctxProvider{seen: func(context.Context) {}}, "fixture", t.TempDir(), nil, 100000, 2)
			fresh.SetNonStreaming(func() bool { return true })
			w, _ := fixtureWorker(t)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return fresh, w })
			e.settleTask(t.Context(), task, false)
		}, agent.AbortTaskEnded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, task, e := planningLoopFixture(t)
			foldableChain(t, task.Store, 30)
			planner := agent.NewPlanner(&planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("Waiting."), "end_turn", nil
			}}, "fixture", t.TempDir(), nil, 100000, 2)
			planner.SetNonStreaming(func() bool { return true })
			started, ended := make(chan struct{}, 4), make(chan error, 4)
			planner.SetCompactor(agent.NewCompactor(ctxProvider{seen: func(ctx context.Context) {
				started <- struct{}{}
				<-ctx.Done()
				ended <- context.Cause(ctx)
			}}, "fixture"))
			w, _ := fixtureWorker(t)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, w })

			e.Run(t.Context(), task)
			select {
			case <-started:
			case <-time.After(20 * time.Second):
				t.Fatal("no compaction started")
			}
			select {
			case err := <-ended:
				t.Fatalf("the compaction ended before the task stopped: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			tc.stop(t, e, task)
			select {
			case err := <-ended:
				if !errors.Is(err, tc.want) {
					t.Fatalf("cause = %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the summary call went on after the task stopped")
			}
		})
	}
}

// foldableChain adds settled nodes that have been cold long enough to be folded.
func foldableChain(t *testing.T, s *db.ExplorationStore, n int) {
	t.Helper()
	var prev int64
	var stamps []db.StampOp
	for i := range n {
		kind, state, rel := db.KindFact, "confirmed", db.RelDerivedFrom
		if i == 0 {
			kind, state = db.KindIntent, "done"
		}
		if i == 1 {
			rel = db.RelYields
		}
		id, err := s.AddNode(kind, map[string]any{"summary": "fixture"}, 0, state, "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		if prev != 0 {
			if err := s.Link(prev, rel, id); err != nil {
				t.Fatal(err)
			}
		}
		prev = id
		stamps = append(stamps, db.StampOp{ID: id, Set: true, Round: 1})
	}
	if err := s.ApplyStampOps(stamps); err != nil {
		t.Fatal(err)
	}
	for range 7 {
		if _, err := s.BumpRound(); err != nil {
			t.Fatal(err)
		}
	}
}
