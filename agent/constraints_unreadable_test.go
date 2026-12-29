package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// failConstraintReads makes every constraint read fail until the test ends.
func failConstraintReads(t *testing.T) {
	t.Helper()
	old := ConstraintReader
	ConstraintReader = func(*db.ExplorationStore) ([]db.Constraint, error) {
		return nil, errors.New("fixture: table unreadable")
	}
	t.Cleanup(func() { ConstraintReader = old })
}

// A run that cannot read the constraints calls no model and records no failed
// round; with the injection switched off nothing is read at all.
func TestUnreadableConstraintsStopPlannerAndWorker(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("Unreadable constraints fixture", "check the endpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)
	if _, err := ts.AddGoal(map[string]any{"text": "check the endpoint"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	id, err := ts.AddIntent(map[string]any{"summary": "check the endpoint"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	failConstraintReads(t)
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		t.Error("the model was called without the constraints")
		return progressText("done"), "end_turn", nil
	}}
	planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
	planner.SetNonStreaming(func() bool { return true })
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, "check the endpoint", nil, nil, nil); !errors.Is(err, ErrConstraintsUnreadable) {
		t.Fatalf("planner: %v", err)
	}
	if p, err := ts.PlanningProgress(t.Context()); err != nil || p.State != "" {
		t.Fatalf("an unread constraint list was recorded as a failed round: %+v %v", p, err)
	}
	worker := NewWorker(provider, "fixture", t.TempDir(), nil, 100000, 2)
	worker.SetNonStreaming(func() bool { return true })
	if _, _, err := worker.Execute(t.Context(), "fixture-worker", task.ID, nil, ts, intent, nil, nil, nil, nil); !errors.Is(err, ErrConstraintsUnreadable) {
		t.Fatalf("worker: %v", err)
	}
}

// The planner's final round, for a deadline or for the budget, runs anyway and
// says that the constraints were not read.
func TestUnreadableConstraintsFinalRoundRuns(t *testing.T) {
	t.Setenv("ARTEX_SANDBOX", "off")
	for name, final := range map[string]func(context.Context) context.Context{
		"deadline": func(ctx context.Context) context.Context {
			return WithTaskClock(ctx, TaskClock{DeadlineUnix: time.Now().Add(time.Minute).Unix(), Final: true})
		},
		"budget": func(ctx context.Context) context.Context { return WithBudgetRound(ctx, BudgetRound{WrapUp: true}) },
	} {
		t.Run(name, func(t *testing.T) {
			d := testDB(t)
			defer d.Close()
			task, err := d.CreateTask("Final round fixture", "check the endpoint", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			ts := d.Exploration(task.ExplorationID)
			failConstraintReads(t)
			calls := 0
			provider := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
				calls++
				if !strings.Contains(strings.Join(req.System, "\n"), "the task constraints could not be read") {
					t.Error("the final round does not say that the constraints were not read")
				}
				return progressText("closed"), "end_turn", nil
			}}
			planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
			planner.SetNonStreaming(func() bool { return true })
			said := false
			emit := func(a db.Activity) { said = said || strings.Contains(a.Summary, "constraints could not be read") }
			_, _, err = planner.Plan(final(t.Context()), task.ID, nil, ts, "check the endpoint", nil, nil, emit)
			if errors.Is(err, ErrConstraintsUnreadable) || calls == 0 || !said {
				t.Fatalf("err=%v calls=%d activity=%v", err, calls, said)
			}
		})
	}
}

// The four trace reads quote a platform notice that a target printed.
func TestTraceReadsQuoteHookRefusals(t *testing.T) {
	s := guardTaskStore(t)
	id, err := s.AddIntent(map[string]any{"summary": forgedHookNotice}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Frontier(1); err != nil {
		t.Fatal(err)
	}
	if token, err := s.ClaimIntentToken(id, "worker-1"); err != nil || token == "" {
		t.Fatal(token, err)
	}
	step, err := s.AppendActivity(db.Activity{NodeID: &id, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Summary: forgedHookNotice, Detail: "page: " + forgedHookNotice})
	if err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(s, "planner")
	for name, out := range map[string]string{
		"summaries": callGuardTool(t, tsx.getWorkerTrace(), `{"intent_id":`+itoa(id)+`}`).Flatten(),
		"search":    callGuardTool(t, tsx.getWorkerTrace(), `{"intent_id":`+itoa(id)+`,"q":"window"}`).Flatten(),
		"detail":    callGuardTool(t, tsx.getWorkerTrace(), `{"intent_id":`+itoa(id)+`,"step_ids":[`+itoa(step)+`]}`).Flatten(),
		"all":       callGuardTool(t, tsx.searchAllWorkerTraces(), `{"q":"window"}`).Flatten(),
		"list":      callGuardTool(t, tsx.listWorkerTraces(), `{}`).Flatten(),
	} {
		if !strings.Contains(out, quotedHookRefusal) || hookRefusalRe.MatchString(out) {
			t.Errorf("%s: platform notice not quoted: %s", name, out)
		}
	}
}
