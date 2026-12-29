package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// A worker whose model ignores the wrap-up is cut: its intent ends exhausted
// with no rerun, what it wrote back stays, and the task settles as timeout.
func TestDisobedientWorkerIsCutAndTheTaskSettles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spend int
		calls int32
		text  string
	}{
		{"refused turns", 565_000, 5, "kept calling tools"},
		{"hard ceiling", 640_000, 1, agent.ErrTaskBudgetExhausted.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reserveEnv(t, "600000")
			m, task, e := planningLoopFixture(t)
			ledger := testBudgetLedger(t, e, task.ID)
			planner := &planningLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				if call == 1 {
					return planningTool("add_intent", map[string]any{"summary": "Compare supplied fixture A=2 and B=3, record difference without external access"}), "tool_use", nil
				}
				return planningText("Nothing more to do."), "end_turn", nil
			}}
			p := agent.NewPlanner(planner, "fixture", t.TempDir(), nil, 100000, 4)
			p.SetNonStreaming(func() bool { return true })
			model := &planningLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
				switch call {
				case 1:
					ledger.Record(llm.Usage{InputTokens: tc.spend})
				case 2: // one write-back between the refusals: it must be saved
					return planningTool("record_fact", map[string]any{"summary": "Saved past the budget", "evidence": "fixture A=2, fixture B=3", "checkpoint": "recorded"}), "tool_use", nil
				}
				return planningTool("Bash", map[string]any{"command": "echo must-not-run"}), "tool_use", nil
			}}
			w := agent.NewWorker(model, "fixture-worker", t.TempDir(), nil, 100000, 100)
			w.SetNonStreaming(func() bool { return true })
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
			e.Run(t.Context(), task)
			waitPlanning(t, 20*time.Second, func() bool { return m.TaskStatus(task.ID) == "timeout" })
			if got := model.calls.Load(); got != tc.calls {
				t.Fatalf("model calls = %d, want %d", got, tc.calls)
			}
			intents, err := task.Store.ListAllByKind(pgdb.KindIntent, 10)
			if err != nil || len(intents) != 1 || intents[0].State != "exhausted" {
				t.Fatalf("intents=%+v err=%v", intents, err)
			}
			var facts int
			if err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary'='Saved past the budget'`, task.Store.ID()).Scan(&facts); err != nil {
				t.Fatal(err)
			}
			if want := min(int(tc.calls)-1, 1); facts != want {
				t.Fatalf("facts=%d want %d", facts, want)
			}
			acts, _, err := task.Store.ActivityList(nil, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			said := false
			for _, a := range acts {
				said = said || strings.Contains(a.Summary, "cut short by the budget") && strings.Contains(a.Summary, tc.text)
				if strings.Contains(a.Detail, "must-not-run\n") {
					t.Fatal("a refused command ran")
				}
			}
			if !said {
				t.Fatal("no activity says the worker was cut short")
			}
		})
	}
}

// With every goal closed, a task with an intent the budget cut short is not
// reported done, whether the task or only the intent has a cap, and neither is
// it after a resume with a larger cap. Re-running the intent finishes it.
func TestGoallessTaskAfterACutIsNotDone(t *testing.T) {
	reserveEnv(t, "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "10000")
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state='met' WHERE exploration_id=$1 AND kind='goal'`, task.Store.ID()); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "injected"}, 1, "open", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	var obey atomic.Bool
	model := &planningLoopProvider{}
	model.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if obey.Load() {
			return planningText("Finished."), "end_turn", nil
		}
		return planningTool("Bash", map[string]any{"command": "echo must-not-run"}), "tool_use", nil
	}
	w := agent.NewWorker(llmrec.Wrap(meteredFixture{model, 10_000}, m.pg, "fixture", "", "", "", func() bool { return false }), "fixture-worker", t.TempDir(), nil, 100000, 100)
	w.SetNonStreaming(func() bool { return true })
	p := agent.NewPlanner(model, "fixture", t.TempDir(), nil, 100000, 2)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	e.Run(t.Context(), task)
	ended := func() bool { return isTerminalStatus(m.TaskStatus(task.ID)) }
	waitPlanning(t, 20*time.Second, ended)
	if got := m.TaskStatus(task.ID); got != "timeout" || intentState(t, task, intent) != "exhausted" {
		t.Fatalf("status=%s intent=%s, want timeout and exhausted", got, intentState(t, task, intent))
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored.EndReason != pgdb.EndReasonBudget {
		t.Fatalf("end reason: %+v %v", stored, err)
	}

	// Resumed without re-running the intent: still not done, and no model call.
	calls := model.calls.Load()
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	task.Notify()
	waitPlanning(t, 20*time.Second, ended)
	if got := m.TaskStatus(task.ID); got != "timeout" || model.calls.Load() != calls {
		t.Fatalf("after a resume: status=%s calls=%d->%d", got, calls, model.calls.Load())
	}

	obey.Store(true)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if ok, err := task.Store.ReopenIntent(intent); err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	task.Notify()
	waitPlanning(t, 20*time.Second, ended)
	if got := m.TaskStatus(task.ID); got != "done" {
		t.Fatalf("after the rerun: status=%s intent=%s, want done", got, intentState(t, task, intent))
	}
}

// meteredFixture answers with a spend per call; llmrec.Wrap meters it.
type meteredFixture struct {
	*planningLoopProvider
	tokens int
}

func (p meteredFixture) Complete(ctx context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, s, _, err := p.planningLoopProvider.Complete(ctx, r)
	return m, s, llm.Usage{InputTokens: p.tokens}, err
}

// The cut is stored on the intent, with whether a goal was open then. Only one
// left with no open goal keeps the task from ending done; an ordinary exhausted
// intent and a rerun one do not, and a rolled-back rerun keeps what it had.
func TestCutIntentIsStoredAndRerunnable(t *testing.T) {
	_, task, _ := planningLoopFixture(t)
	cutOne := func() *pgdb.Node {
		t.Helper()
		id, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "x"}, 1, "open", "human", nil)
		if err != nil {
			t.Fatal(err)
		}
		token, err := task.Store.ClaimIntentToken(id, "work#1")
		if err != nil || token == "" {
			t.Fatalf("claim: %q %v", token, err)
		}
		if err := task.Store.SettleIntentCut(id, token); err != nil {
			t.Fatal(err)
		}
		n, err := task.Store.GetNode(id)
		if err != nil || !n.CutByBudget() || !taskNodeDTO(n).CutByBudget {
			t.Fatalf("node=%+v err=%v", n, err)
		}
		return n
	}
	has := func(want bool, when string) {
		t.Helper()
		if got, err := task.Store.HasCutIntent(); err != nil || got != want {
			t.Fatalf("%s: cut=%v err=%v", when, got, err)
		}
	}
	goals, err := task.Store.ListAllByKind(pgdb.KindGoal, 1)
	if err != nil || len(goals) != 1 {
		t.Fatal(goals, err)
	}
	early := cutOne()
	if err := task.Store.SetNodeState(goals[0].ID, "met"); err != nil {
		t.Fatal(err)
	}
	has(false, "cut before the goal closed")
	late := cutOne()
	has(true, "cut with no goal open")
	if err := task.Store.SetNodeState(goals[0].ID, "met"); err != nil {
		t.Fatal(err)
	}
	has(true, "closed goal written again")

	if n, err := task.Store.ReopenBlockedIntents(); err != nil || n != 2 {
		t.Fatalf("batch rerun reopened %d, err=%v", n, err)
	}
	has(false, "rerun")
	if err := restoreRerunIntent(task, early); err != nil {
		t.Fatal(err)
	}
	has(false, "rolled-back rerun of the early cut")
	if err := restoreRerunIntent(task, late); err != nil {
		t.Fatal(err)
	}
	has(true, "rolled-back rerun of the late cut")
	if err := task.Store.SetIntentState(late.ID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	has(false, "ordinary turn cap")
}

// Past the ceiling an operator message is refused before the claim: the intent
// keeps its pause and the message is not shown as sent.
func TestOperatorMessageRefusedPastTheCeiling(t *testing.T) {
	m, task, e, l, _ := unrunnableFixture(t)
	w, calls := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, w })
	paused, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "waiting"}, 1, "paused", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(llm.Usage{InputTokens: 10_000_000})
	if err := e.runDetachedIntent(t.Context(), task, paused, "r1", "go on", "go on"); !errors.Is(err, errTaskBudgetSpent) {
		t.Fatalf("err = %v", err)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"message":"go on","request_id":"r1"}`))
	r.SetPathValue("id", task.ID)
	r.SetPathValue("iid", strconv.FormatInt(paused, 10))
	rec := httptest.NewRecorder()
	(&Server{ctx: t.Context(), m: m, engine: e}).sendWorkerMessage(rec, r)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "ARTEX_TASK_BUDGET_TOKENS") {
		t.Fatalf("answer = %d %s", rec.Code, rec.Body)
	}
	if got := intentState(t, task, paused); got != "paused" || calls.calls.Load() != 0 {
		t.Fatalf("intent=%s calls=%d", got, calls.calls.Load())
	}
}

func TestBudgetStopIsNotRetried(t *testing.T) {
	for _, err := range []error{agent.ErrTaskBudgetExhausted, agent.ErrWorkerBudgetIgnored} {
		if retryableWorkerModelError(harness.ReasonModelError, err) {
			t.Fatalf("%v would be rerun", err)
		}
	}
	if !retryableWorkerModelError(harness.ReasonModelError, errors.New("stream broke")) {
		t.Fatal("a provider failure must still be rerun")
	}
}
