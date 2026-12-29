package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

// unrunnableFixture is a task with no open goal, one open intent and too little
// budget left for a worker (1,000,000 cap, 800,000 spent, 115,000 calls).
func unrunnableFixture(t *testing.T) (*Manager, *Task, *Engine, *agent.BudgetLedger, int64) {
	t.Helper()
	reserveEnv(t, "1000000")
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state='met' WHERE exploration_id=$1 AND kind='goal'`, task.Store.ID()); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "queued probe"}, 1, "open", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	l := testBudgetLedger(t, e, task.ID)
	l.RestoreSpend(agent.Spend{Tokens: 800_000, Turns: 20})
	l.RestoreMaxCall(115_000)
	return m, task, e, l, intent
}

func intentState(t *testing.T, task *Task, id int64) string {
	t.Helper()
	n, err := task.Store.GetNode(id)
	if err != nil || n == nil {
		t.Fatal(n, err)
	}
	return n.State
}

// The blocked worker wakes the planner loop, which closes the task instead of
// leaving it running for ever, without a model call.
func TestGoallessUnaffordableIntentClosesTaskPG(t *testing.T) {
	m, task, e, _, intent := unrunnableFixture(t)
	w, workerCalls := fixtureWorker(t)
	p := agent.NewPlanner(workerCalls, "fixture", t.TempDir(), nil, 100000, 2)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	e.Run(t.Context(), task)
	waitPlanning(t, 8*time.Second, func() bool { return m.TaskStatus(task.ID) == "timeout" })
	e.StopTask(task.ID)
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored.EndReason != pgdb.EndReasonBudget {
		t.Fatalf("end_reason: %+v %v", stored, err)
	}
	if got := intentState(t, task, intent); got != "open" || workerCalls.calls.Load() != 0 {
		t.Fatalf("intent=%s model calls=%d", got, workerCalls.calls.Load())
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		if strings.Contains(a.Summary, "was not executed") {
			return
		}
	}
	t.Fatal("no activity says why the intent did not run")
}

func TestGoallessSettleKeepsWaitingTasks(t *testing.T) {
	m, task, e, l, _ := unrunnableFixture(t)
	other, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "other"}, 1, "paused", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"paused", "running"} {
		if err := task.Store.SetNodeState(other, state); err != nil {
			t.Fatal(err)
		}
		if e.settleUnrunnable(task) {
			t.Fatalf("closed with a %s intent", state)
		}
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state='paused', blocked_reason=$2 WHERE id=$1`, other, pgdb.IntentPausedOperatorHandoff); err != nil {
		t.Fatal(err)
	}
	if e.settleUnrunnable(task) {
		t.Fatal("closed while a question waits for the operator")
	}
	if err := task.Store.SetNodeState(other, "done"); err != nil {
		t.Fatal(err)
	}
	running := l.StartIntent()
	if e.settleUnrunnable(task) {
		t.Fatal("closed with a worker metered")
	}
	running.Finish()
	e.paused.Store(task.ID, true)
	if e.settleUnrunnable(task) || m.TaskStatus(task.ID) != "running" || e.isSettling(task.ID) {
		t.Fatal("closed a paused task")
	}
	e.paused.Delete(task.ID)
	execCtx := e.execContextFor(t.Context(), task.ID)
	if !e.settleUnrunnable(task) {
		t.Fatal("an unrunnable task stayed open")
	}
	if !errors.Is(context.Cause(execCtx), agent.AbortTaskEnded) {
		t.Fatalf("background work of the closed task goes on: cause %v", context.Cause(execCtx))
	}
}

// A claim the budget has no room for goes back to the frontier.
func TestWorkerStepReturnsUnaffordableClaim(t *testing.T) {
	_, task, e, _, intent := unrunnableFixture(t)
	w, calls := fixtureWorker(t)
	if e.runWorkerStep(t.Context(), task, "work#1", w) || calls.calls.Load() != 0 {
		t.Fatal("ran without room in the budget")
	}
	if got := intentState(t, task, intent); got != "open" {
		t.Fatalf("intent = %s, want open", got)
	}
}

// The meter opened at the claim is closed when the run returns at once.
func TestWorkerStepEarlyReturnClosesMeter(t *testing.T) {
	_, task, e, _, intent := unrunnableFixture(t)
	e.budgets.Delete(task.ID) // a fresh ledger with room for the worker
	l := testBudgetLedger(t, e, task.ID)
	l.RestoreMaxCall(50_000)
	e.paused.Store(task.ID, true) // no live exec context: runIntent returns before running
	w, _ := fixtureWorker(t)
	if !e.runWorkerStep(t.Context(), task, "work#1", w) || intentState(t, task, intent) != "open" {
		t.Fatal("the claim was not taken and returned")
	}
	if st := l.State(); st.Reserve != st.Margin {
		t.Fatalf("meter left open: %+v", st)
	}
}

// After a restart the largest call is read back with the spend.
func TestBudgetRestoresLargestCall(t *testing.T) {
	reserveEnv(t, "3000000")
	m, task, e := planningLoopFixture(t)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID) })
	for _, in := range []int{115_000, 2_000} {
		if err := m.pg.InsertLLMUsage(&pgdb.LLMUsage{TaskID: task.ID, Worker: "worker", InputTokens: in, Status: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	l := testBudgetLedger(t, e, task.ID)
	l.StartIntent()
	if got := l.State().Reserve.Tokens; got != 380_000 {
		t.Fatalf("reserve = %d, want 380000 (150000 + 2 x 115000)", got)
	}
}

// An open planner round must not make blocked workers wake the planner again.
func TestNoSettleWakeDuringPlannerRound(t *testing.T) {
	reserveEnv(t, "1000000")
	e := NewEngine(nil)
	l := testBudgetLedger(t, e, "5502")
	l.RestoreSpend(agent.Spend{Tokens: 800_000, Turns: 20})
	l.RestoreMaxCall(115_000)
	round := l.StartPlannerRound(false)
	if e.budgetSettleDue("5502") {
		t.Fatal("settle due while a round is open")
	}
	round.Finish()
	if !e.budgetSettleDue("5502") {
		t.Fatal("settle not due with no room and nobody running")
	}
}
