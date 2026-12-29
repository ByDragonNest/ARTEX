package server

import (
	"context"
	"fmt"
	"log"
	"slices"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// Hierarchical run budgets (agent/budget.go), off unless an ARTEX_*_BUDGET_* env
// var is set. Every helper here is a no-op when budgetFor returns nil.

// budgetFor returns the task's budget ledger, created on first use from the env;
// nil when no budget is configured (passthrough).
func (e *Engine) budgetFor(taskID string) (*agent.BudgetLedger, error) {
	if v, ok := e.budgets.Load(taskID); ok {
		return v.(*agent.BudgetLedger), nil
	}
	created := agent.NewBudgetLedger(agent.BudgetsFromEnv())
	if err := e.seedBudget(taskID, created); err != nil {
		// Leave the cache empty so a later successful read can restore the total.
		log.Printf("[budget] task %s: %v", taskID, err)
		return nil, err
	}
	v, _ := e.budgets.LoadOrStore(taskID, created)
	return v.(*agent.BudgetLedger), nil
}

// seedBudget rebuilds spent tokens and turns from llm_usage for every new
// ledger. budgetFor calls it on first use, and again after resetSettledRun or
// StopTask deletes the ledger in this same process. The in-memory sink runs
// before the row is inserted, so a call that happens after this seed is
// counted once. A nil ledger means no budget is configured and nothing is read.
// The restore does not rebuild per-worker averages, so the next worker estimate
// starts from the defaults until a worker finishes against this ledger.
func (e *Engine) seedBudget(taskID string, ledger *agent.BudgetLedger) error {
	if ledger == nil || e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return nil
	}
	tokens, turns, maxCall, err := e.m.pg.TaskLLMSpend(taskID)
	if err != nil {
		return fmt.Errorf("cannot restore spend from llm_usage: %w", err)
	}
	if tokens == 0 && turns == 0 {
		return nil
	}
	ledger.RestoreSpend(agent.Spend{Tokens: tokens, Turns: turns})
	ledger.RestoreMaxCall(maxCall)
	log.Printf("[budget] task %s restored %d tokens / %d turns from llm_usage", taskID, tokens, turns)
	return nil
}

// budgetStop is the enforcement point of a planner round: it logs the remaining
// budget and, once no planner+worker cycle can be afforded any more, starts the
// forced wrap-up (exactly once: the settle sequence with the budget words) and
// returns the ledger used for the decision and whether the round must stop.
func (e *Engine) budgetStop(ctx context.Context, t *Task) (*agent.BudgetLedger, bool) {
	l, err := e.budgetFor(t.ID)
	if err != nil {
		return nil, true // unknown spend blocks this round without settling the task
	}
	if l == nil {
		return nil, false
	}
	st := l.State()
	log.Printf("[budget] task %s planner round: %s", t.ID, st.Line())
	if st.Plan {
		return l, false
	}
	if l.BeginWrapup() {
		log.Printf("[budget] task %s cannot afford another planner+worker cycle (planner estimate %d tokens / %d turns, worker estimate %d tokens / %d turns), forced wrap-up",
			t.ID, st.PlannerEstimate.Tokens, st.PlannerEstimate.Turns, st.Estimate.Tokens, st.Estimate.Turns)
		e.settleTask(ctx, t, true)
	}
	return l, true
}

// budgetRoundCtx attaches a planner round's budget (the one-line remaining
// budget, the wrap-up flag, and its per-round meter) and meters the round's
// own calls into both the round meter and the task ledger.
func budgetRoundCtx(ctx context.Context, l *agent.BudgetLedger, wrapup bool) context.Context {
	if l == nil {
		return ctx
	}
	m := l.StartPlannerRound(wrapup)
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), WrapUp: wrapup, Meter: m})
	return llmrec.WithUsageSink(ctx, m.Record)
}

// deadlineRoundCtx meters the final round of a timed-out task against the
// wrap-up quota, without the "budget exhausted" words of a budget wrap-up.
func deadlineRoundCtx(ctx context.Context, l *agent.BudgetLedger) context.Context {
	m := l.StartPlannerRound(true)
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), Meter: m})
	return llmrec.WithUsageSink(ctx, m.Record)
}

// budgetSettleDue reports that no worker can start and no planner round can
// run: the planner loop has to be woken to settle the task. Not while a round
// is open: it counts as an agent, and the loop checks again after it.
func (e *Engine) budgetSettleDue(taskID string) bool {
	l, err := e.budgetFor(taskID)
	if err != nil || l == nil {
		return false
	}
	st := l.State()
	return !st.Plan && !st.PlannerRunning
}

// settleUnrunnable closes a task with no open goal whose queued intent the
// budget cannot run: nothing else would ever end it. No model call. A running or
// paused intent (an operator's answer included) keeps the task open.
func (e *Engine) settleUnrunnable(t *Task) bool {
	l, err := e.budgetFor(t.ID)
	if err != nil || l == nil || !l.NoWorkerPossible() || e.IsPaused(t.ID) {
		return false
	}
	ready, err := t.Store.ReadyFrontier(1)
	if err != nil || len(ready) == 0 {
		return false
	}
	intents, err := t.Store.ListAllByKind(db.KindIntent, 200)
	if err != nil || slices.ContainsFunc(intents, func(n *db.Node) bool { return n.State == "running" || n.State == "paused" }) {
		return false
	}
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	mu := e.taskTimeoutMu(t.ID)
	mu.Lock()
	marked := e.markSettling(t.ID)
	mu.Unlock()
	if !marked {
		return false // a settle is already under way
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, "timeout", db.EndReasonBudget)
	if err != nil || !won {
		if err != nil {
			log.Printf("[budget] task %s failed to settle: %v", t.ID, err)
		}
		e.settling.Delete(t.ID)
		return false
	}
	e.cancelExec(t.ID, agent.AbortTaskEnded)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "Task run budget exhausted: the queued intent was not executed, task stopped (final state timeout). Raise ARTEX_TASK_BUDGET_TOKENS (or ARTEX_TASK_BUDGET_TURNS, whichever ran out) and restart the task"})
	return true
}

// budgetBlocksClaim reports whether a worker must not claim a new intent: the
// remaining task budget is below one worker's cost estimate, or the wrap-up started.
func (e *Engine) budgetBlocksClaim(taskID string) bool {
	l, err := e.budgetFor(taskID)
	return err != nil || (l != nil && !l.State().Dispatch)
}

// checkPlanBudget distinguishes an exhausted budget from a failed restore.
func (e *Engine) checkPlanBudget(taskID string) error {
	l, err := e.budgetFor(taskID)
	if err != nil {
		return err
	}
	if l != nil && !l.State().Plan {
		return fmt.Errorf("task %s run budget is exhausted", taskID)
	}
	return nil
}

// meterContext makes ctx meter its calls and clamp its turns on m.
func meterContext(ctx context.Context, m *agent.IntentMeter) context.Context {
	return llmrec.WithUsageSink(agent.WithIntentMeter(ctx, m), m.Record)
}

// budgetIntent opens the meter of one worker run: ctx meters its calls and
// clamps its turns; the returned meter feeds the tool hook. nil = no budget.
func budgetIntent(ctx context.Context, l *agent.BudgetLedger) (context.Context, *agent.IntentMeter) {
	if l == nil {
		return ctx, nil
	}
	m := l.StartIntent()
	return meterContext(ctx, m), m
}
