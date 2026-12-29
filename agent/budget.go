package agent

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Hierarchical run budgets (off by default). Levels: task -> intent (one worker
// run) -> planner round (counted inside the task). A child's effective budget is
// min(its own budget, the parent's remaining above the reserve). The reserve is the
// wrap-up margin, widened while agents run (see reserve). When the
// task can no longer afford a worker, dispatch stops and the run settles through
// one forced wrap-up planner round (same pattern as the task-timeout endgame).
// Wall-clock stays in taskclock/endgame. Counting matches the llm_usage ledger:
// one turn per metered call (one row), tokens = input + output; norma's Usage
// already folds the cache buckets into InputTokens, so they are not added again.

// Unlimited is the cap of a dimension with no budget (env value 0 or unset).
const Unlimited int64 = math.MaxInt64

const (
	BudgetMarginPercent          = 5      // wrap-up reserve = max(5% of the task budget, floor)
	BudgetMarginMinTokens        = 20_000 // token floor of the reserve
	BudgetMarginMinTurns         = 2      // turn floor of the reserve
	BudgetReserveMaxPercent      = 25     // ceiling of the widened reserve (never below the margin)
	DefaultWorkerEstimateTokens  = 50_000 // one worker run, until a worker of this task finished
	DefaultWorkerEstimateTurns   = 10
	DefaultPlannerEstimateTokens = 10_000 // one planner round, until a normal planner round finishes
	DefaultPlannerEstimateTurns  = 2
	BudgetWrapupMaxTurns         = 4 // upper bound on turns in a forced budget wrap-up planner round
	WorkerMaxRefusedTurns        = 3 // model turns in a row a worker may spend only on refused tools
)

// ErrTaskBudgetExhausted is returned by a planner or worker provider instead of
// sending a request: the task's lifetime spend has exceeded its configured
// budget plus wrap-up reserve.
var ErrTaskBudgetExhausted = errors.New("task run budget exhausted")

// ErrWorkerBudgetIgnored is returned to a worker whose model kept going after
// its budget ran out, instead of writing back and stopping.
var ErrWorkerBudgetIgnored = errors.New("worker stopped: its model kept calling tools after the run budget was used up")

// IsBudgetStop reports whether a run was ended by its budget, before the request
// reached the provider. Such a run must not be retried.
func IsBudgetStop(err error) bool {
	return errors.Is(err, ErrTaskBudgetExhausted) || errors.Is(err, ErrWorkerBudgetIgnored)
}

// Budget caps tokens and turns; a dimension equal to Unlimited has no cap.
type Budget struct{ Tokens, Turns int64 }

// Spend is what a level has consumed.
type Spend struct{ Tokens, Turns int64 }

// NewBudget builds a budget from configured values: <=0 means Unlimited.
func NewBudget(tokens, turns int64) Budget { return Budget{budgetCap(tokens), budgetCap(turns)} }

func budgetCap(n int64) int64 {
	if n <= 0 {
		return Unlimited
	}
	return n
}

// EffectiveBudget is the hierarchical calculator: per dimension, a child never
// gets more than its parent has left.
func EffectiveBudget(own, parentRemaining Budget) Budget {
	return Budget{min(own.Tokens, parentRemaining.Tokens), min(own.Turns, parentRemaining.Turns)}
}

// Remaining is the budget left after s (never negative; Unlimited stays Unlimited).
func (b Budget) Remaining(s Spend) Budget {
	return Budget{left(b.Tokens, s.Tokens), left(b.Turns, s.Turns)}
}

func left(capacity, spent int64) int64 {
	if capacity == Unlimited {
		return Unlimited
	}
	return max(capacity-spent, 0)
}

// WrapupMargin is the quota of the forced wrap-up (0 when unlimited). It also
// sets the hard ceiling, so it never depends on what is running.
func WrapupMargin(task Budget) Budget {
	m := func(capacity, floor int64) int64 {
		if capacity == Unlimited {
			return 0
		}
		return max(capacity*BudgetMarginPercent/100, floor)
	}
	return Budget{m(task.Tokens, BudgetMarginMinTokens), m(task.Turns, BudgetMarginMinTurns)}
}

func addUsage(s Spend, u llm.Usage) Spend {
	return Spend{s.Tokens + int64(u.InputTokens+u.OutputTokens), s.Turns + 1}
}

// CheckBudgetEnv rejects a budget variable that BudgetsFromEnv would silently
// read as "no limit": anything but empty or a whole number without separators.
func CheckBudgetEnv() error {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		if _, err := strconv.ParseUint(v, 10, 63); err != nil {
			return fmt.Errorf("%s=%s is not valid: use a whole number without separators, for example 3000000; empty or 0 means no limit", k, v)
		}
	}
	return nil
}

// BudgetsFromEnv reads ARTEX_TASK_BUDGET_{TOKENS,TURNS} and
// ARTEX_INTENT_BUDGET_{TOKENS,TURNS}. Unset or 0 = Unlimited; CheckBudgetEnv
// stops the start on an invalid value.
func BudgetsFromEnv() (task, intent Budget) {
	env := func(k string) int64 {
		n, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv(k)), 10, 64)
		return n
	}
	return NewBudget(env("ARTEX_TASK_BUDGET_TOKENS"), env("ARTEX_TASK_BUDGET_TURNS")),
		NewBudget(env("ARTEX_INTENT_BUDGET_TOKENS"), env("ARTEX_INTENT_BUDGET_TURNS"))
}

// BudgetLedger meters one task. The total is restored from llm_usage when the
// ledger is created, including after a restart. Per-worker averages are not.
type BudgetLedger struct {
	task, intent Budget
	mu           sync.Mutex
	spent        Spend // planner rounds + worker runs
	workerRuns   int64
	workerSpent  Spend
	plannerRuns  int64
	plannerSpent Spend
	wrapup       bool  // the forced wrap-up has started
	intents      int   // open, unfinished worker meters
	planners     int   // open, unfinished normal planner rounds
	maxCall      int64 // largest tokens of one metered call
}

// reserve is what normal work leaves unspent while agents run: a call is only
// counted when it returns, so it is the wrap-up margin plus two of the largest
// calls per agent (in turns a call is one), up to 25% of the budget and never
// below the margin. Callers hold l.mu.
func (l *BudgetLedger) reserve(agents int) Budget {
	m := WrapupMargin(l.task)
	r := func(capacity, margin, call int64) int64 {
		if capacity == Unlimited {
			return 0
		}
		return max(margin, min(margin+2*int64(agents)*call, capacity/100*BudgetReserveMaxPercent+capacity%100*BudgetReserveMaxPercent/100))
	}
	return Budget{r(l.task.Tokens, m.Tokens, l.maxCall), r(l.task.Turns, m.Turns, 1)}
}

// add meters one call into the task. Callers hold l.mu.
func (l *BudgetLedger) add(u llm.Usage) {
	l.spent = addUsage(l.spent, u)
	l.maxCall = max(l.maxCall, int64(u.InputTokens+u.OutputTokens))
}

// RestoreMaxCall restores the largest call recorded before this ledger existed.
func (l *BudgetLedger) RestoreMaxCall(tokens int64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxCall = max(l.maxCall, tokens)
}

// NewBudgetLedger returns nil when no budget is set: callers then change nothing.
func NewBudgetLedger(task, intent Budget) *BudgetLedger {
	if task == NewBudget(0, 0) && intent == NewBudget(0, 0) {
		return nil
	}
	return &BudgetLedger{task: task, intent: intent}
}

// RestoreSpend adds usage that was already recorded before this ledger existed.
// It only adds to the task total. Per-worker averages stay at the defaults
// until a worker finishes against this ledger, because llm_usage rows do not
// mark where one worker run ends and the next begins. A nil ledger (no budget
// configured) is a no-op.
func (l *BudgetLedger) RestoreSpend(spent Spend) {
	if l == nil || (spent.Tokens == 0 && spent.Turns == 0) {
		return
	}
	l.mu.Lock()
	l.spent.Tokens += spent.Tokens
	l.spent.Turns += spent.Turns
	l.mu.Unlock()
}

// Record meters one task-level call (the planner's own rounds).
func (l *BudgetLedger) Record(u llm.Usage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.add(u)
}

// BudgetState is one decision snapshot of the task level.
type BudgetState struct {
	Task, Remaining, Margin Budget
	Reserve                 Budget // margin widened for the agents running now
	Spent, Estimate         Spend
	PlannerEstimate         Spend // estimated cost of one normal planner round
	AtMargin                bool  // remaining is at or under the reserve
	Dispatch                bool  // a new worker may start
	Plan                    bool  // a new normal planner round may start
	HardExhausted           bool  // lifetime spend exceeded task budget + wrap-up reserve
	PlannerRunning          bool  // a normal planner round is open
}

// State reports the remaining budget and whether a worker or planner round may
// start: not once the wrap-up started or the reserve is reached, and not when
// the remaining budget is below the estimated cost (the average of this task's
// finished worker/planner runs, else the defaults; worker estimate never above
// the intent cap). Dispatch also needs room for the new worker in the reserve,
// and with no worker running Plan needs Dispatch, so that the task settles
// instead of waiting for a worker that cannot start. HardExhausted is the lifetime circuit breaker once total
// spend has consumed both the task budget and the wrap-up reserve.
func (l *BudgetLedger) State() BudgetState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stateLocked()
}

func (l *BudgetLedger) stateLocked() BudgetState {
	rem, m := l.task.Remaining(l.spent), WrapupMargin(l.task)
	res, next := l.reserve(l.intents+l.planners), l.reserve(l.intents+l.planners+1)
	est := Spend{DefaultWorkerEstimateTokens, DefaultWorkerEstimateTurns}
	if l.workerRuns > 0 {
		est = Spend{l.workerSpent.Tokens / l.workerRuns, l.workerSpent.Turns / l.workerRuns}
	}
	est = Spend{min(est.Tokens, l.intent.Tokens), min(est.Turns, l.intent.Turns)}
	pEst := Spend{DefaultPlannerEstimateTokens, DefaultPlannerEstimateTurns}
	if l.plannerRuns > 0 {
		pEst = Spend{l.plannerSpent.Tokens / l.plannerRuns, l.plannerSpent.Turns / l.plannerRuns}
	}
	under := func(r Budget) bool {
		return (rem.Tokens != Unlimited && rem.Tokens <= r.Tokens) || (rem.Turns != Unlimited && rem.Turns <= r.Turns)
	}
	at := under(res)
	afford := !l.wrapup && rem.Tokens >= est.Tokens && rem.Turns >= est.Turns
	dispatch := afford && !under(next)
	avail := Budget{left(rem.Tokens, res.Tokens), left(rem.Turns, res.Turns)}
	canPlan := afford && !at && (l.intents > 0 || dispatch) && avail.Tokens >= pEst.Tokens && avail.Turns >= pEst.Turns
	if canPlan && (l.plannerRuns > 0 || l.spent.Tokens > 0 || l.spent.Turns > 0) {
		canPlan = (rem.Tokens == Unlimited || (rem.Tokens >= est.Tokens && rem.Tokens-est.Tokens >= pEst.Tokens)) &&
			(rem.Turns == Unlimited || (rem.Turns >= est.Turns && rem.Turns-est.Turns >= pEst.Turns))
	}
	hardExhausted := (l.task.Tokens != Unlimited && l.spent.Tokens >= l.task.Tokens && l.spent.Tokens-l.task.Tokens >= m.Tokens) ||
		(l.task.Turns != Unlimited && l.spent.Turns >= l.task.Turns && l.spent.Turns-l.task.Turns >= m.Turns)
	return BudgetState{
		Task:            l.task,
		Remaining:       rem,
		Margin:          m,
		Reserve:         res,
		Spent:           l.spent,
		Estimate:        est,
		PlannerEstimate: pEst,
		AtMargin:        at,
		Dispatch:        dispatch,
		Plan:            canPlan,
		HardExhausted:   hardExhausted,
		PlannerRunning:  l.planners > 0,
	}
}

// NoWorkerPossible reports, under one lock, that no worker is running and the
// budget cannot start one.
func (l *BudgetLedger) NoWorkerPossible() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.intents == 0 && !l.stateLocked().Dispatch
}

// BeginWrapup marks the forced wrap-up; true only for the first caller, so the
// wrap-up runs exactly once. Running workers see an exhausted budget from here on.
func (l *BudgetLedger) BeginWrapup() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	first := !l.wrapup
	l.wrapup = true
	return first
}

// Line is the one-line remaining budget shown to the planner and logged.
func (s BudgetState) Line() string {
	of := func(rem, capacity int64) string {
		if capacity == Unlimited {
			return "unlimited"
		}
		return fmt.Sprintf("%d of %d", rem, capacity)
	}
	return fmt.Sprintf("[Task budget] remaining: tokens %s, turns %s (wrap-up reserve: %d tokens, %d turns)",
		of(s.Remaining.Tokens, s.Task.Tokens), of(s.Remaining.Turns, s.Task.Turns), s.Reserve.Tokens, s.Reserve.Turns)
}

// IntentMeter meters one worker run against min(intent budget, task remaining
// above the reserve).
type IntentMeter struct {
	l        *BudgetLedger
	spent    Spend // guarded by l.mu
	finished bool  // guarded by l.mu

	// Past the budget, guarded by l.mu: what the hook saw since the last model
	// call, refused turns in a row, and model calls in all.
	refused, wrote bool
	refusedTurns   int
	wrapupCalls    int
}

// StartIntent opens the meter of one worker run.
func (l *BudgetLedger) StartIntent() *IntentMeter {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.intents++
	return &IntentMeter{l: l}
}

// TryStartIntent opens the meter only if a new worker may start, checked and
// opened under one lock so two workers cannot take the same room.
func (l *BudgetLedger) TryStartIntent() (*IntentMeter, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.stateLocked().Dispatch {
		return nil, false
	}
	l.intents++
	return &IntentMeter{l: l}, true
}

// Record meters one worker call into the intent and the task.
func (m *IntentMeter) Record(u llm.Usage) {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.spent = addUsage(m.spent, u)
	m.l.add(u)
}

// Remaining is zero once the run finishes or task wrap-up starts.
func (m *IntentMeter) Remaining() Budget {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	return m.remainingLocked()
}

func (m *IntentMeter) remainingLocked() Budget {
	l := m.l
	if m.finished || l.wrapup {
		return Budget{}
	}
	rem, res := l.task.Remaining(l.spent), l.reserve(l.intents+l.planners)
	parent := Budget{left(rem.Tokens, res.Tokens), left(rem.Turns, res.Turns)}
	return EffectiveBudget(l.intent.Remaining(m.spent), parent)
}

// Exhausted reports whether the run has no budget left in some dimension.
func (m *IntentMeter) Exhausted() bool {
	r := m.Remaining()
	return r.Tokens == 0 || r.Turns == 0
}

// ToolRefused and WroteBack record what the tool hook did past the budget. They
// are told by the hook itself: tool output is target data and could imitate it.
func (m *IntentMeter) ToolRefused() {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.refused = true
}

func (m *IntentMeter) WroteBack() {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.wrote = true
}

// Admit decides one worker model call before it is sent. Refusing tools does not
// stop a model that keeps asking, and each of its calls is billed: past the hard
// ceiling no call is sent, and before it a model that ignores the wrap-up gets a
// bounded number of turns: WorkerMaxRefusedTurns in a row, maxCalls in all. Turns
// are counted, not tools, so parallel calls in one turn still leave the model a
// turn to read the refusal.
func (m *IntentMeter) Admit(maxCalls int) error {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	refused, wrote := m.refused, m.wrote
	m.refused, m.wrote = false, false
	if m.l.stateLocked().HardExhausted {
		return ErrTaskBudgetExhausted
	}
	switch {
	case wrote:
		m.refusedTurns = 0
	case refused:
		m.refusedTurns++
	}
	if r := m.remainingLocked(); r.Tokens != 0 && r.Turns != 0 {
		m.refusedTurns = 0 // room again (another agent finished): not in a row any more
		return nil
	}
	if m.refusedTurns >= WorkerMaxRefusedTurns || m.wrapupCalls >= maxCalls {
		return ErrWorkerBudgetIgnored
	}
	m.wrapupCalls++
	return nil
}

// workerBudgetProvider asks the run's meter before each model call of a worker,
// compaction included.
type workerBudgetProvider struct {
	llm.Provider
	meter    *IntentMeter
	maxCalls int
}

// budgetedProvider returns p unchanged when ctx carries no meter. wrapupTurns is
// the length of this run's wrap-up phase.
func budgetedProvider(ctx context.Context, p llm.Provider, wrapupTurns int) llm.Provider {
	m, _ := ctx.Value(intentMeterKey{}).(*IntentMeter)
	if m == nil {
		return p
	}
	// An obedient worker gets its whole wrap-up phase, plus the turns in which it
	// may still be refused before it reads the notice.
	return &workerBudgetProvider{Provider: p, meter: m, maxCalls: wrapupTurns + WorkerMaxRefusedTurns}
}

func (p *workerBudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.meter.Admit(p.maxCalls); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return p.Provider.Complete(ctx, req)
}

func (p *workerBudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.meter.Admit(p.maxCalls); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for ev, err := range p.Provider.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
	}
}

// Finish closes the meter and samples a metered run exactly once. A run
// cancelled before the first call must not dilute the worker cost estimate.
func (m *IntentMeter) Finish() {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	if m.finished {
		return
	}
	m.finished = true
	m.l.intents--
	if m.spent.Turns == 0 {
		return
	}
	m.l.workerRuns++
	m.l.workerSpent = Spend{m.l.workerSpent.Tokens + m.spent.Tokens, m.l.workerSpent.Turns + m.spent.Turns}
}

// PlannerMeter meters one planner round against the task's remaining budget.
// Normal rounds spend only above the reserve; forced wrap-up rounds
// spend only within the wrap-up margin.
type PlannerMeter struct {
	l        *BudgetLedger
	wrapup   bool
	spent    Spend // guarded by l.mu
	finished bool  // guarded by l.mu
}

// StartPlannerRound opens the meter for one planner round.
func (l *BudgetLedger) StartPlannerRound(wrapup bool) *PlannerMeter {
	if !wrapup {
		l.mu.Lock()
		l.planners++
		l.mu.Unlock()
	}
	return &PlannerMeter{l: l, wrapup: wrapup}
}

// Record meters one planner LLM call into this round and the task ledger.
func (m *PlannerMeter) Record(u llm.Usage) {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.spent = addUsage(m.spent, u)
	m.l.add(u)
}

// Remaining is this planner round's effective remaining budget. Normal rounds
// drop to zero once the wrap-up reserve is reached or forced wrap-up begins.
func (m *PlannerMeter) Remaining() Budget {
	if m == nil || m.l == nil {
		return NewBudget(0, 0)
	}
	l := m.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if m.finished {
		return Budget{}
	}
	rem := l.task.Remaining(l.spent)
	if m.wrapup {
		// An early wrap-up can start with more than the reserve left.
		// Charge the round itself against the reserve as well as the task.
		// A zero margin means that dimension is unlimited.
		res := WrapupMargin(l.task)
		own := NewBudget(res.Tokens, res.Turns)
		return EffectiveBudget(own.Remaining(m.spent), rem)
	}
	if l.wrapup {
		return Budget{}
	}
	// The reserve of the other agents: the one State decided Plan with, so a
	// round that may start is not born exhausted. Workers do count the planner.
	res := l.reserve(l.intents + l.planners - 1)
	return Budget{left(rem.Tokens, res.Tokens), left(rem.Turns, res.Turns)}
}

// Exhausted reports whether this planner round has no budget left in some dimension.
func (m *PlannerMeter) Exhausted() bool {
	if m == nil || m.l == nil {
		return false
	}
	r := m.Remaining()
	return r.Tokens == 0 || r.Turns == 0
}

// HardExhausted reports whether lifetime task spend has exceeded the configured
// task budget plus its wrap-up reserve (circuit breaker).
func (m *PlannerMeter) HardExhausted() bool {
	if m == nil || m.l == nil {
		return false
	}
	return m.l.State().HardExhausted
}

// Finish folds a normal planner round into the task's per-round average.
// Idempotent; wrap-up rounds are excluded so they do not skew normal estimates.
func (m *PlannerMeter) Finish() {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	if !m.finished && !m.wrapup {
		m.l.planners--
	}
	if m.finished || m.wrapup || (m.spent.Tokens == 0 && m.spent.Turns == 0) {
		m.finished = true
		return
	}
	m.finished = true
	m.l.plannerRuns++
	m.l.plannerSpent = Spend{m.l.plannerSpent.Tokens + m.spent.Tokens, m.l.plannerSpent.Turns + m.spent.Turns}
}

// BudgetWrapupBlocks reports whether a worker tool is refused once its budget is
// exhausted: all but the write-back tools, so the run records facts and stops.
func BudgetWrapupBlocks(tool string) bool {
	return tool != "record_fact" && tool != "insert_assets" && tool != "report_finding" && tool != "update_finding_report" && tool != "record_coverage"
}

// plannerFinalTools is all a final planner round may call, whether the budget or
// the task deadline forced it: judging goals, writing back findings and the local
// reads that cite their proof. A tool not listed here is refused, a new one too.
var plannerFinalTools = map[string]bool{
	"prove_goal": true, "goal_met": true, "report_finding": true, "update_finding_report": true,
	"node_detail": true, "list_findings": true, "list_facts": true, "list_goals": true,
	"get_worker_output": true, "graph_overview": true,
}

// PlannerWrapupBlocks reports whether a tool is forbidden during a final planner
// round (see plannerFinalTools).
func PlannerWrapupBlocks(tool string) bool { return !plannerFinalTools[tool] }

// PlannerBudgetExhaustedBlocks reports whether a planner tool is refused once
// the round's budget is exhausted: only final goal judgment and finding
// write-back remain allowed.
func PlannerBudgetExhaustedBlocks(tool string) bool {
	return tool != "prove_goal" && tool != "goal_met" && tool != "report_finding" && tool != "update_finding_report"
}

// WorkerBudgetWrapup is returned in place of a refused tool call.
const WorkerBudgetWrapup = "[Budget reached] This intent's token/turn budget is used up; the tool call was not executed. Do not run any more commands or probes. Write back what you identified but have not persisted yet (insert_assets, record_fact, report_finding), then, in a single standalone sentence of plain text, summarize what you did and your key conclusions."

// PlannerBudgetWrapup is returned in place of a refused planner tool call when
// the task budget is exhausted or the forced wrap-up round forbids the tool.
const PlannerBudgetWrapup = "[Budget reached] This task's token/turn budget is used up; the tool call was not executed. Do not dispatch new intents, add goals, or run probes. Only call prove_goal or report_finding/update_finding_report if already proven by existing evidence, then finish with a single standalone sentence summarizing where the task stands."

// PlannerDeadlineWrapup is returned in place of a tool call the final round of a
// timed-out task may not make.
const PlannerDeadlineWrapup = platformControlBanner + " This task reached its time limit and this is its final judgment round; the tool call was not executed. Do not dispatch new intents, add goals, or run probes. Only call prove_goal or report_finding/update_finding_report if already proven by existing evidence, then finish with a single standalone sentence summarizing where the task stands."

const plannerBudgetWrapup = "**The task's token/turn budget is exhausted and the task is about to end** (a normal end, not an error). Based on the current facts and findings, make the final goal judgment: call prove_goal for goals proven met by evidence. **Do not generate any new intents** (they will not be executed). Then, in a single standalone sentence of plain text, summarize where the task stands."

// BudgetRound carries one planner round's budget on ctx (zero = no budget).
type BudgetRound struct {
	Line   string        // one-line remaining budget for the planner context
	WrapUp bool          // the forced wrap-up round
	Meter  *PlannerMeter // live per-round meter (nil when no budget is configured)
}

type budgetRoundKey struct{}
type intentMeterKey struct{}

// WithBudgetRound attaches a planner round's budget to ctx.
func WithBudgetRound(ctx context.Context, r BudgetRound) context.Context {
	return context.WithValue(ctx, budgetRoundKey{}, r)
}

// BudgetRoundFrom returns the planner round budget attached to ctx.
func BudgetRoundFrom(ctx context.Context) BudgetRound { return budgetRoundFrom(ctx) }

func budgetRoundFrom(ctx context.Context) BudgetRound {
	r, _ := ctx.Value(budgetRoundKey{}).(BudgetRound)
	return r
}

// WithIntentMeter attaches a worker run's meter to ctx (turn clamp).
func WithIntentMeter(ctx context.Context, m *IntentMeter) context.Context {
	return context.WithValue(ctx, intentMeterKey{}, m)
}

// plannerBudgetBlock is the code-owned budget text appended to the planner's
// situational block (same pattern as the endgame words); empty without a budget.
func plannerBudgetBlock(ctx context.Context) string {
	r := budgetRoundFrom(ctx)
	s := ""
	if r.Line != "" {
		s += "\n\n" + r.Line
	}
	if r.WrapUp {
		s += "\n\n[Task budget wrap-up (special instruction for this round, overriding the normal planning flow above)]: " + plannerBudgetWrapup
	}
	return s
}

// plannerBudgetHooks enforces planner round budget rules in PreToolUse.
type plannerBudgetHooks struct {
	inner  harness.HookRunner
	meter  *PlannerMeter
	wrapup bool
}

func wrapPlannerBudgetHooks(hooks harness.HookRunner, r BudgetRound) harness.HookRunner {
	if r.Meter == nil && !r.WrapUp {
		return hooks
	}
	return plannerBudgetHooks{inner: hooks, meter: r.Meter, wrapup: r.WrapUp}
}

func (h plannerBudgetHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.wrapup && PlannerWrapupBlocks(name) {
		return true, PlannerBudgetWrapup, nil
	}
	if h.meter != nil && PlannerBudgetExhaustedBlocks(name) && h.meter.Exhausted() {
		return true, PlannerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h plannerBudgetHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h plannerBudgetHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// finalRoundSettlement splits a final round's turn cap between the round and its
// wrap-up, so the two together never exceed it (the SDK adds the wrap-up turns to
// MaxTurns). The wrap-up repeats the final-round words: the per-run prompt asks
// for new intents. A cap of 1 leaves no wrap-up (0 would mean the SDK default).
func finalRoundSettlement(turns int, prompt string) (int, *harness.Settlement) {
	wrap := turns / 2
	if wrap == 0 {
		return turns, nil
	}
	return turns - wrap, &harness.Settlement{Prompt: prompt, MaxTurns: wrap}
}

// turnCap is the planner's MaxTurns for this round: its own, clamped by the
// round's remaining turn budget, and tightly bounded on a final round (budget or
// deadline), where it covers the wrap-up too (finalRoundSettlement).
func (p *Planner) turnCap(ctx context.Context) int {
	r := budgetRoundFrom(ctx)
	final := r.WrapUp || taskClockFrom(ctx).Final
	if r.Meter == nil {
		if final && (p.maxTurns <= 0 || BudgetWrapupMaxTurns < p.maxTurns) {
			return BudgetWrapupMaxTurns
		}
		return p.maxTurns
	}
	rem := r.Meter.Remaining()
	capTurns := rem.Turns
	if final {
		if capTurns == Unlimited {
			capTurns = BudgetWrapupMaxTurns
		} else {
			capTurns = min(capTurns, BudgetWrapupMaxTurns)
		}
		if rem.Tokens == 0 {
			capTurns = min(capTurns, BudgetMarginMinTurns)
		}
	}
	if capTurns == Unlimited {
		return p.maxTurns
	}
	if c := int(max(capTurns, 1)); p.maxTurns <= 0 || c < p.maxTurns {
		return c
	}
	return p.maxTurns
}

// turnCap is the worker's MaxTurns for this run: its own, clamped by the
// intent's effective remaining turns (never 0, which harness reads as unlimited).
func (w *Worker) turnCap(ctx context.Context) int {
	m, _ := ctx.Value(intentMeterKey{}).(*IntentMeter)
	if m == nil {
		return w.maxTurns
	}
	rem := m.Remaining().Turns
	if rem == Unlimited {
		return w.maxTurns
	}
	if c := int(max(rem, 1)); w.maxTurns <= 0 || c < w.maxTurns {
		return c
	}
	return w.maxTurns
}
