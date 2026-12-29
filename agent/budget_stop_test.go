package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

const fixtureWrapupTurns = 10

func stopFixture(task, intent Budget) (*BudgetLedger, *IntentMeter, *budgetCountingProvider, llm.Provider) {
	l := NewBudgetLedger(task, intent)
	m := l.StartIntent()
	inner := &budgetCountingProvider{}
	return l, m, inner, budgetedProvider(WithIntentMeter(context.Background(), m), inner, fixtureWrapupTurns)
}

func send(p llm.Provider) error {
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	return err
}

// Past the hard ceiling no worker call reaches the provider, streaming or not.
func TestWorkerProviderRefusesPastTheHardCeiling(t *testing.T) {
	_, m, inner, p := stopFixture(NewBudget(100_000, 0), NewBudget(0, 0))
	m.Record(llm.Usage{InputTokens: 119_999})
	if err := send(p); err != nil || inner.calls != 1 {
		t.Fatalf("below the ceiling: err=%v calls=%d", err, inner.calls)
	}
	m.Record(llm.Usage{InputTokens: 1})
	err := send(p)
	var streamErr error
	for _, e := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		streamErr = e
	}
	if !errors.Is(err, ErrTaskBudgetExhausted) || !errors.Is(streamErr, ErrTaskBudgetExhausted) || !IsBudgetStop(err) {
		t.Fatalf("past the ceiling: complete=%v stream=%v", err, streamErr)
	}
	if inner.calls != 1 {
		t.Fatalf("calls=%d", inner.calls)
	}
	if budgetedProvider(context.Background(), inner, fixtureWrapupTurns) != llm.Provider(inner) {
		t.Fatal("no budget: the provider changed")
	}
}

// Parallel refusals in one turn count once, a write-back starts the count again,
// and three refused turns in a row end the run.
func TestWorkerRefusedTurnsEndTheRun(t *testing.T) {
	_, m, inner, p := stopFixture(NewBudget(1_000_000, 0), NewBudget(10_000, 0))
	m.ToolRefused() // before the budget ran out nothing is counted against the calls
	if err := send(p); err != nil {
		t.Fatal(err)
	}
	m.WroteBack()
	m.Record(llm.Usage{InputTokens: 10_000})
	refusedTurn := func() error {
		for range 3 {
			m.ToolRefused()
		}
		return send(p)
	}
	for i := range 2 {
		if err := refusedTurn(); err != nil {
			t.Fatalf("refused turn %d: %v", i+1, err)
		}
	}
	m.ToolRefused()
	m.WroteBack()
	if err := send(p); err != nil {
		t.Fatalf("turn with a write-back: %v", err)
	}
	for i := range 2 {
		if err := refusedTurn(); err != nil {
			t.Fatalf("after the write-back, refused turn %d: %v", i+1, err)
		}
	}
	before := inner.calls
	if err := refusedTurn(); !errors.Is(err, ErrWorkerBudgetIgnored) || !IsBudgetStop(err) || inner.calls != before {
		t.Fatalf("third refused turn: err=%v calls=%d->%d", err, before, inner.calls)
	}
}

// With only an intent budget there is no hard ceiling: a model that keeps writing
// back, alone or between refused tools, still ends.
func TestWorkerWrapupCallsAreBounded(t *testing.T) {
	for _, alternate := range []bool{true, false} {
		_, m, inner, p := stopFixture(NewBudget(0, 0), NewBudget(10_000, 0))
		m.Record(llm.Usage{InputTokens: 10_000})
		var err error
		for i := 0; i < 50 && err == nil; i++ {
			if alternate && i%2 == 0 {
				m.ToolRefused()
			} else {
				m.WroteBack()
			}
			err = send(p)
		}
		if !errors.Is(err, ErrWorkerBudgetIgnored) || inner.calls != fixtureWrapupTurns+WorkerMaxRefusedTurns {
			t.Fatalf("alternate=%v err=%v calls=%d", alternate, err, inner.calls)
		}
	}
}

// An obedient worker keeps its whole wrap-up phase after being refused: one fact
// a turn for every wrap-up turn, then the summary.
func TestObedientWorkerKeepsItsWrapup(t *testing.T) {
	for _, turns := range []int{1, 10, 25} {
		m := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 2)).StartIntent()
		p := budgetedProvider(WithIntentMeter(context.Background(), m), &budgetCountingProvider{}, turns)
		for range 2 {
			if err := send(p); err != nil {
				t.Fatal(err)
			}
			m.Record(llm.Usage{InputTokens: 100})
		}
		for i := range WorkerMaxRefusedTurns - 1 {
			m.ToolRefused()
			if err := send(p); err != nil {
				t.Fatalf("refused turn %d: %v", i+1, err)
			}
		}
		for i := range turns + 1 {
			m.WroteBack()
			if err := send(p); err != nil {
				t.Fatalf("turns=%d: wrap-up call %d refused: %v", turns, i+1, err)
			}
		}
	}
}

// Near the task deadline the wrap-up phase has its own length, and the worker's
// call limit follows it.
func TestWorkerCallLimitFollowsTheDeadlineWrapup(t *testing.T) {
	before := WrapupTaskTimeoutTurnsOverride()
	t.Cleanup(func() { SetWrapupTaskTimeoutTurnsOverride(before) })
	SetWrapupTaskTimeoutTurnsOverride(func(string) (int, bool) { return 25, true })
	f := newSessionFixture(t)
	m := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 1)).StartIntent()
	model := &deadlineWrapupModel{meter: m}
	ctx := WithTaskClock(WithIntentMeter(t.Context(), m), TaskClock{DeadlineUnix: time.Now().Unix()})
	w := NewWorker(model, "test-model", t.TempDir(), nil, 0, 100)
	w.SetNonStreaming(func() bool { return true })
	if _, _, err := w.Execute(ctx, "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); IsBudgetStop(err) || model.calls < 25 {
		t.Fatalf("calls=%d err=%v, want the whole 25-turn wrap-up", model.calls, err)
	}
}

// deadlineWrapupModel overruns the deadline in its first call, then writes back
// one fact a turn for as long as it is asked.
type deadlineWrapupModel struct {
	budgetCountingProvider
	meter *IntentMeter
}

func (p *deadlineWrapupModel) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		time.Sleep(1200 * time.Millisecond)
	}
	p.meter.Record(llm.Usage{InputTokens: 100})
	in := fmt.Sprintf(`{"summary":"fact %d","evidence":"fixture %d","checkpoint":"recorded"}`, p.calls, p.calls)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("t%d", p.calls), Name: "record_fact", Input: []byte(in)}}}, "tool_use", llm.Usage{}, nil
}

// Refusals before the budget had room again do not count as in a row.
func TestRefusedTurnsResetWhenThereIsRoomAgain(t *testing.T) {
	l, m, _, p := stopFixture(NewBudget(3_000_000, 0), NewBudget(0, 0))
	m.Record(llm.Usage{InputTokens: 300_000})
	m.Record(llm.Usage{InputTokens: 1_800_000})
	refused := func() error { m.ToolRefused(); return send(p) }
	exhaust := func() { l.mu.Lock(); l.wrapup = true; l.mu.Unlock() }
	exhaust()
	for range 2 {
		if err := refused(); err != nil {
			t.Fatal(err)
		}
	}
	l.mu.Lock()
	l.wrapup = false // stands for the other agent finishing: the reserve shrinks
	l.mu.Unlock()
	if err := send(p); err != nil {
		t.Fatal(err)
	}
	exhaust()
	if err := refused(); err != nil {
		t.Fatalf("one refusal after room came back ended the run: %v", err)
	}
}

// The planner reads this text: a budget stop must not look like a provider failure.
func TestBudgetStopTextIsNotAProviderFailure(t *testing.T) {
	for _, stop := range []error{ErrTaskBudgetExhausted, ErrWorkerBudgetIgnored} {
		sum, detail := terminalText(context.Background(), &harness.Terminal{Reason: harness.ReasonModelError, Err: stop}, &runTrace{})
		if !strings.Contains(sum, "cut short by the budget") || !strings.Contains(detail, budgetStopHint) {
			t.Fatalf("sum=%q detail=%q", sum, detail)
		}
		if strings.Contains(detail, "model or API call failed") || strings.Contains(detail, "marked blocked") {
			t.Fatalf("detail blames the provider: %q", detail)
		}
	}
}
