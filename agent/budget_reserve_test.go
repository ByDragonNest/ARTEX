package agent

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// The hard ceiling and the wrap-up quota do not depend on how many agents run
// or how large their calls are.
func TestHardCeilingAndWrapupQuotaAreFixed(t *testing.T) {
	l := NewBudgetLedger(NewBudget(3_000_000, 0), NewBudget(0, 0))
	for range 8 {
		l.StartIntent().Record(llm.Usage{InputTokens: 115_000})
	}
	l.RestoreSpend(Spend{Tokens: 3_149_999 - l.State().Spent.Tokens - 115_000})
	l.StartIntent().Record(llm.Usage{InputTokens: 115_000})
	if st := l.State(); st.Spent.Tokens != 3_149_999 || st.HardExhausted || st.Margin.Tokens != 150_000 {
		t.Fatalf("one token under the ceiling: %+v", st)
	}
	l.Record(llm.Usage{InputTokens: 1})
	if !l.State().HardExhausted {
		t.Fatal("3,150,000 spent of 3,000,000: not hard exhausted")
	}

	w := NewBudgetLedger(NewBudget(3_000_000, 0), NewBudget(0, 0))
	for range 8 {
		w.StartIntent().Record(llm.Usage{InputTokens: 115_000})
	}
	if got := w.StartPlannerRound(true).Remaining().Tokens; got != 150_000 {
		t.Fatalf("wrap-up round quota = %d, want 150000", got)
	}
}

// Three workers with 115k calls: they stop early enough that the calls in
// flight and one more each stay under the ceiling, so the wrap-up can run.
func TestReserveLeavesRoomForTheWrapup(t *testing.T) {
	l := NewBudgetLedger(NewBudget(3_000_000, 0), NewBudget(0, 0))
	call := llm.Usage{InputTokens: 115_000}
	var workers []*IntentMeter
	for range 3 {
		m, ok := l.TryStartIntent()
		if !ok {
			t.Fatal("worker refused on a fresh budget")
		}
		workers = append(workers, m)
	}
	l.Record(call) // the largest call is now known
	for !workers[0].Exhausted() {
		for _, m := range workers {
			m.Record(call)
		}
	}
	st := l.State()
	if st.Reserve.Tokens != 750_000 || st.Margin.Tokens != 150_000 || st.Plan || st.Dispatch {
		t.Fatalf("at the reserve: %+v", st)
	}
	if st.Spent.Tokens > 2_600_000 {
		t.Fatalf("workers ran to %d before stopping", st.Spent.Tokens)
	}
	for _, m := range workers { // one more call each, after the refused tool
		m.Record(call)
	}
	for _, m := range workers {
		m.Finish()
	}
	st = l.State()
	if st.HardExhausted || st.Reserve != st.Margin {
		t.Fatalf("after the workers finished: %+v", st)
	}
}

func TestReserveSizing(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tokens, turns   int64
		agents          int
		call            int64
		reserve, margin Budget
	}{
		{"idle is the margin", 3_000_000, 0, 0, 115_000, Budget{150_000, 0}, Budget{150_000, 0}},
		{"one agent", 3_000_000, 0, 1, 115_000, Budget{380_000, 0}, Budget{150_000, 0}},
		{"capped at 25%", 3_000_000, 0, 5, 115_000, Budget{750_000, 0}, Budget{150_000, 0}},
		{"small cap keeps the margin", 50_000, 0, 3, 30_000, Budget{20_000, 0}, Budget{20_000, 0}},
		{"70k keeps the margin", 70_000, 0, 3, 30_000, Budget{20_000, 0}, Budget{20_000, 0}},
		{"40 turns, three agents", 0, 40, 3, 30_000, Budget{0, 8}, Budget{0, 2}},
		{"40 turns, ten agents", 0, 40, 10, 0, Budget{0, 10}, Budget{0, 2}},
		{"no task budget", 0, 0, 3, 30_000, Budget{}, Budget{}},
	} {
		l := NewBudgetLedger(NewBudget(tc.tokens, tc.turns), NewBudget(1_000_000, 0))
		l.RestoreMaxCall(tc.call)
		for range tc.agents {
			l.StartIntent()
		}
		if st := l.State(); st.Reserve != tc.reserve || st.Margin != tc.margin {
			t.Errorf("%s: reserve=%+v margin=%+v", tc.name, st.Reserve, st.Margin)
		}
	}
}

// The claim check counts the new worker too, and is taken with the meter.
func TestTryStartIntentCountsTheNewWorker(t *testing.T) {
	l := NewBudgetLedger(NewBudget(2_000_000, 0), NewBudget(0, 0))
	l.RestoreMaxCall(100_000)
	l.RestoreSpend(Spend{Tokens: 1_600_000, Turns: 20}) // 400k left: room for one (300k), not two (500k)
	var (
		wg sync.WaitGroup
		n  atomic.Int32
	)
	for range 8 {
		wg.Go(func() {
			if _, ok := l.TryStartIntent(); ok {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatalf("%d workers started, want 1", n.Load())
	}
	if st := l.State(); st.Dispatch || !st.Plan {
		t.Fatalf("with one worker running: %+v, want no dispatch but planning", st)
	}
}

// With nobody running and no room for a worker the planner must settle.
func TestNoRoomAndNoWorkerStopsPlanning(t *testing.T) {
	l := NewBudgetLedger(NewBudget(1_000_000, 0), NewBudget(0, 0))
	l.RestoreMaxCall(100_000)
	l.RestoreSpend(Spend{Tokens: 760_000, Turns: 9})
	if st := l.State(); st.Dispatch || st.Plan || st.AtMargin {
		t.Fatalf("%+v, want no dispatch and no planning", st)
	}
}

func TestSmallBudgetsStillStartAWorker(t *testing.T) {
	for _, tc := range []struct {
		tokens, turns int64
		dispatch      bool
	}{{50_000, 0, true}, {70_000, 0, true}, {0, 40, true}} {
		l := NewBudgetLedger(NewBudget(tc.tokens, tc.turns), NewBudget(0, 0))
		if st := l.State(); st.Dispatch != tc.dispatch || !st.Plan {
			t.Errorf("tokens=%d turns=%d: %+v", tc.tokens, tc.turns, st)
		}
	}
}

// A normal planner round is one more agent until it finishes; a wrap-up round is not.
func TestPlannerRoundWidensTheReserve(t *testing.T) {
	l := NewBudgetLedger(NewBudget(3_000_000, 0), NewBudget(0, 0))
	l.RestoreMaxCall(100_000)
	l.StartPlannerRound(true)
	p := l.StartPlannerRound(false)
	if got := p.Remaining().Tokens; got != 3_000_000-150_000 {
		t.Fatalf("round remaining = %d, want only the other agents reserved", got)
	}
	if st := l.State(); st.Reserve.Tokens != 350_000 || !st.PlannerRunning {
		t.Fatalf("with the round open: %+v, want it counted for the workers", st)
	}
	p.Finish()
	p.Finish() // must not take the count below zero
	l.StartIntent()
	if got := l.State().Reserve.Tokens; got != 350_000 {
		t.Fatalf("reserve with one worker after a double Finish = %d", got)
	}
}

// A round State allows is not born exhausted, whatever the workers running.
func TestAllowedPlannerRoundIsNotExhausted(t *testing.T) {
	for workers := range 3 {
		for rem := int64(150_000); rem <= 1_200_000; rem += 10_000 {
			l := NewBudgetLedger(NewBudget(3_000_000, 0), NewBudget(0, 0))
			l.RestoreMaxCall(115_000)
			for range workers {
				l.StartIntent()
			}
			l.RestoreSpend(Spend{Tokens: 3_000_000 - rem, Turns: 20})
			if !l.State().Plan {
				continue
			}
			if p := l.StartPlannerRound(false); p.Exhausted() {
				t.Fatalf("%d workers, %d left: Plan true but the round is exhausted", workers, rem)
			}
		}
	}
}
