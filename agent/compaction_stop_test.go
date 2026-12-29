package agent

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// A summary is a paid call: it must not go on after the task has stopped.

// heldCompactionProvider answers only when its context ends, unless free is set.
type heldCompactionProvider struct {
	llm.Provider // any call other than Complete fails the test
	free         bool
	entered      chan struct{}
	ended        chan struct{}
}

func newHeldCompactionProvider() *heldCompactionProvider {
	return &heldCompactionProvider{entered: make(chan struct{}, 16), ended: make(chan struct{}, 16)}
}

func (p *heldCompactionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.entered <- struct{}{}
	if p.free {
		return progressText("Consolidated summary."), "end_turn", llm.Usage{}, nil
	}
	<-ctx.Done()
	p.ended <- struct{}{}
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func receiveSoon(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out: %s", what)
	}
}

func waitCompactionIdle(t *testing.T, c *Compactor, expID int64) {
	t.Helper()
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		running := c.running[expID]
		c.mu.Unlock()
		if !running {
			return
		}
	}
	t.Fatal("the compaction did not end")
}

func TestCompactionStopsWithTheTaskAndRunsAgain(t *testing.T) {
	s := guardTaskStore(t)
	addColdChain(t, s, 30, 1)
	advanceColdRounds(t, s, 7)
	prov := newHeldCompactionProvider()
	c := NewCompactor(prov, "test")
	c.cooldown = 0

	ctx, pause := context.WithCancelCause(t.Context())
	c.OnPlannerRound(ctx, s)
	receiveSoon(t, prov.entered, "the compaction did not start")
	pause(AbortPausedByUser)
	receiveSoon(t, prov.ended, "the summary call went on after the pause")
	waitCompactionIdle(t, c, s.ID())
	if covered, err := s.CoveredMembers(); err != nil || len(covered) != 0 {
		t.Fatalf("a stopped compaction wrote digests: %v %v", covered, err)
	}

	// Still paused: nothing new is paid for.
	c.OnPlannerRound(ctx, s)
	waitCompactionIdle(t, c, s.ID())
	if len(prov.entered) != 0 {
		t.Fatal("a compaction called the model on a stopped task")
	}

	// Resumed: the same nodes are folded.
	prov.free = true
	c.OnPlannerRound(t.Context(), s)
	receiveSoon(t, prov.entered, "the compaction did not start again after the resume")
	waitCompactionIdle(t, c, s.ID())
	if covered, err := s.CoveredMembers(); err != nil || len(covered) != 30 {
		t.Fatalf("covered %d nodes after the resume, want 30 (%v)", len(covered), err)
	}
}

func TestStoppedCompactionLeavesTheRetriesAlone(t *testing.T) {
	for _, tc := range []struct{ nodes, pending int }{
		{5, 1},  // below both thresholds: the pending retry starts the run
		{30, 0}, // above: the next run is the usual cheap one, not a full regrouping
	} {
		s := guardTaskStore(t)
		addColdChain(t, s, tc.nodes, 1)
		advanceColdRounds(t, s, 7)
		prov := newHeldCompactionProvider()
		c := NewCompactor(prov, "test")
		if tc.pending > 0 {
			c.pending[s.ID()] = tc.pending
		}
		ctx, pause := context.WithCancel(t.Context())
		c.OnPlannerRound(ctx, s)
		receiveSoon(t, prov.entered, "the compaction did not start")
		pause()
		waitCompactionIdle(t, c, s.ID())
		if got := c.pending[s.ID()]; got != tc.pending {
			t.Fatalf("%d nodes: pending retries = %d after a stop, want %d", tc.nodes, got, tc.pending)
		}
	}
}

func TestCompactionOutlivesTheRoundAndTheLastOneStartsNone(t *testing.T) {
	planner := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("Nothing to add."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, planner)
	p.SetRunTimeout(time.Minute) // a round has its own timeout, and cancels it when it ends
	addColdChain(t, s, 30, 1)
	advanceColdRounds(t, s, 7)
	prov := newHeldCompactionProvider()
	c := NewCompactor(prov, "test")
	c.cooldown = 0
	p.SetCompactor(c)
	plan := func(ctx context.Context) {
		calls := planner.calls
		_, _, _ = p.Plan(ctx, id, nil, s, "Produce the missing comparison", nil, nil, func(db.Activity) {})
		if planner.calls == calls {
			t.Fatal("the round did not run")
		}
	}
	ctx, end := context.WithCancel(t.Context())
	for _, last := range []context.Context{
		WithTaskClock(ctx, TaskClock{Final: true}),
		WithBudgetRound(ctx, BudgetRound{WrapUp: true}),
	} {
		plan(last)
		if waitCompactionIdle(t, c, s.ID()); len(prov.entered) != 0 {
			t.Fatal("the last round started a compaction")
		}
	}
	plan(ctx)
	receiveSoon(t, prov.entered, "the compaction did not start")
	select {
	case <-prov.ended:
		t.Fatal("the compaction ended with the planner round")
	case <-time.After(300 * time.Millisecond):
	}
	end()
	receiveSoon(t, prov.ended, "the summary call went on after the task")
	waitCompactionIdle(t, c, s.ID())
}
