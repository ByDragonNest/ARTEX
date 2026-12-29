package server

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// ctxProvider answers one end of turn and hands its call context to seen.
type ctxProvider struct{ seen func(context.Context) }

func (p ctxProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.seen(ctx)
	return planningText("ok"), "end_turn", llm.Usage{}, nil
}

func (p ctxProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.seen(ctx)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
	}
}

func callProvider(t *testing.T, stream bool, complete func() error, events iter.Seq2[llm.StreamEvent, error]) {
	t.Helper()
	if !stream {
		if err := complete(); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, err := range events {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The final round cannot be cancelled by a pause: its context allows one wait
// and ends it when the task is paused.
func TestFinalPlannerRoundLimitsTheProviderWait(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	calls := 0
	provider := ctxProvider{seen: func(ctx context.Context) {
		if calls++; calls > 1 {
			return
		}
		if first, second := llmpolicy.TakeWait(ctx), llmpolicy.TakeWait(ctx); !first || second {
			t.Errorf("waits allowed: first=%v second=%v, want exactly one", first, second)
		}
		if llmpolicy.WaitStopped(ctx) {
			t.Error("wait stopped while the task runs")
		}
		e.paused.Store(task.ID, true)
		defer e.paused.Delete(task.ID)
		if !llmpolicy.WaitStopped(ctx) {
			t.Error("a pause does not end the wait")
		}
	}}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	e.runFinalPlannerRound(t.Context(), task, false, nil)
	if calls == 0 {
		t.Fatal("the final round did not call the model")
	}
}

// Both call shapes of the task chain tell the transport about the fallback.
func TestTaskChainCallsCarryTheFallbackMark(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, fallback := range []bool{false, true} {
			var got []bool
			provider := ctxProvider{seen: func(ctx context.Context) { got = append(got, llmpolicy.HasFallback(ctx)) }}
			hooks := taskLLMStreamHooks{current: func(context.Context) (taskLLMSelection, error) {
				return taskLLMSelection{provider: provider, hasFallback: fallback}, nil
			}}
			ctx := context.Background()
			callProvider(t, stream, func() error {
				_, _, _, err := completeTaskLLM(ctx, "1", llm.CompletionRequest{}, hooks)
				return err
			}, streamTaskLLM(ctx, "1", llm.CompletionRequest{}, hooks))
			if len(got) != 1 || got[0] != fallback {
				t.Errorf("stream=%v fallback=%v: provider saw %v", stream, fallback, got)
			}
		}
	}
}

func TestTaskRuntimeShowsTheWaitOnTheTaskPage(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	for _, stream := range []bool{false, true} {
		task, err := m.CreateTaskWithOptions(fmt.Sprintf("in-flight notice %v", stream), "test", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
		provider := ctxProvider{seen: func(ctx context.Context) { llmpolicy.NotifyWait(ctx, 7*time.Second) }}
		s := &Server{m: m, engine: NewEngine(m), provByProfile: map[int64]*provEntry{}, llmProv: provider, llmOn: true}
		runtime := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}
		ctx := context.Background()
		callProvider(t, stream, func() error {
			_, _, _, err := runtime.Complete(ctx, llm.CompletionRequest{})
			return err
		}, runtime.Stream(ctx, llm.CompletionRequest{}))
		rows, _, err := task.Store.ActivityList(nil, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, row := range rows {
			if row.Worker == "system" && strings.Contains(row.Summary, "retrying in 7s") {
				found++
			}
		}
		if found != 1 {
			t.Errorf("stream=%v: %d wait notices in the task activity, want 1", stream, found)
		}
	}
}
