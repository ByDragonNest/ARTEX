package server

import (
	"context"
	"iter"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type meteredProvider struct{ tokens int }

func (p meteredProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("report written")}},
		"end_turn", llm.Usage{InputTokens: p.tokens}, nil
}
func (p meteredProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}

// /btw and the reporter show in the task's usage and never consume its budget:
// not its spend, not the largest call, so not the reserve either.
func TestSideSpendStaysOutsideTheBudget(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "1000000")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
	task, err := m.CreateTask("side spend", "stay outside the budget", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID) }()

	record := func(ctx context.Context, session string, tokens int) {
		p := llmrec.Wrap(meteredProvider{tokens}, m.pg, "side-model", "p", "", "", func() bool { return false })
		if _, _, _, err := p.Complete(transcript.WithSessionID(ctx, session), llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	spend := func() (tokens, turns, maxCall int64) {
		tokens, turns, maxCall, err := m.pg.TaskLLMSpend(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return tokens, turns, maxCall
	}
	record(llmrec.WithTaskID(t.Context(), task.ID), "exp1-worker-i1", 1_000)
	reserve := func() agent.Budget {
		l, err := NewEngine(m).budgetFor(task.ID) // a fresh ledger, restored from llm_usage
		if err != nil {
			t.Fatal(err)
		}
		return l.State().Reserve
	}
	beforeTokens, beforeTurns, beforeMax := spend()
	beforeReserve := reserve()

	record(llmrec.WithTaskID(t.Context(), task.ID), "exp1-btw-x", 300_000)
	// The reporter chat a trigger of this task started.
	taskID := mustTaskID(t, task.ID)
	c, err := m.pg.CreateTriggeredConversation("reporter", "report", false, false, []int64{taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) }()
	s := newAdmissionTestServer(m, nil)
	s.chatAgent = agent.NewChatAgent(llmrec.Wrap(meteredProvider{200_000}, m.pg, "side-model", "p", "", "", func() bool { return false }),
		"side-model", m.dir, nil, 1_000_000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	s.ctx = t.Context()
	s.runConversationSync(c, "write the report", s.convBusyKey(c.ID), []int64{taskID})

	side, err := m.pg.TaskSideSpend(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if side["btw"] != 300_000 || side["reporter"] != 200_000 {
		t.Fatalf("side spend = %v, want btw 300000 and reporter 200000", side)
	}
	if tokens, turns, maxCall := spend(); tokens != beforeTokens || turns != beforeTurns || maxCall != beforeMax {
		t.Fatalf("budget spend changed: %d/%d/%d, was %d/%d/%d", tokens, turns, maxCall, beforeTokens, beforeTurns, beforeMax)
	}
	if got := reserve(); got != beforeReserve {
		t.Fatalf("reserve widened by side calls: %+v, was %+v", got, beforeReserve)
	}

	// A judge call in that chat keeps its own lane and no task, as before.
	record(llmrec.WithWorker(llmrec.WithSideAccount(t.Context(), task.ID, "reporter"), judgeWorkerLane), "conv-"+strconv.FormatInt(c.ID, 10), 50_000)
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE model='side-model'`) }()
	if tokens, _, _ := spend(); tokens != beforeTokens {
		t.Fatalf("the judge of a reporter chat reached the task budget: %d", tokens)
	}
}
