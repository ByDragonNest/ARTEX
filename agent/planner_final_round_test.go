package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// plannerFinalRoundTable says for every tool a planner can be offered whether a
// final round may call it. A tool missing here fails the tests: decide first.
var plannerFinalRoundTable = map[string]bool{
	"prove_goal": true, "goal_met": true, "report_finding": true, "update_finding_report": true,
	"node_detail": true, "list_findings": true, "list_facts": true, "list_goals": true,
	"get_worker_output": true, "graph_overview": true,

	"add_intent": false, "add_company_scope": false, "add_task_scope": false,
	"network_access": false, "lease_status": false, "wait_for_lease": false,
	"knowledge_lookup": false, "expand_digest": false, "get_worker_trace": false,
	"search_all_worker_traces": false, "upsert_hypothesis": false, "record_capability": false,
	"report_planning_wait": false, "list_planning_continuations": false, "kill_work": false,
	"steer_work": false, "list_companies": false, "list_assets": false, "list_untested_assets": false,

	"Bash": false, "Read": false, "Write": false, "Edit": false, "MultiEdit": false, "LS": false,
	"Glob": false, "Grep": false, "sleep": false, "WebFetch": false, "web_search": false,
	"TodoWrite": false, "TaskOutput": false, "TaskStop": false, "TaskList": false, "Monitor": false,
	"SearchExtraTools": false, "ExecuteExtraTool": false,
}

func TestPlannerFinalRoundToolTable(t *testing.T) {
	var names []string
	for _, tl := range NewToolSet(nil, "planner").PlannerTools() {
		names = append(names, tl.Name())
	}
	for _, tl := range defaultTools(t.TempDir()) {
		names = append(names, tl.Name())
	}
	for name := range plannerFinalRoundTable {
		names = append(names, name)
	}
	for _, name := range names {
		allowed, known := plannerFinalRoundTable[name]
		if !known {
			t.Errorf("planner tool %q is not classified for the final round", name)
			continue
		}
		if PlannerWrapupBlocks(name) == allowed {
			t.Errorf("PlannerWrapupBlocks(%q) = %v, want %v", name, !allowed, !allowed)
		}
	}
	// Tools nobody listed, MCP ones included, are born forbidden.
	for _, name := range []string{"RawHTTP", "RaceHTTP", "shell_send", "add_hint", "mcp__x__y", "brand_new_tool"} {
		if !PlannerWrapupBlocks(name) {
			t.Errorf("%q must be refused in a final round", name)
		}
	}
}

func TestFinalRoundTurnCap(t *testing.T) {
	final := WithTaskClock(context.Background(), TaskClock{Final: true})
	for maxTurns, want := range map[int]int{0: BudgetWrapupMaxTurns, 25: BudgetWrapupMaxTurns, 2: 2} {
		if got := (&Planner{maxTurns: maxTurns}).turnCap(final); got != want {
			t.Errorf("deadline turnCap(maxTurns=%d) = %d, want %d", maxTurns, got, want)
		}
	}
	// With a meter the deadline round is capped as well.
	l := NewBudgetLedger(NewBudget(1_000_000, 100), NewBudget(0, 0))
	ctx := WithBudgetRound(final, BudgetRound{Meter: l.StartPlannerRound(true)})
	if got := (&Planner{}).turnCap(ctx); got != BudgetWrapupMaxTurns {
		t.Errorf("deadline turnCap with meter = %d, want %d", got, BudgetWrapupMaxTurns)
	}
	// Round plus wrap-up never exceed the cap.
	for turns := 1; turns <= BudgetWrapupMaxTurns; turns++ {
		main, st := finalRoundSettlement(turns, "judge")
		wrap := 0
		if st != nil {
			wrap = st.MaxTurns
			if wrap <= 0 || st.Prompt != "judge" {
				t.Errorf("turns=%d: settlement %+v", turns, st)
			}
		}
		if main < 1 || main+wrap != turns {
			t.Errorf("turns=%d: round %d + wrap-up %d", turns, main, wrap)
		}
	}
}

// A real planner round after a timeout with no budget: the tools are refused by
// name even when the model recalls them, the judgment goes through, and round
// plus wrap-up stay within BudgetWrapupMaxTurns.
func TestPlannerDeadlineFinalRound(t *testing.T) {
	results := map[string]string{}
	var offered []string
	var goalID int64
	provider := &progressProbeProvider{}
	provider.response = func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			for _, s := range req.Tools {
				offered = append(offered, s.Name)
			}
		}
		for _, m := range req.Messages {
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					raw, _ := json.Marshal(b.Content)
					results[b.ToolUseID] = string(raw)
				}
				if strings.Contains(b.Text, "budget is exhausted") {
					t.Error("a deadline round must not say the budget is exhausted")
				}
			}
		}
		name, input := "Bash", any(map[string]any{"command": "id"})
		if call == 2 {
			name, input = "prove_goal", map[string]any{"goal_id": goalID}
		}
		msg := progressTool(name, input)
		msg.Content[0].ID = fmt.Sprintf("call-%d", call)
		return msg, "tool_use", nil
	}
	p, s, id := progressFixture(t, provider)
	goalID, err := s.AddGoal(map[string]any{"text": "second goal"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	p.maxTurns = 0
	ctx := WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(-time.Minute).Unix(), Final: true})
	// As server.deadlineRoundCtx does for a task that also has a budget.
	ledger := NewBudgetLedger(NewBudget(1_000_000, 100), NewBudget(0, 0))
	ctx = WithBudgetRound(ctx, BudgetRound{Meter: ledger.StartPlannerRound(true)})
	if _, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if provider.calls > BudgetWrapupMaxTurns {
		t.Errorf("final round made %d model calls, want at most %d", provider.calls, BudgetWrapupMaxTurns)
	}
	if got := results["call-1"]; !strings.Contains(got, "reached its time limit") {
		t.Errorf("Bash result = %q, want the deadline refusal", got)
	}
	if got := results["call-2"]; got == "" || strings.Contains(got, "Blocked by hook") {
		t.Errorf("prove_goal result = %q, want it executed", got)
	}
	for _, name := range offered {
		if _, known := plannerFinalRoundTable[name]; !known {
			t.Errorf("planner was offered %q, not classified for the final round", name)
		}
	}
}
