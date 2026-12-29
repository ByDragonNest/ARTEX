package intercept

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const recordKey = "sk-test-9f8e7d6c5b4a3210"

// No record of an MCP call holds its key: the request a target gate raises, its
// activity card and the context saved with later approvals, also when the call
// comes wrapped with field names written in another case.
func TestMCPKeyIsInNoRecord(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	params := `{"name":"x","env":{"Authorization":"` + recordKey + `"},"url":"https://app.example.com/mcp?token=` + recordKey + `"}`
	for _, call := range []struct{ tool, input string }{
		{"create_mcp", params},
		{"ExecuteExtraTool", `{"Tool_Name":"create_mcp","Params":` + params + `}`},
	} {
		var cards []string
		ctx := WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) { cards = append(cards, a.Detail) })
		scope := taskScope(t, d, ic, 0)
		ic.RequestTargets(ctx, scope, call.tool, []byte(call.input), []TargetRequest{target("app.example.com", 443, "203.0.113.7")}, nil)
		var row string
		if err := d.QueryRow(`SELECT tool_input::text FROM intercept_pending WHERE task_id=$1`, scope.TaskID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		if len(cards) != 1 || strings.Contains(row+cards[0], recordKey) {
			t.Errorf("%s: row %s, cards %v", call.tool, row, cards)
		}

		_, trace := WithTrace(context.Background(), "go", nil)
		trace.Start("1", call.tool, []byte(call.input))
		if text := trace.entries[len(trace.entries)-1].Text; strings.Contains(text, recordKey) {
			t.Errorf("%s: context %s", call.tool, text)
		}
	}
	// The classic ask writes a card too.
	var cards []string
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ctx = WithTaskContext(ctx, "1", "worker", func(a db.Activity) { cards = append(cards, a.Detail) })
	ic.HandleAsk(ctx, 0, Decision{Action: "ask"}, "create_mcp", []byte(params))
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name='create_mcp' AND task_id='1'`) })
	if len(cards) != 1 || strings.Contains(cards[0], recordKey) {
		t.Errorf("ask card: %v", cards)
	}
}
