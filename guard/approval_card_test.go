package guard

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A call the guard blocks after its card was written, before anyone was asked,
// approves nothing later.
func TestBlockedCallLeavesNoApprovalCard(t *testing.T) {
	for tool, input := range map[string]string{
		"update_mcp":                `{"id":1}`,
		intercept.AssetDeletionTool: `{"host":"a.example"}`,
	} {
		ic := intercept.New(nil)
		ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "[built-in] Approval: " + tool, Enabled: true,
			MatchTarget: "tool_name", MatchType: "string", Pattern: tool, Action: "ask"}})
		ic.SetApprovalNote(func(string, []byte) (string, string) { return "note", "shown" })
		g := NewWithInterceptor(ic)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if block, _, _ := g.Hooks().PreToolUse(ctx, tool, []byte(input)); !block {
			t.Fatalf("%s: not blocked", tool)
		}
		if ic.ConsumeApproval(tool, "shown") {
			t.Errorf("%s: the card of a blocked call still counts", tool)
		}
	}
}

// brokenContext panics on every value lookup once armed.
type brokenContext struct {
	context.Context
	armed *bool
}

func (c brokenContext) Value(key any) any {
	if *c.armed {
		panic("broken context")
	}
	return c.Context.Value(key)
}

// A check that panics after the card was written blocks the call, which then
// approves nothing.
func TestPanicAfterCardLeavesNoApproval(t *testing.T) {
	for tool, input := range map[string]string{
		"update_mcp":                `{"id":1}`,
		intercept.AssetDeletionTool: `{"host":"a.example"}`,
	} {
		ic := intercept.New(nil)
		ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "[built-in] Approval: " + tool, Enabled: true,
			MatchTarget: "tool_name", MatchType: "string", Pattern: tool, Action: "ask"}})
		armed := false
		ic.SetApprovalNote(func(string, []byte) (string, string) { armed = true; return "note", "shown" })
		ctx := brokenContext{context.Background(), &armed}
		block, msg, _ := NewWithInterceptor(ic).Hooks().PreToolUse(ctx, tool, []byte(input))
		if !block || !strings.Contains(msg, "safety check failed") {
			t.Fatalf("%s: block=%v %q", tool, block, msg)
		}
		if ic.ConsumeApproval(tool, "shown") {
			t.Errorf("%s: the card of a call that panicked counts", tool)
		}
	}
}
