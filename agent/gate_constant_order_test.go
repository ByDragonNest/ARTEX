package agent

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// orderLookup records when the detector reads the capture store.
type orderLookup struct{ calls *[]string }

func (l orderLookup) ProbeMark() (int64, error) {
	*l.calls = append(*l.calls, "mark")
	return 0, nil
}

func (l orderLookup) ProbeResponse(int64, string, int, int64) (int, int64, string, []string, error) {
	*l.calls = append(*l.calls, "response")
	return 0, 0, "", nil, nil
}

// The mark must be taken before the tool runs, or its own exchanges would fall
// before it. The SDK guarantees this by yielding the tool_use event first; no
// real model or command is used.
func TestGateConstantMarkPrecedesExecution(t *testing.T) {
	var calls []string
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "probe-call", ToolName: "OrderProbe"},
				{Type: llm.SEToolInputJSON, Text: `{"url":"https://app.example/a"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	probe := tool.Build(tool.Spec{Name: "OrderProbe", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			calls = append(calls, "run")
			return tool.Text("ok"), nil
		},
	})
	ctx := WithGateConstantHooks(t.Context(), GateConstantHooks{Traffic: orderLookup{&calls}, TaskID: 1})
	if _, _, err := captureRun(ctx, agentcore.Options{Provider: provider, Tools: []tool.CoreTool{probe},
		PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 2}, "probe", nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"mark", "run", "response"}; !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}
