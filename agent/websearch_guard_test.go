package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
)

// searchCallProvider asks for one web_search and keeps what comes back.
type searchCallProvider struct {
	captureToolNamesProvider
	calls  int
	result string
}

func (p *searchCallProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	first := p.calls == 1
	if !first {
		raw, _ := json.Marshal(req.Messages)
		p.result = string(raw)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if first {
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "web_search"},
				{Type: llm.SEToolInputJSON, Text: `{"query":"x"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			} {
				yield(ev, nil)
			}
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

// R8B-2: a search proxy that cannot be used never lets a search go out directly.
func TestUnusableSearchProxyFailsTheSearch(t *testing.T) {
	for _, proxy := range []string{"127.0.0.1:1080", "u:secretpw@127.0.0.1:1080", "ftp://not a proxy"} {
		p := &searchCallProvider{}
		s := newSession(agentcore.Options{Provider: p, EnableWebSearch: true, WebSearchProxy: proxy,
			PermissionMode: permission.ModeBypass, MaxTurns: 3})
		for _, err := range s.Prompt(context.Background(), "search") {
			if err != nil {
				t.Fatal(err)
			}
		}
		if !strings.Contains(p.result, "no request was sent") || strings.Contains(p.result, "secretpw") {
			t.Fatalf("%q: %s", proxy, p.result)
		}
	}
}
