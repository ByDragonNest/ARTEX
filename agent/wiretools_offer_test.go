package agent

import (
	"context"
	"slices"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func toolNames(tools []actool.CoreTool) []string {
	var out []string
	for _, t := range tools {
		out = append(out, t.Name())
	}
	return out
}

// The raw HTTP tools are offered only with a recorder and a sandbox policy.
func TestWireToolsOfferedOnlyWhenUsable(t *testing.T) {
	for _, c := range []struct {
		recorder, sandbox bool
	}{{false, false}, {true, false}, {false, true}, {true, true}} {
		ctx := context.Background()
		if c.recorder {
			ctx = WithWireRecorder(ctx, &fakeWireRecorder{})
		}
		if c.sandbox {
			ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "7"})
		}
		got := toolNames(withWireTools(ctx, NewToolSet(nil, "worker"), nil))
		offered := slices.Contains(got, "RawHTTP") && slices.Contains(got, "RaceHTTP")
		if want := c.recorder && c.sandbox; offered != want || !want && len(got) != 0 {
			t.Errorf("recorder=%v sandbox=%v: tools %v", c.recorder, c.sandbox, got)
		}
	}
}
