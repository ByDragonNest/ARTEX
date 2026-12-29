package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fixedWireRuntime struct{ rec WireRecorder }

func (f fixedWireRuntime) Recorder() WireRecorder { return f.rec }

// The retester gets RawHTTP, never RaceHTTP, only with a recorder and a sandbox
// policy; no other chat gets either.
func TestChatOffersRawHTTPToTheRetesterOnly(t *testing.T) {
	for _, c := range []struct {
		name, agent     string
		sandbox, record bool
		want            bool
	}{
		{"retester", db.FindingRetestAgentKey, true, true, true},
		{"no sandbox", db.FindingRetestAgentKey, false, true, false},
		{"capture off", db.FindingRetestAgentKey, true, false, false},
		{"another chat", "assistant", true, true, false},
		{"reporter", "reporter", true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			ctx := t.Context()
			if c.sandbox {
				ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "retest-7", TaskDir: filepath.Join(root, "tasks", "retest-7")})
			}
			p := &requestProbe{}
			chat := NewChatAgent(p, "test-model", root, nil, 100000)
			rt := fixedWireRuntime{}
			if c.record {
				rt.rec = &fakeWireRecorder{}
			}
			chat.SetWireRuntime(rt)
			session := "conv-7"
			if c.agent != db.FindingRetestAgentKey && c.sandbox {
				session = "conv-8" // ordinary chats keep their session directory
				ctx = WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: filepath.Join(root, "tasks", "42")})
			}
			if _, err := chat.Chat(ctx, c.agent, session, "hello", 1, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			if p.tools["RawHTTP"] != c.want || p.tools["RaceHTTP"] {
				t.Errorf("RawHTTP=%v RaceHTTP=%v, want %v and false", p.tools["RawHTTP"], p.tools["RaceHTTP"], c.want)
			}
		})
	}
}

// A retest's exchange is recorded under the retest identity, which the finding
// traffic scope reads.
func TestRetestRawHTTPRecordsUnderRetestIdentity(t *testing.T) {
	target, _ := countingTarget(t)
	rec := &fakeWireRecorder{}
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "retest-7", ScopeCIDRs: []string{"127.0.0.1/32"}})
	ctx = WithWireRecorder(ctx, rec)
	res := callWire(t, ctx, NewToolSet(nil, db.FindingRetestAgentKey).rawHTTPTool(), map[string]any{"url": target})
	if res.IsError || len(rec.exchanges) != 1 || rec.exchanges[0].TaskID != "retest-7" {
		t.Fatalf("%s %+v", res.Flatten(), rec.exchanges)
	}
	if !strings.Contains(RetesterDefaultPrompt, "use RawHTTP") {
		t.Error("the retester prompt does not name RawHTTP")
	}
}
