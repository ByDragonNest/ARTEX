package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// workerWrapupTable says for every tool a worker can be offered whether its
// wrap-up may call it. A tool missing here fails the test: decide first.
var workerWrapupTable = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true, "update_finding_report": true,
	"record_coverage": true, "save_task_credential": true,
	"ingest_bbot": true, "ingest_scan_output": true, "ingest_android_surface": true,
	"list_findings": true, "node_detail": true, "traffic_search": true, "traffic_get": true,
	"Compress": true,

	"network_access": false, "get_intent_context": false, "list_assets": false,
	"list_task_credentials": false, "ghidra_status": false, "ghidra_analyze": false, "ghidra_job": false,
	"ghidra_functions": false, "ghidra_decompile": false, "ghidra_strings": false,
	"ghidra_attack_surface": false, "search_all_worker_traces": false, "get_worker_trace": false,
	"knowledge_lookup": false, "lease_status": false, "wait_for_lease": false, "task_brief": false,
	"RawHTTP": false, "RaceHTTP": false, "WebFetch": false, "web_search": false,
	"Bash": false, "Read": false, "Write": false, "Edit": false, "LS": false, "sleep": false,
	"shell_open": false, "shell_send": false, "TodoWrite": false, "TaskOutput": false,
	"TaskStop": false, "TaskList": false, "Monitor": false,
	"SearchExtraTools": false, "ExecuteExtraTool": false,
}

func TestWorkerWrapupToolTable(t *testing.T) {
	tsx := NewToolSet(nil, "worker")
	var names []string
	for _, tl := range append(tsx.WorkerTools(), tsx.rawHTTPTool(), tsx.raceHTTPTool()) {
		names = append(names, tl.Name())
	}
	for _, tl := range defaultToolsExcept(t.TempDir(), "MultiEdit", "Glob", "Grep") {
		names = append(names, tl.Name())
	}
	for name := range workerWrapupTable {
		names = append(names, name)
	}
	for name := range workerWrapupTools {
		names = append(names, name)
	}
	g := newWrapupGate(workerWrapupTools)
	g.on.Store(true)
	for _, name := range names {
		allowed, known := workerWrapupTable[name]
		if !known {
			t.Errorf("worker tool %q is not classified for the wrap-up", name)
		} else if g.refuses(name) == allowed {
			t.Errorf("wrap-up refuses(%q) = %v, want %v", name, allowed, !allowed)
		}
	}
	// An ordinary planner round may still dispatch and note its chain.
	p := newWrapupGate(plannerWrapupTools)
	p.on.Store(true)
	for name, final := range plannerFinalRoundTable {
		want := final || name == "add_intent" || name == "TodoWrite" || name == "report_planning_wait"
		if p.refuses(name) == want {
			t.Errorf("planner round wrap-up refuses(%q) = %v, want %v", name, want, !want)
		}
	}
}

// The signal the gate relies on: the SDK puts the marked prompt in the request.
// The turn and duration fallback is off here, so a norma that injects the
// wrap-up differently turns this test red.
func TestWrapupGateSeesTheSDKPrompt(t *testing.T) {
	for name, st := range map[string]*harness.Settlement{
		"prompt":    {Prompt: "wrap up", MaxTurns: 1},
		"by reason": {Prompt: "wrap up", MaxTurns: 1, PromptByReason: map[harness.TerminalReason]string{harness.ReasonMaxTurns: "out of turns"}},
	} {
		t.Run(name, func(t *testing.T) {
			noop := actool.Build(actool.Spec{Name: "noop", Schema: map[string]any{"type": "object"},
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					return actool.Text("ok"), nil
				}})
			g := newWrapupGate(map[string]bool{})
			var seen []bool
			model := &wrapupScript{onCall: func(llm.CompletionRequest) []llm.ContentBlock {
				seen = append(seen, g.on.Load())
				return []llm.ContentBlock{toolUse(len(seen), "noop", `{}`)}
			}}
			opts := agentcore.Options{Provider: wrapupProvider{Provider: model, gate: g}, Tools: []actool.CoreTool{noop},
				PermissionMode: permission.ModeBypass, NonStreaming: true, MaxTurns: 1, Settlement: st}
			g.prepare(st, opts.Tools, 0, 0)
			s := newSession(opts)
			defer s.Close()
			for range s.Prompt(t.Context(), "go") {
			}
			if !slices.Equal(seen, []bool{false, true}) {
				t.Fatalf("gate on at each model call = %v, want [false true]", seen)
			}
		})
	}
}

// Without the mark, the run's own turns and duration still close the gate.
func TestWrapupGateFallback(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("no mark here")}}
	g := newWrapupGate(workerWrapupTools)
	g.prepare(nil, nil, 2, 0)
	p := wrapupProvider{Provider: &wrapupScript{onCall: func(llm.CompletionRequest) []llm.ContentBlock {
		return []llm.ContentBlock{toolUse(1, "Bash", `{}`)}
	}}, gate: g}
	for i, want := range []bool{false, false, true} {
		_, _, _, _ = p.Complete(t.Context(), req)
		if got := g.refuses("Bash"); got != want {
			t.Fatalf("turn fallback after call %d: refuses = %v, want %v", i+1, got, want)
		}
	}
	d := newWrapupGate(workerWrapupTools)
	d.prepare(nil, nil, 0, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if !d.refuses("Bash") || d.refuses("record_fact") {
		t.Fatal("duration fallback: Bash must be refused, record_fact not")
	}
}

// Past the budget too, the stricter list wins and the refusal counts for the meter.
func TestWrapupGateAndBudgetStricterListWins(t *testing.T) {
	m := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 1)).StartIntent()
	m.Record(llm.Usage{InputTokens: 1})
	g := newWrapupGate(workerWrapupTools)
	g.on.Store(true)
	h := wrapupHooks{inner: passHooks{}, gate: g, meter: m, refusal: WorkerWrapupRefusal}
	if ok, msg, _ := h.PreToolUse(t.Context(), "Bash", nil); !ok || msg != WorkerBudgetWrapup || !m.refused {
		t.Fatalf("Bash past the budget = (%v, %q) refused=%v", ok, msg, m.refused)
	}
	m.refused = false
	// save_task_credential is in the wrap-up list, not in the budget one: it
	// reaches the host hook, which refuses it.
	if ok, _, _ := h.PreToolUse(t.Context(), "save_task_credential", nil); ok || m.refused {
		t.Fatal("a wrap-up tool must reach the host hooks")
	}
}

// wrapupScript is a non-streaming model that asks for the blocks onCall returns.
type wrapupScript struct {
	onCall func(llm.CompletionRequest) []llm.ContentBlock
}

func (p *wrapupScript) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	blocks := p.onCall(req)
	stop := "tool_use"
	if len(blocks) == 0 {
		blocks, stop = []llm.ContentBlock{{Type: llm.BlockText, Text: "done"}}, "end_turn"
	}
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}, stop, llm.Usage{}, nil
}

func (p *wrapupScript) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}

func toolUse(n int, name, input string) llm.ContentBlock {
	return llm.ContentBlock{Type: llm.BlockToolUse, ID: fmt.Sprintf("wrap-%d-%s", n, name), Name: name, Input: []byte(input)}
}

// toolResults collects the tool results the model was shown, by tool_use id.
func toolResults(into map[string]string, req llm.CompletionRequest) {
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				raw, _ := json.Marshal(b.Content)
				into[b.ToolUseID] = string(raw)
			}
		}
	}
}

type wrapupWireRecorder struct{}

func (wrapupWireRecorder) RecordWireExchange(traffic.WireExchange) (string, error) { return "1", nil }

// A real worker run out of turns: in the wrap-up the model recalls WebFetch,
// RawHTTP and an MCP tool, directly and through ExecuteExtraTool. All are
// refused and nothing reaches the target; record_fact goes through.
func TestWorkerWrapupRefusesRecalledTools(t *testing.T) {
	var targetHits, mcpCalls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
	defer target.Close()
	mcp := actool.Build(actool.Spec{Name: "mcp__x__y", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			mcpCalls.Add(1)
			return actool.Text("called"), nil
		}})
	before := ToolAugment()
	t.Cleanup(func() { SetToolAugment(before) })
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{mcp}, DeferredInfo{Deferred: []string{"mcp__x__y"}, Unlock: actool.NewUnlockSet("mcp__x__y")}, nil
	})

	f := newSessionFixture(t)
	results := map[string]string{}
	var offered, inWrapup []string
	calls := 0
	model := &wrapupScript{onCall: func(req llm.CompletionRequest) []llm.ContentBlock {
		calls++
		toolResults(results, req)
		var names []string
		for _, s := range req.Tools {
			names = append(names, s.Name)
		}
		switch calls {
		case 1:
			offered = names
			return []llm.ContentBlock{toolUse(calls, "list_findings", `{}`)}
		case 2:
			inWrapup = names
			url := fmt.Sprintf(`{"url":%q}`, target.URL)
			return []llm.ContentBlock{
				toolUse(calls, "WebFetch", url),
				toolUse(calls, "RawHTTP", url),
				toolUse(calls, "mcp__x__y", `{}`),
				toolUse(calls, "ExecuteExtraTool", `{"tool_name":"mcp__x__y","params":{}}`),
				toolUse(calls, "record_fact", `{"summary":"wrap-up fact","evidence":"fixture","checkpoint":"recorded"}`),
			}
		}
		return nil
	}}
	w := NewWorker(model, "test-model", t.TempDir(), nil, 0, 1)
	w.SetNonStreaming(func() bool { return true })
	// RawHTTP is offered only with a recorder and a sandbox run.
	ctx := WithSandboxRunInfo(WithWireRecorder(t.Context(), wrapupWireRecorder{}), SandboxRunInfo{TaskID: "7"})
	if _, _, err := w.Execute(ctx, "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"WebFetch", "RawHTTP", "mcp__x__y", "ExecuteExtraTool"} {
		if got := results["wrap-2-"+name]; !strings.Contains(got, "wrapping up") {
			t.Errorf("%s in the wrap-up = %q, want the wrap-up refusal", name, got)
		}
	}
	if got := results["wrap-2-record_fact"]; got == "" || strings.Contains(got, "Blocked by hook") {
		t.Errorf("record_fact in the wrap-up = %q, want it executed", got)
	}
	if targetHits.Load() != 0 || mcpCalls.Load() != 0 {
		t.Errorf("the target got %d requests and the MCP tool %d calls", targetHits.Load(), mcpCalls.Load())
	}
	for _, name := range offered {
		if _, known := workerWrapupTable[name]; !known && !strings.HasPrefix(name, "mcp__") {
			t.Errorf("worker was offered %q, not classified for the wrap-up", name)
		}
	}
	if len(inWrapup) == 0 {
		t.Fatal("no wrap-up request seen")
	}
	for _, name := range inWrapup {
		if !workerWrapupTools[name] {
			t.Errorf("the wrap-up request still offers %q", name)
		}
	}
}

// A planner round out of turns keeps add_intent and TodoWrite, not Bash.
func TestPlannerRoundWrapupKeepsDispatch(t *testing.T) {
	results := map[string]string{}
	calls := 0
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", nil
	}}
	provider.response = func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		calls++
		toolResults(results, req)
		var blocks []llm.ContentBlock
		switch calls {
		case 1:
			blocks = []llm.ContentBlock{toolUse(calls, "list_goals", `{}`)}
		case 2:
			blocks = []llm.ContentBlock{
				toolUse(calls, "Bash", `{"command":"id"}`),
				toolUse(calls, "add_intent", `{"summary":"Compare the two supplied fixture observations"}`),
				toolUse(calls, "TodoWrite", `{"todos":[{"content":"next","status":"pending","activeForm":"next"}]}`),
			}
		default:
			return progressText("done"), "end_turn", nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: blocks}, "tool_use", nil
	}
	p, s, id := progressFixture(t, provider)
	p.maxTurns = 1
	if _, _, err := p.Plan(t.Context(), id, nil, s, "comparison", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := results["wrap-2-Bash"]; !strings.Contains(got, "wrapping up") {
		t.Errorf("Bash in the wrap-up = %q, want refused", got)
	}
	for _, name := range []string{"add_intent", "TodoWrite"} {
		if got := results["wrap-2-"+name]; got == "" || strings.Contains(got, "Blocked by hook") {
			t.Errorf("%s in the wrap-up = %q, want it executed", name, got)
		}
	}
}
