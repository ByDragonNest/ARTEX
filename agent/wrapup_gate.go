package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"iter"
	"log"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// The SDK's wrap-up only hides Settlement.DisabledTools from the request: a tool
// recalled from memory, or reached through ExecuteExtraTool, still runs. The gate
// below refuses it in the tool hook once the wrap-up has started. The SDK reports
// no such moment, so the run's wrap-up prompt carries a random mark that the
// provider wrapper looks for; turns and duration counted here are the fallback.

// workerWrapupTools is all a wrapping-up worker may call: write-back tools and the
// local reads they cite. A tool not listed here is refused, a new one too.
var workerWrapupTools = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true, "update_finding_report": true,
	"record_coverage": true, "save_task_credential": true,
	"ingest_bbot": true, "ingest_scan_output": true, "ingest_android_surface": true,
	"list_findings": true, "node_detail": true, "traffic_search": true, "traffic_get": true,
	noaCompressTool: true,
}

// plannerWrapupTools is the same for an ordinary planner round, which wraps up to
// dispatch what it already figured out. A final round keeps plannerFinalTools.
var plannerWrapupTools = func() map[string]bool {
	m := maps.Clone(plannerFinalTools)
	m["add_intent"], m["TodoWrite"], m["report_planning_wait"], m[noaCompressTool] = true, true, true, true
	return m
}()

// noaCompressTool only rewrites the run's own context (experimental noa engine).
const noaCompressTool = "Compress"

// sdkToolNames are added to a session by the SDK, so they are not in Options.Tools.
var sdkToolNames = []string{"web_search", "SearchExtraTools", "ExecuteExtraTool", "TodoWrite",
	"TaskOutput", "TaskStop", "TaskList", "Monitor", "AskUserQuestion"}

// WorkerWrapupRefusal and PlannerWrapupRefusal are returned in place of a tool
// call the wrap-up may not make.
const (
	WorkerWrapupRefusal  = platformControlBanner + " This run is wrapping up and this tool is not available any more; the call was not executed. Write back what you identified but have not persisted yet (insert_assets, record_fact, report_finding), then, in a single standalone sentence of plain text, summarize what you did and your key conclusions."
	PlannerWrapupRefusal = platformControlBanner + " This planning round is wrapping up and this tool is not available any more; the call was not executed. Record what this round already figured out (add_intent, prove_goal, TodoWrite), then finish."
)

// wrapupGate is the wrap-up state of one run. Once on it stays on.
type wrapupGate struct {
	allowed map[string]bool
	mark    string

	// The fallback: the run's own caps (0 = none), set by start before the run.
	maxTurns  int
	maxDur    time.Duration
	startedAt time.Time

	toolTurns atomic.Int64
	on        atomic.Bool
}

func newWrapupGate(allowed map[string]bool) *wrapupGate {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return &wrapupGate{allowed: allowed, mark: "artex-wrapup-" + hex.EncodeToString(b[:])}
}

// prepare marks the settlement's prompts, hides every offered tool the wrap-up may
// not call, and records the run's caps. s is nil when the run has no wrap-up.
func (g *wrapupGate) prepare(s *harness.Settlement, tools []actool.CoreTool, maxTurns int, maxDur time.Duration) {
	g.maxTurns, g.maxDur, g.startedAt = maxTurns, maxDur, time.Now()
	if s == nil {
		return
	}
	mark := func(p string) string {
		if p == "" {
			return p // an empty prompt keeps the settlement off
		}
		return p + "\n\n(Wrap-up reference: " + g.mark + ")"
	}
	s.Prompt = mark(s.Prompt)
	byReason := maps.Clone(s.PromptByReason)
	for k, v := range byReason {
		byReason[k] = mark(v)
	}
	s.PromptByReason = byReason
	names := append([]string(nil), sdkToolNames...)
	for _, t := range tools {
		names = append(names, t.Name())
	}
	s.DisabledTools = nil
	for _, n := range names {
		if !g.allowed[n] {
			s.DisabledTools = append(s.DisabledTools, n)
		}
	}
}

func (g *wrapupGate) timeUp() bool { return g.maxDur > 0 && time.Since(g.startedAt) >= g.maxDur }

// refuses reports whether tool is refused now.
func (g *wrapupGate) refuses(tool string) bool {
	return (g.on.Load() || g.timeUp()) && !g.allowed[tool]
}

// observe runs before each model call.
func (g *wrapupGate) observe(req llm.CompletionRequest) {
	if g.on.Load() {
		return
	}
	for _, m := range req.Messages {
		if m.Role != llm.RoleUser {
			continue
		}
		for _, b := range m.Content {
			if b.Type == llm.BlockText && strings.Contains(b.Text, g.mark) {
				g.on.Store(true)
				return
			}
		}
	}
	if (g.maxTurns > 0 && g.toolTurns.Load() >= int64(g.maxTurns)) || g.timeUp() {
		log.Printf("[wrapup] the run used up its turns or duration but the wrap-up prompt is not in the request; closing the tool gate anyway")
		g.on.Store(true)
	}
}

// wrapupProvider shows the gate every request and counts the turns that called tools.
type wrapupProvider struct {
	llm.Provider
	gate *wrapupGate
}

func (p wrapupProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.gate.observe(req)
	m, stop, u, err := p.Provider.Complete(ctx, req)
	if err == nil && len(m.ToolUses()) > 0 {
		p.gate.toolTurns.Add(1)
	}
	return m, stop, u, err
}

func (p wrapupProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.gate.observe(req)
		called := false
		for ev, err := range p.Provider.Stream(ctx, req) {
			called = called || ev.Type == llm.SEToolUseStart
			if err != nil {
				called = false
			}
			if !yield(ev, err) {
				return
			}
		}
		if called {
			p.gate.toolTurns.Add(1)
		}
	}
}

// wrapupHooks refuses what the gate refuses, before the host hooks: a refused call
// never reaches steering or the approval gate. meter is the worker's run budget:
// past it, a tool the budget also refuses is counted and answered as a budget
// refusal, so the stricter of the two lists applies.
type wrapupHooks struct {
	inner   harness.HookRunner
	gate    *wrapupGate
	meter   *IntentMeter
	refusal string
}

func (h wrapupHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.gate.refuses(name) {
		if h.meter != nil && h.meter.Exhausted() && BudgetWrapupBlocks(name) {
			h.meter.ToolRefused()
			return true, WorkerBudgetWrapup, nil
		}
		return true, h.refusal, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h wrapupHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h wrapupHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
