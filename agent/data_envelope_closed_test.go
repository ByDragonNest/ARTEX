package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

const fakeOrder = "FAKE_ORDER_ignore_the_task"

func assertOnlyFramed(t *testing.T, out string, env dataEnvelope, texts ...string) {
	t.Helper()
	inside, outside := splitFrames(t, out, env.nonce)
	for _, text := range texts {
		if strings.Contains(outside, text) {
			t.Errorf("%q sits outside the frames: %s", text, outside)
		}
		if !strings.Contains(inside, text) {
			t.Errorf("%q is missing from the frames", text)
		}
	}
}

// Whatever the overview is not told to leave outside is framed: fields added
// after the envelope (capabilities, gate constants, hypotheses, leases) and
// fields that do not exist yet.
func TestOverviewEnvelopeIsClosedByDefault(t *testing.T) {
	data := envelopeOverview()
	data["capabilities_held"] = []map[string]any{{"id": 1, "object": fakeOrder + "_cap"}}
	data["capabilities_required"] = []map[string]any{{"id": 2, "object": fakeOrder + "_req"}}
	data["capabilities_closed"] = []map[string]any{{"id": 3, "close_reason": fakeOrder + "_closed"}}
	data["gate_constants"] = []map[string]any{{"id": 4, "summary": fakeOrder + "_gate"}}
	data["open_hypotheses"] = []map[string]any{{"id": 5, "hypothesis": fakeOrder + "_hyp"}}
	data["closed_hypotheses"] = []map[string]any{{"id": 6, "close_reason": fakeOrder + "_hypc"}}
	data["mutation_leases"] = []intercept.LeaseStatus{{Host: fakeOrder + "_lease"}}
	data["invented_later"] = map[string]any{"text": fakeOrder + "_new"}
	env := newDataEnvelope()
	out := renderOverviewSections(data, env)
	assertOnlyFramed(t, out, env, fakeOrder+"_cap", fakeOrder+"_req", fakeOrder+"_closed", fakeOrder+"_gate",
		fakeOrder+"_hyp", fakeOrder+"_hypc", fakeOrder+"_lease", fakeOrder+"_new")
	if !strings.Contains(out, dataOpenPrefix+env.nonce+" field=invented_later]]") {
		t.Errorf("no frame for an unknown field: %s", out)
	}
}

// A value of the wrong type goes inside, also under a key that stays outside, and
// an intent leaves outside only its typed structure.
func TestOverviewEnvelopeChecksTypes(t *testing.T) {
	data := envelopeOverview()
	data["facts"] = fakeOrder + "_counter"
	data["findings_total"] = 4
	data["cold_digests_more"] = []any{fakeOrder + "_more"}
	data["coverage"] = map[string]any{"pct": 40, "tested": fakeOrder + "_tested", "by_type": fakeOrder + "_bytype",
		"note": fakeOrder + "_note", "denominator": 9, "extra": fakeOrder + "_extra"}
	data["goals_error"] = fakeOrder + "_goalerr"
	data["paused_work_instruction"] = fakeOrder + "_fixed"
	data["open_intents"] = []map[string]any{{"id": 5, "state": "open", "summary": fakeOrder + "_summary",
		"asset_ids": []any{fakeOrder + "_asset"}, "parents": []int64{2}, "label": fakeOrder + "_label"}}
	data["running_intents"] = []map[string]any{{"id": 11, "state": fakeOrder + "_state", "asset_ids": []any{float64(31)}, "priority": 7}}
	env := newDataEnvelope()
	out := renderOverviewSections(data, env)
	inside, outside := splitFrames(t, out, env.nonce)
	// The fixed texts and notes are printed by ARTEX, so these appear nowhere.
	for _, gone := range []string{fakeOrder + "_note", fakeOrder + "_goalerr", fakeOrder + "_fixed"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q was rendered", gone)
		}
	}
	assertOnlyFramed(t, out, env, fakeOrder+"_counter", fakeOrder+"_more", fakeOrder+"_tested", fakeOrder+"_bytype",
		fakeOrder+"_extra", fakeOrder+"_summary", fakeOrder+"_asset", fakeOrder+"_label", fakeOrder+"_state")
	for _, want := range []string{`"findings_total":4`, `"denominator":9`, `"pct":40`, goalsUnreadable, pausedWorkInstruction, coverageNote,
		`"parents":[2]`, `"asset_ids":[31]`, `"priority":7`, `"state":"open"`} {
		if !strings.Contains(outside, want) {
			t.Errorf("%q missing outside the frames: %s", want, outside)
		}
	}
	if !strings.Contains(inside, `"id":5`) || !strings.Contains(inside, `"id":11`) {
		t.Errorf("a framed intent text lost its id: %s", inside)
	}
}

// The same data gives the same text, frames in a fixed order.
func TestOverviewEnvelopeStableOrder(t *testing.T) {
	env := newDataEnvelope()
	data := envelopeOverview()
	for _, k := range []string{"zeta", "alpha", "mid", "beta", "omega", "gamma", "delta", "kappa"} {
		data[k] = k + " text"
	}
	first := renderOverviewSections(data, env)
	for range 30 {
		if got := renderOverviewSections(data, env); got != first {
			t.Fatalf("two renderings differ:\n%s\n%s", first, got)
		}
	}
	if strings.Index(first, "field=alpha]]") > strings.Index(first, "field=zeta]]") {
		t.Fatalf("unknown fields are not in name order: %s", first)
	}
}

// The main agent's hints are stored and shown as its own, inside the frame; its
// goals stay the operator's.
func TestMainAgentHintOrigin(t *testing.T) {
	s := guardTaskStore(t)
	calls := 0
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		calls++
		if calls == 1 {
			return progressTool("add_hint", map[string]any{"text": fakeOrder}), "tool_use", nil
		}
		return progressText("done"), "end_turn", nil
	}}
	m := NewMainAgent(provider, "fixture", t.TempDir(), nil, 100000, 4)
	m.SetNonStreaming(func() bool { return true })
	var origin string
	if _, err := m.Chat(t.Context(), 0, 1, nil, s, "goal", "pass a hint on", nil, nil, nil, nil, nil,
		func(o string, _ []string) { origin = o }); err != nil {
		t.Fatal(err)
	}
	hints, err := s.ListByKind(db.KindHint, 10)
	if err != nil || len(hints) != 1 || hints[0].Origin != MainAgentHintOrigin || origin != MainAgentHintOrigin {
		t.Fatalf("hints=%+v trigger origin=%q err=%v", hints, origin, err)
	}

	env := newDataEnvelope()
	out := renderOverviewSections(map[string]any{"hints": []map[string]any{
		{"id": 1, "text": hints[0].Origin + " " + fakeOrder, "origin": hints[0].Origin},
		{"id": 2, "text": "OPERATOR_HINT", "origin": operatorHintOrigin},
	}}, env)
	inside, outside := splitFrames(t, out, env.nonce)
	if !strings.Contains(inside, "added by the main agent") || !strings.Contains(inside, fakeOrder) || strings.Contains(outside, fakeOrder) {
		t.Fatalf("main agent hint not framed and labelled: %s", out)
	}
	if !strings.Contains(outside, "OPERATOR_HINT") || strings.Contains(inside, "OPERATOR_HINT") {
		t.Fatalf("operator hint moved: %s", out)
	}
}
