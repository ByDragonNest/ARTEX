package agent

import (
	"strings"
	"testing"
)

func TestRenderOmittedTriggers(t *testing.T) {
	got := renderTriggers([]TriggerEvent{{Kind: "omitted", Omitted: &OmittedTriggers{Intents: []int64{3}, Findings: []int64{7, 9}, Callbacks: 2, Other: 1}}},
		newDataEnvelope(), triggerLookup{})
	for _, want := range []string{"queue reached its limit", "completed intents #3", "finding nodes #7, #9", "2 out-of-band", "1 other"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing from %q", want, got)
		}
	}
}
