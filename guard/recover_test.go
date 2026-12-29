package guard

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// A panic in the pre-tool hook blocks the call, with one "block" audit entry.
// The log names the tool and never carries the command.
func TestPreToolUsePanicBlocks(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	const secret = "hunter2"
	g := New()
	ctx := WithAdvisor(context.Background(), func(context.Context, string, []byte) (string, bool) {
		panic("boom " + secret)
	})
	block, msg := pre(g, ctx, "Bash", `{"command":"echo `+secret+`"}`)
	if !block || !strings.Contains(msg, "safety check failed") {
		t.Fatalf("block=%v msg=%q, want a block", block, msg)
	}
	if audit := g.Audit(); len(audit) != 1 || audit[0].Action != "block" || audit[0].Tool != "Bash" {
		t.Fatalf("audit = %+v, want one block entry", audit)
	}
	if out := logged.String(); !strings.Contains(out, "panic recovered") || !strings.Contains(out, "Bash") || strings.Contains(out, secret) {
		t.Fatalf("log = %s", out)
	}
}

// The union of a wrapper decision and an inner one never lets a timeout run a
// call that a deny rule made human-only.
func TestConsiderKeepsDenyTimeout(t *testing.T) {
	plain := intercept.Decision{Action: "ask", RuleID: 1, TimeoutEnabled: true, TimeoutAction: "allow"}
	denied := intercept.Decision{Action: "ask", RuleID: 2, HumanOnly: true, TimeoutEnabled: true, TimeoutAction: "deny"}
	for name, order := range map[string][]intercept.Decision{
		"plain first":      {plain, denied},
		"human-only first": {denied, plain},
	} {
		var d ruleDecision
		for _, dec := range order {
			d.consider(dec, "Bash", nil, true)
		}
		if !d.dec.HumanOnly || d.dec.TimeoutAction != "deny" {
			t.Errorf("%s: decision = %+v, want human-only timing out to deny", name, d.dec)
		}
	}
}
