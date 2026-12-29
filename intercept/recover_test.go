package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

// truncatedWrappers end on an option that takes a value: each made the
// stateful analysis slice past the end of the command.
var truncatedWrappers = []string{
	"env -u",
	"timeout -k",
	"nice -n",
	"sudo -u",
	"stdbuf -o",
	"adb shell -e",
	"adb shell run-as com.example.app --user",
}

func statefulTestContext() context.Context {
	return WithStatefulActor(WithStatefulGuard(context.Background(), NewStatefulTargetGuard()), "task-1", 1)
}

func TestStatefulTruncatedWrapper(t *testing.T) {
	t.Setenv(StatefulGuardEnv, "on")
	for _, wrapper := range truncatedWrappers {
		ctx := statefulTestContext()
		for _, cmd := range []string{wrapper, `python3 -c 'import os; os.system("` + wrapper + `")'`} {
			// A recovered panic is an error too, so nil means no panic.
			if err := CheckStatefulTool(ctx, "Bash", bashInput(cmd), "", ""); err != nil {
				t.Errorf("%q: %v", cmd, err)
			}
			if err := CheckStatefulBaseline(ctx, "Bash", bashInput(cmd), "", ""); err != nil {
				t.Errorf("baseline check of %q: %v", cmd, err)
			}
		}
		// The rendered command of a custom tool.
		if err := CheckStatefulTool(ctx, "my_tool", nil, wrapper, ""); err != nil {
			t.Errorf("custom tool %q: %v", wrapper, err)
		}
		// The truncated part hides nothing that comes before it.
		cmd := "curl -X POST https://h.lab/ ; " + wrapper
		if err := CheckStatefulTool(ctx, "Bash", bashInput(cmd), "", ""); err == nil || !strings.Contains(err.Error(), "baseline required") {
			t.Errorf("%q: got %v, want the baseline refusal", cmd, err)
		}
	}
}

// A panic in a stateful check refuses the call and records no baseline. The log
// names the tool and never carries the input.
func TestStatefulPanicFailsClosed(t *testing.T) {
	t.Setenv(StatefulGuardEnv, "on")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	const secret = "hunter2"
	input := json.RawMessage(`{"command":"curl -u admin:` + secret + ` https://h.lab/"}`)
	for name, run := range map[string]func(context.Context) error{
		"CheckStatefulTool": func(ctx context.Context) error {
			return CheckStatefulTool(ctx, "Bash", input, "", "")
		},
		"CheckStatefulBaseline": func(ctx context.Context) error {
			return CheckStatefulBaseline(ctx, "Bash", input, "", "")
		},
		"RecordStatefulReadOnly": func(ctx context.Context) error {
			RecordStatefulReadOnly(ctx, "Bash", input, "", "")
			return nil
		},
	} {
		logged.Reset()
		g := NewStatefulTargetGuard()
		g.SetClock(func() time.Time { panic("boom " + secret) })
		err := run(WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1))
		if name != "RecordStatefulReadOnly" && err == nil {
			t.Errorf("%s: a panic let the call through", name)
		}
		if len(g.baselines) != 0 {
			t.Errorf("%s: recorded a baseline: %v", name, g.baselines)
		}
		if out := logged.String(); !strings.Contains(out, "panic recovered") || !strings.Contains(out, "Bash") || strings.Contains(out, secret) {
			t.Errorf("%s: log = %s", name, out)
		}
	}
}

// FuzzStatefulClassify reads arbitrary commands without the recovery of the
// stateful checks, so a panic fails the test.
func FuzzStatefulClassify(f *testing.F) {
	for _, wrapper := range truncatedWrappers {
		f.Add(wrapper)
		f.Add(`bash -c '` + wrapper + `'`)
		f.Add(`python3 -c 'import os; os.system("` + wrapper + `")'`)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		_, _ = classifyHTTPActionDetailed("Bash", bashInput(cmd), "", "")
		_, _ = classifyHTTPActionDetailed("my_tool", nil, cmd, "")
	})
}
