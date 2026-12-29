package guard

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

// Creating a scan on an external platform waits for a person with Turbo on,
// with the gate off and with a saved tool list without it, called directly or
// through ExecuteExtraTool; listing its assets asks nothing.
func TestExternalScanAlwaysWaitsForAPerson(t *testing.T) {
	g := newGateDB(t)
	guard := NewWithInterceptor(g.ic)
	if err := g.ic.SetEnabledTools([]string{"Bash"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.d.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`) })
	plain := intercept.WithTaskContext(context.Background(), g.task, "worker", nil)
	const input = `{"name":"n","node":["a"],"targetSource":"general","target":"example.com"}`
	rows := 0
	for _, c := range []struct {
		name, tool, input string
		ctx               context.Context
	}{
		{"gate off", "mcp__ScopeSentry__create_scan_task", input, plain},
		{"wrapped, gate off", "ExecuteExtraTool", `{"tool_name":"mcp__other__create_scan_task","params":` + input + `}`, plain},
		{"gate and Turbo on", "ExecuteExtraTool", `{"tool_name":"mcp__scopesentry__create_scan_task","params":` + input + `}`, g.turboCtx(400 * time.Millisecond)},
	} {
		ctx, cancel := context.WithTimeout(c.ctx, 500*time.Millisecond)
		block, _ := pre(guard, ctx, c.tool, c.input)
		cancel()
		all := g.rows()
		if !block || len(all) <= rows {
			t.Fatalf("%s: block=%v rows=%+v", c.name, block, all)
		}
		for _, r := range all[rows:] {
			if r.status == "allowed" {
				t.Fatalf("%s: allowed: %+v", c.name, r)
			}
		}
		rows = len(all)
	}
	if block, msg := pre(guard, plain, "mcp__ScopeSentry__list_assets", `{"asset_type":"asset"}`); block {
		t.Fatalf("list_assets blocked: %s", msg)
	}
	if len(g.rows()) != rows {
		t.Fatal("list_assets asked")
	}
}
