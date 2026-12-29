package guard

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

// D-43: deleting assets waits for a person, called directly or through
// ExecuteExtraTool, with Turbo on, with a user allow rule and in the target-only
// guard; a deny rule refuses it; no answer refuses it whatever the rule says.
func TestAssetDeletionAlwaysWaitsForAPerson(t *testing.T) {
	g := newGateDB(t)
	full, targetOnly := NewWithInterceptor(g.ic), NewTargetOnly(g.ic)
	if _, err := g.d.Exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message)
VALUES ('d43 user allow', true, 999, 'tool_name', 'regex', 'delete_assets|ExecuteExtraTool', 'allow', '')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.d.Exec(`DELETE FROM intercept_rules WHERE name LIKE 'd43 %'`) })
	if err := g.ic.SetEnabledTools([]string{"delete_assets_by_host", "ExecuteExtraTool"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.d.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`) })
	g.ic.Invalidate()

	const direct = `{"host":"example.com"}`
	const wrapper = `{"tool_name":"delete_assets_by_host","params":{"host":"example.com"}}`
	plain := intercept.WithTaskContext(context.Background(), g.task, "worker", nil)
	rows := 0
	held := func(name string, guard *Guard, ctx context.Context, tool, input string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		block, _ := pre(guard, ctx, tool, input)
		all := g.rows()
		if !block || len(all) <= rows {
			t.Fatalf("%s: block=%v rows=%+v", name, block, all)
		}
		for _, r := range all[rows:] {
			if r.status == "allowed" {
				t.Fatalf("%s: allowed: %+v", name, r)
			}
		}
		rows = len(all)
	}
	held("direct, allow rule", full, plain, "delete_assets_by_host", direct)
	held("wrapped, allow rule", full, plain, "ExecuteExtraTool", wrapper)
	held("direct, Turbo", full, g.turboCtx(400*time.Millisecond), "delete_assets_by_host", direct)
	held("wrapped, Turbo", full, g.turboCtx(400*time.Millisecond), "ExecuteExtraTool", wrapper)
	held("target-only", targetOnly, plain, "delete_assets_by_host", direct)
	held("target-only, wrapped", targetOnly, plain, "ExecuteExtraTool", wrapper)

	// A timeout that the operator set to allow still refuses this call.
	if _, err := g.d.Exec(`UPDATE intercept_rules SET timeout_enabled=true, timeout_seconds=1, timeout_action='allow' WHERE name='[built-in] Asset deletion'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = g.d.Exec(`UPDATE intercept_rules SET timeout_enabled=false, timeout_seconds=60, timeout_action='deny' WHERE name='[built-in] Asset deletion'`)
	})
	g.ic.Invalidate()
	timeout, cancel := context.WithTimeout(plain, 20*time.Second)
	defer cancel()
	if block, _ := pre(full, timeout, "delete_assets_by_host", direct); !block {
		t.Fatal("a timeout ran the deletion")
	}

	if _, err := g.d.Exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message)
VALUES ('d43 user deny', true, 1, 'tool_name', 'regex', '^delete_assets_by_host$', 'deny', 'no')`); err != nil {
		t.Fatal(err)
	}
	g.ic.Invalidate()
	for _, call := range [][2]string{{"delete_assets_by_host", direct}, {"ExecuteExtraTool", wrapper}} {
		if block, msg := pre(full, plain, call[0], call[1]); !block || msg != systemBlockMessage("no") {
			t.Fatalf("deny %s: block=%v msg=%q", call[0], block, msg)
		}
	}
}
