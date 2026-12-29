package db

import "testing"

// D-43: the built-in asset deletion approval is added once, and a restart does
// not turn back on a rule the operator switched off.
func TestSeedAssetDeletionApprovalRule(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Asset deletion"
	reset := func() {
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_asset_delete_rule_v1'`); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, name); err != nil {
			t.Fatal(err)
		}
		if err := d.seedAssetDeletionApprovalRule(); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset)
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE name = $1`, name); err != nil {
		t.Fatal(err)
	}
	if err := d.seedAssetDeletionApprovalRule(); err != nil {
		t.Fatal(err)
	}
	var count int
	var enabled bool
	var action, timeout string
	if err := d.QueryRow(`SELECT COUNT(*), bool_or(enabled), min(action), min(timeout_action) FROM intercept_rules WHERE name = $1`, name).
		Scan(&count, &enabled, &action, &timeout); err != nil {
		t.Fatal(err)
	}
	if count != 1 || enabled || action != "ask" || timeout != "deny" {
		t.Fatalf("count=%d enabled=%v action=%q timeout=%q", count, enabled, action, timeout)
	}
	// Nor does it bring back a rule the operator deleted.
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, name); err != nil {
		t.Fatal(err)
	}
	if err := d.seedAssetDeletionApprovalRule(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM intercept_rules WHERE name = $1`, name).Scan(&count); err != nil || count != 0 {
		t.Fatalf("deleted rule came back: count=%d err=%v", count, err)
	}
}
