package db

import (
	"regexp"
	"testing"
)

func TestSeedExternalScanApprovalRule(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] External scan"
	for range 2 {
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_external_scan_rule_v1'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedExternalScanApprovalRule(); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	var pattern, action string
	var timeout bool
	if err := d.QueryRow(`SELECT count(*), min(pattern), min(action), bool_or(timeout_enabled) FROM intercept_rules WHERE name=$1`, name).
		Scan(&n, &pattern, &action, &timeout); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(pattern)
	if n != 1 || action != "ask" || timeout || !re.MatchString("mcp__ScopeSentry__create_scan_task") || !re.MatchString("mcp__any name__create_scan_task") {
		t.Fatalf("rule: n=%d action=%s timeout=%v pattern=%s", n, action, timeout, pattern)
	}
}
