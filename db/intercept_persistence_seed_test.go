package db

import "testing"

// A start that stopped after the rule inserts and before the settings flag runs the
// seed again on the next start: it must succeed and must not duplicate a rule.
func TestSeedPersistenceApprovalRulesIsIdempotent(t *testing.T) {
	d := openTargetDB(t) // Open already ran the seed once
	names := []string{
		"[built-in] Persistent change: custom tool",
		"[built-in] Persistent change: MCP server",
		"[built-in] Persistent change: skill",
	}
	for range 2 {
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_persistence_rules_v1'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedPersistenceApprovalRules(); err != nil {
			t.Fatalf("seed re-run failed: %v", err)
		}
	}
	for _, name := range names {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%q: %d rows, want 1", name, n)
		}
	}
	if v, _, _ := d.GetSetting("intercept_persistence_rules_v1"); v != "done" {
		t.Errorf("settings flag = %q, want done", v)
	}
}

func TestSeedFindingStatusApprovalRuleIsIdempotent(t *testing.T) {
	d := openTargetDB(t)
	const name = "[built-in] Finding triage status change"
	for range 2 {
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_finding_status_rule_v1'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedFindingStatusApprovalRule(); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("%q: %d rows, want 1", name, count)
	}
	if v, _, _ := d.GetSetting("intercept_finding_status_rule_v1"); v != "done" {
		t.Fatalf("settings flag = %q, want done", v)
	}
}

// With the flag unreadable the migration changes nothing, not even a list it can
// read, and does not stop the start: it is tried again.
func TestSeedWireToolsEnabledUnreadable(t *testing.T) {
	d := openTargetDB(t)
	const key = "intercept_enabled_tools"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM settings WHERE key IN ($1, $2)`, key, wireToolsEnabledFlag)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, key, wireToolsEnabledFlag) })
	exec(`INSERT INTO settings(key, value) VALUES($1, '["Bash"]'), ($2, 'x')`, key, wireToolsEnabledFlag)
	exec(`ALTER TABLE settings RENAME TO settings_fixture`)
	restored := false
	restore := func() {
		if !restored {
			restored = true
			_, _ = d.Exec(`DROP VIEW IF EXISTS settings`)
			exec(`ALTER TABLE settings_fixture RENAME TO settings`)
		}
	}
	defer restore()
	exec(`CREATE VIEW settings AS SELECT key, CASE WHEN key = '` + wireToolsEnabledFlag + `' THEN (1 / (length(value) - 1))::text ELSE value END AS value FROM settings_fixture`)
	if _, _, err := d.GetSetting(wireToolsEnabledFlag); err == nil {
		t.Fatal("bad fixture: the flag is readable")
	}
	if v, _, err := d.GetSetting(key); err != nil || v != `["Bash"]` {
		t.Fatal("bad fixture: the list is not readable", v, err)
	}
	if err := d.seedWireToolsEnabled(); err != nil {
		t.Errorf("error %v, want a retry on the next start", err)
	}
	restore()
	if v, _, _ := d.GetSetting(key); v != `["Bash"]` {
		t.Errorf("list = %q, want it unchanged", v)
	}
}

// The one-time addition of the wire tools to a saved intercept scope.
func TestSeedWireToolsEnabled(t *testing.T) {
	d := openTargetDB(t)
	const key = "intercept_enabled_tools"
	reset := func() {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, key, wireToolsEnabledFlag); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(reset)
	run := func() {
		t.Helper()
		if err := d.seedWireToolsEnabled(); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, saved, want, flag string
	}{
		{"no saved list", "", "", "done"},
		{"with WebFetch", `["WebFetch"]`, `["WebFetch","RawHTTP","RaceHTTP"]`, "done"},
		{"with Bash and one of them", `["Bash","RawHTTP"]`, `["Bash","RawHTTP","RaceHTTP"]`, "done"},
		{"empty list", `[]`, `[]`, "done"},
		{"without WebFetch and Bash", `["Write"]`, `["Write"]`, "done"},
		{"unreadable list", `{not json`, `{not json`, ""},
	} {
		reset()
		if c.saved != "" {
			if err := d.SetSetting(key, c.saved); err != nil {
				t.Fatal(err)
			}
		}
		run()
		run()
		if got, _, _ := d.GetSetting(key); got != c.want {
			t.Errorf("%s: list = %q, want %q", c.name, got, c.want)
		}
		if got, _, _ := d.GetSetting(wireToolsEnabledFlag); got != c.flag {
			t.Errorf("%s: flag = %q, want %q", c.name, got, c.flag)
		}
	}
	// Removed by the operator after the migration: the choice stays.
	reset()
	if err := d.SetSetting(key, `["Bash"]`); err != nil {
		t.Fatal(err)
	}
	run()
	if err := d.SetSetting(key, `["Bash"]`); err != nil {
		t.Fatal(err)
	}
	run()
	if got, _, _ := d.GetSetting(key); got != `["Bash"]` {
		t.Errorf("after the operator removed them: list = %q", got)
	}
}
