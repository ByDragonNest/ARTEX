package db

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
)

// seedPersistenceApprovalRules inserts the built-in approval rules for the platform
// tools that store something the agents load or run later (custom tools, MCP
// servers, skill files). Each call of those tools is an ask: the operator approves it
// in the console. Seeded once, behind its own settings flag, like the other built-in
// seeds, so a later disable by the operator is never undone on restart. No agent tool
// reads or edits intercept rules, so an agent cannot lower them.
func (d *DB) seedPersistenceApprovalRules() error {
	if v, _, _ := d.GetSetting("intercept_persistence_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		name    string
		pattern string
		message string
	}{
		{
			name:    "[built-in] Persistent change: custom tool",
			pattern: `^(?:create_custom_tool|update_custom_tool)$`,
			message: "Approval needed: the agent asks to create or change a custom tool. It is stored on the platform and its code runs on this server in later calls. Approve only code you have read.",
		},
		{
			name:    "[built-in] Persistent change: MCP server",
			pattern: `^(?:create_mcp|update_mcp)$`,
			message: "Approval needed: the agent asks to add or change an MCP server. A stdio entry starts its command on this server; an HTTP or SSE entry sends its headers to its URL.",
		},
		{
			name:    "[built-in] Persistent change: skill",
			pattern: `^(?:create_skill|update_skill_file)$`,
			message: "Approval needed: the agent asks to create or change a skill file. Every agent that sees the skill loads its content as instructions.",
		},
	}
	// intercept_rules.name has no unique index, so ON CONFLICT cannot apply: the insert
	// is conditional on the name instead. A start that stopped between these inserts
	// and SetSetting re-runs them without duplicating a rule.
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_name', 'regex', $2, 'ask', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_persistence_rules_v1", "done")
}

// seedFindingStatusApprovalRule installs the operator approval for agent-driven
// triage changes. Its own one-shot flag ensures existing databases that already
// completed the persistence v1 seed receive this newer rule exactly once.
func (d *DB) seedFindingStatusApprovalRule() error {
	const flag = "intercept_finding_status_rule_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	const name = "[built-in] Finding triage status change"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_name', 'regex', '^set_finding_status$', 'ask', $2, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name, "Approval needed: the agent asks to change the triage status of one or more findings. Approve only if the findings and requested disposition are correct.",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting(flag, "done")
}

// wireToolsEnabledFlag marks the one-time addition of RawHTTP and RaceHTTP to a
// saved intercept_enabled_tools list.
const wireToolsEnabledFlag = "intercept_wire_tools_v1"

// seedWireToolsEnabled adds RawHTTP and RaceHTTP to a saved list of intercepted
// tools that already holds WebFetch or Bash: such a list replaces the default,
// so the two tools would stay outside every rule. A list without both is a
// choice of the operator and is left alone. It runs once; a list or a flag that
// cannot be read writes nothing and is tried again on the next start.
func (d *DB) seedWireToolsEnabled() error {
	v, _, err := d.GetSetting(wireToolsEnabledFlag)
	if err != nil {
		slog.Warn("[db] wire tool migration not run, retried on the next start", "err", err)
		return nil
	}
	if v == "done" {
		return nil
	}
	raw, ok, err := d.GetSetting("intercept_enabled_tools")
	if err != nil {
		slog.Warn("[db] wire tool migration not run, retried on the next start", "err", err)
		return nil
	}
	if ok {
		var names []string
		if err := json.Unmarshal([]byte(raw), &names); err != nil {
			slog.Warn("[db] intercept_enabled_tools is not a list, wire tool migration retried on the next start", "err", err)
			return nil
		}
		if slices.Contains(names, "WebFetch") || slices.Contains(names, "Bash") {
			for _, add := range []string{"RawHTTP", "RaceHTTP"} {
				if !slices.Contains(names, add) {
					names = append(names, add)
				}
			}
			b, err := json.Marshal(names)
			if err != nil {
				return err
			}
			if err := d.SetSetting("intercept_enabled_tools", string(b)); err != nil {
				return err
			}
		}
	}
	return d.SetSetting(wireToolsEnabledFlag, "done")
}

// seedAssetDeletionApprovalRule installs the operator approval for the tool that
// deletes assets from the library every task shares. It has its own one-shot
// flag, so a later disable by the operator is never undone.
func (d *DB) seedAssetDeletionApprovalRule() error {
	const flag = "intercept_asset_delete_rule_v1"
	v, _, err := d.GetSetting(flag)
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	const name = "[built-in] Asset deletion"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_name', 'regex', '^delete_assets_by_host$', 'ask', $2, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name, "Approval needed: the agent asks to delete assets from the library shared by every task. The deletion cannot be undone.",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting(flag, "done")
}

// seedExternalScanApprovalRule installs the operator approval for scans created
// on an external platform through MCP, under any server name. It has its own
// one-shot flag, so a later disable by the operator is never undone.
func (d *DB) seedExternalScanApprovalRule() error {
	const flag = "intercept_external_scan_rule_v1"
	v, _, err := d.GetSetting(flag)
	if err != nil {
		return err
	}
	if v == "done" {
		return nil
	}
	const name = "[built-in] External scan"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_name', 'regex', $2, 'ask', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name, `(?i)^mcp__.+__(?:create_scan_task|create_project)$`,
		"Approval needed: the agent asks to create a scan or a project on an external scan platform. Approve only for targets you are authorized to test.",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting(flag, "done")
}
