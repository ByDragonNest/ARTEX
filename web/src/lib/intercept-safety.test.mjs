import {
  assetDeletionUnguarded,
  judgeFailActionUsed,
  judgeUnsaved,
  mergeTemplateRules,
  missingDefaultTools,
  persistenceUnguarded,
  ruleRisks,
  runOrAsk,
  templatePermits,
} from "./intercept-safety.ts";
import assert from "node:assert/strict";
import test from "node:test";

const rule = {
  name: "no rm",
  enabled: true,
  priority: 5,
  match_target: "tool_input",
  match_type: "string",
  pattern: "rm -rf",
  action: "deny",
  timeout_enabled: true,
  timeout_action: "deny",
};
const ask = { ...rule, action: "ask" };
const builtin = { ...ask, name: "[built-in] Persistent change: skill" };
const builtinBlock = { ...rule, name: "[built-in] Recursive force delete rm -rf" };
const permit = { ...rule, action: "allow" };

test("every change that widens asks for a confirmation", () => {
  const cases = [
    [rule, null, "delete"],
    [permit, null, "delete"],
    [rule, { ...rule, enabled: false }, "disable"],
    [ask, { ...ask, enabled: false }, "disable"],
    [rule, permit, "allow"],
    [ask, permit, "allow"],
    [{ ...permit, enabled: false }, permit, "allow"],
    [null, permit, "allow"],
    [rule, ask, "block-to-ask"],
    [rule, { ...rule, pattern: "rm -rfv" }, "match"],
    [rule, { ...rule, match_target: "tool_name" }, "match"],
    [permit, { ...permit, match_type: "regex" }, "match"],
    [rule, { ...rule, priority: 1 }, "priority"],
    [ask, { ...ask, timeout_action: "allow" }, "auto-allow"],
    [
      { ...ask, timeout_action: "allow", timeout_seconds: 1800 },
      { ...ask, timeout_action: "allow", timeout_seconds: 1 },
      "auto-allow",
    ],
    [builtinBlock, { ...builtinBlock, name: "mine" }, "builtin-block"],
    [builtinBlock, { ...builtinBlock, enabled: false }, "builtin-block"],
    [builtinBlock, permit, "builtin-block"],
    [builtinBlock, null, "builtin-block"],
    [builtin, { ...builtin, enabled: false }, "builtin-persistence"],
    [builtin, null, "builtin-persistence"],
    [builtin, { ...builtin, name: "mine" }, "builtin-persistence"],
    [{ ...ask, name: "[built-in] External scan" }, null, "builtin"],
  ];
  for (const [before, after, want] of cases) {
    assert.ok(ruleRisks(before, after).includes(want), `${want}: ${JSON.stringify(after)}`);
  }
});

test("a change that only narrows asks nothing", () => {
  assert.deepEqual(ruleRisks(permit, { ...permit, enabled: false }), []);
  assert.deepEqual(ruleRisks({ ...rule, enabled: false }, rule), []);
  assert.deepEqual(ruleRisks(ask, rule), []);
  assert.deepEqual(ruleRisks(rule, { ...rule, name: "renamed" }), []);
  assert.deepEqual(ruleRisks(null, rule), []);
});

test("a change that needs confirmation does not run until it is confirmed", () => {
  let calls = 0;
  let pending = null;
  const run = () => calls++;
  runOrAsk(ruleRisks(rule, null), run, (p) => {
    pending = p;
  });
  // Cancel drops the pending change: nothing was called.
  assert.equal(calls, 0);
  pending.run();
  assert.equal(calls, 1);
  runOrAsk([], run, () => assert.fail("asked"));
  assert.equal(calls, 2);
});

test("the tools gated by default that the scope lost are named", () => {
  assert.deepEqual(missingDefaultTools(["Bash"], ["Bash", "ExecuteExtraTool", "Monitor"]), [
    "ExecuteExtraTool",
    "Monitor",
  ]);
  assert.deepEqual(missingDefaultTools(["Bash"], ["Bash"]), []);
});

test("an unsaved judge form is reported, and closed mode ignores the failure action", () => {
  const saved = { enabled: false, profile_id: 0, prompt: "p", fail_action: "ask", mode: "closed" };
  assert.equal(judgeUnsaved({ ...saved }, saved), false);
  assert.equal(judgeUnsaved({ ...saved, enabled: true }, saved), true);
  assert.equal(judgeUnsaved({ ...saved, prompt: "q" }, saved), true);
  assert.equal(judgeFailActionUsed("closed"), false);
  assert.equal(judgeFailActionUsed(undefined), false);
  assert.equal(judgeFailActionUsed("freeform"), true);
});

const t = (action, pattern, enabled = true) => ({ action, kind: "exact_domain", pattern, note: "", enabled });

test("a template adds its rules and removes none", () => {
  const mine = t("block", "mine.example.com");
  const merged = mergeTemplateRules([mine], [t("block", "other.example.com"), t("allow", "ok.example.com")]);
  assert.equal(merged.length, 3);
  assert.equal(merged[0], mine);
  assert.deepEqual(
    mergeTemplateRules(merged, [t("block", " other.example.com "), t("allow", "ok.example.com")]),
    merged,
  );
});

test("a copy that is off never removes an active block, and permits stay listed", () => {
  const off = t("block", "a.example.com", false);
  const on = t("block", "a.example.com");
  for (const [current, incoming] of [
    [[off], [on]],
    [[on], [off]],
    [[], [off, on]],
    [[], [on, off]],
  ]) {
    const merged = mergeTemplateRules(current, incoming);
    assert.equal(merged.length, 1);
    assert.equal(merged[0].enabled, true);
  }
  const current = [t("allow", "p.example.com", false)];
  assert.deepEqual(templatePermits(current, [t("allow", "p.example.com")]), [
    { pattern: "p.example.com", enabled: false },
  ]);
  assert.deepEqual(templatePermits([], [t("allow", "p.example.com")]), [{ pattern: "p.example.com", enabled: true }]);
});

test("a switched off or missing asset deletion approval is reported", () => {
  const rule = {
    name: "[built-in] Asset deletion",
    enabled: true,
    action: "ask",
    match_target: "tool_name",
    match_type: "regex",
    pattern: "^delete_assets_by_host$",
  };
  assert.equal(assetDeletionUnguarded([rule]), false);
  assert.equal(assetDeletionUnguarded([]), true);
  assert.equal(assetDeletionUnguarded([{ ...rule, enabled: false }]), true);
  assert.equal(assetDeletionUnguarded([{ ...rule, action: "allow" }]), true);
  assert.equal(assetDeletionUnguarded([{ ...rule, pattern: "^other$" }]), true);
});

test("a switched off persistence approval is reported tool by tool", () => {
  const rule = (name, pattern) => ({
    name,
    enabled: true,
    action: "ask",
    match_target: "tool_name",
    match_type: "regex",
    pattern,
  });
  const tool = rule("[built-in] Persistent change: custom tool", "^(?:create_custom_tool|update_custom_tool)$");
  const mcp = rule("[built-in] Persistent change: MCP server", "^(?:create_mcp|update_mcp)$");
  const skill = rule("[built-in] Persistent change: skill", "^(?:create_skill|update_skill_file)$");
  assert.deepEqual(persistenceUnguarded([tool, mcp, skill]), []);
  assert.deepEqual(persistenceUnguarded([tool, { ...mcp, enabled: false }, skill]), ["create_mcp", "update_mcp"]);
  assert.deepEqual(persistenceUnguarded([tool, mcp, { ...skill, name: "my skill rule" }]), [
    "create_skill",
    "update_skill_file",
  ]);
  assert.equal(persistenceUnguarded([]).length, 6);
});
