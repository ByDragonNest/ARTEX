import type { AssetInterceptRuleInput, InterceptRule, JudgeConfig } from "@/lib/types";

// What the interception page and the task templates must not do silently.

type RuleShape = Pick<
  InterceptRule,
  | "name"
  | "enabled"
  | "timeout_seconds"
  | "priority"
  | "match_target"
  | "match_type"
  | "pattern"
  | "action"
  | "timeout_enabled"
  | "timeout_action"
>;

export type RuleRisk =
  | "delete"
  | "disable"
  | "allow"
  | "block-to-ask"
  | "match"
  | "priority"
  | "auto-allow"
  | "builtin-persistence"
  | "builtin-block"
  | "builtin";

const BUILTIN = "[built-in]";
const BUILTIN_PERSISTENCE = "[built-in] Persistent change:";

const autoAllows = (rule: RuleShape) =>
  rule.action === "ask" && rule.timeout_enabled && rule.timeout_action === "allow";

// ruleRisks lists why a change may let through calls that were held before:
// from before to after, null before = a new rule, null after = deletion. An
// empty list needs no confirmation. A built-in request rule that stops applying
// is named apart: without it the change it guards needs no approval at all.
export function ruleRisks(before: RuleShape | null, after: RuleShape | null): RuleRisk[] {
  const risks: RuleRisk[] = [];
  // The planner and the main agent are stopped only by block rules whose name
  // keeps the built-in prefix.
  const stopsBlocking =
    before?.action === "deny" &&
    before.enabled &&
    before.name.startsWith(BUILTIN) &&
    !(after?.enabled && after.action === "deny" && after.name.startsWith(BUILTIN));
  const builtinAsk = before?.action === "ask" && before.name.startsWith(BUILTIN);
  const builtinRisk = (): RuleRisk =>
    before?.name.startsWith(BUILTIN_PERSISTENCE) ? "builtin-persistence" : "builtin";
  if (!after) {
    if (builtinAsk) return ["delete", builtinRisk()];
    return stopsBlocking ? ["delete", "builtin-block"] : ["delete"];
  }
  if (!before) {
    if (after.enabled && after.action === "allow") risks.push("allow");
    if (after.enabled && autoAllows(after)) risks.push("auto-allow");
    return risks;
  }
  if (!before.enabled && !after.enabled) return risks;
  if (before.enabled && !after.enabled) {
    if (before.action !== "allow") risks.push("disable");
  } else {
    if (after.action === "allow" && (before.action !== "allow" || !before.enabled)) risks.push("allow");
    if (before.action === "deny" && after.action === "ask") risks.push("block-to-ask");
    if (
      before.match_target !== after.match_target ||
      before.match_type !== after.match_type ||
      before.pattern !== after.pattern
    )
      risks.push("match");
    if (before.priority !== after.priority) risks.push("priority");
    // A shorter timeout leaves less time to refuse.
    const sooner = after.timeout_seconds < before.timeout_seconds;
    if (autoAllows(after) && (sooner || !(before.enabled && autoAllows(before)))) risks.push("auto-allow");
  }
  const stopsGuarding =
    !after.enabled || after.action === "allow" || !after.name.startsWith(BUILTIN) || risks.includes("match");
  if (builtinAsk && before.enabled && stopsGuarding) risks.push(builtinRisk());
  if (stopsBlocking) risks.push("builtin-block");
  return risks;
}

// runOrAsk runs a change that needs no confirmation and otherwise only asks:
// the change runs when, and only when, the operator confirms it.
export function runOrAsk(
  risks: RuleRisk[],
  run: () => void,
  ask: (pending: { risks: RuleRisk[]; run: () => void }) => void,
): void {
  if (risks.length === 0) run();
  else ask({ risks, run });
}

// missingDefaultTools lists the tools the server gates by default that the saved
// interception scope leaves outside every rule.
export function missingDefaultTools(enabled: readonly string[], defaults: readonly string[]): string[] {
  return defaults.filter((tool) => !enabled.includes(tool));
}

// judgeUnsaved reports whether the form differs from the configuration the judge
// is working with.
export function judgeUnsaved(form: JudgeConfig, saved: JudgeConfig | undefined): boolean {
  if (!saved) return false;
  const values = (c: JudgeConfig) => [
    c.enabled,
    c.mode ?? "closed",
    c.profile_id || 0,
    c.prompt,
    c.timeout_seconds,
    c.fail_action,
    c.ask_timeout_seconds,
    c.ask_timeout_action,
  ];
  return JSON.stringify(values(form)) !== JSON.stringify(values(saved));
}

// In closed mode a model error always asks a person: the failure action is unused.
export const judgeFailActionUsed = (mode: JudgeConfig["mode"]) => mode === "freeform";

const ruleKey = (r: AssetInterceptRuleInput) => JSON.stringify([r.action, r.kind, r.pattern.trim()]);

// mergeTemplateRules adds the rules of a template to those already in the form
// and removes none. A rule with the same action, type and pattern is not added
// twice; a block is switched on when either copy is on. A permit already there
// keeps its state.
export function mergeTemplateRules(
  current: readonly AssetInterceptRuleInput[],
  incoming: readonly AssetInterceptRuleInput[],
): AssetInterceptRuleInput[] {
  const out = [...current];
  for (const rule of incoming) {
    const same = out.map(ruleKey).indexOf(ruleKey(rule));
    if (same < 0) out.push(rule);
    else if (rule.action === "block" && rule.enabled) out[same] = { ...out[same], enabled: true };
  }
  return out;
}

// templatePermits lists the permits of a template with the state each one has
// after it is applied.
export function templatePermits(
  current: readonly AssetInterceptRuleInput[],
  incoming: readonly AssetInterceptRuleInput[],
): { pattern: string; enabled: boolean }[] {
  const merged = mergeTemplateRules(current, incoming);
  return incoming
    .filter((r) => r.action === "allow" && r.pattern.trim() !== "")
    .map((r) => ({
      pattern: r.pattern.trim(),
      enabled: merged.some((m) => ruleKey(m) === ruleKey(r) && m.enabled),
    }));
}

// assetDeletionUnguarded reports that no built-in approval holds
// delete_assets_by_host: its rule is off, gone, or no longer matches the tool.
export function assetDeletionUnguarded(rules: readonly RuleShape[]): boolean {
  return !heldByBuiltin(rules, "delete_assets_by_host");
}

// The tools that store something the agents load or run later, as in
// intercept.PersistenceTools.
const PERSISTENCE_TOOLS = [
  "create_custom_tool",
  "update_custom_tool",
  "create_mcp",
  "update_mcp",
  "create_skill",
  "update_skill_file",
];

// persistenceUnguarded lists the persistence tools no built-in approval holds.
export function persistenceUnguarded(rules: readonly RuleShape[]): string[] {
  return PERSISTENCE_TOOLS.filter((tool) => !heldByBuiltin(rules, tool));
}

function heldByBuiltin(rules: readonly RuleShape[], tool: string): boolean {
  const matches = (r: RuleShape) => {
    if (r.match_target !== "tool_name") return false;
    if (r.match_type !== "regex") return tool.includes(r.pattern);
    try {
      return new RegExp(r.pattern).test(tool);
    } catch {
      return false;
    }
  };
  return rules.some((r) => r.enabled && r.action === "ask" && r.name.startsWith(BUILTIN) && matches(r));
}
