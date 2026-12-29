import { t } from "@/i18n";
import type { CompanyScopeKind, CompanyScopeRule, FrozenScopeEntry, ScopeRow } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

// A missing state is a proposal: nothing is shown as approved unless the server says so.
export function isApprovedScope(row: ScopeRow): boolean {
  return row.approved === true;
}

// scopeValue is what the rule really matches. raw is text its author chose, so
// it is never shown in its place.
export function scopeValue(row: ScopeRow): string {
  const value = row.domain ?? row.net ?? row.value ?? "";
  return row.kind === "ip" ? value.replace(/\/\d+$/, "") : value;
}

export function opensNetwork(kind: CompanyScopeKind): boolean {
  return kind === "domain" || kind === "ip" || kind === "cidr";
}

export function approvedScopeRules(rows: ScopeRow[]): CompanyScopeRule[] {
  return rows.filter(isApprovedScope).map((row) => ({ kind: row.kind, value: scopeValue(row) }));
}

// companyScopeValueText is one rule in a one-line summary of a company.
export function companyScopeValueText(row: ScopeRow): string {
  const value = visibleText(scopeValue(row));
  return isApprovedScope(row) ? value : `${value} (${t("proposal")})`;
}

// A rule as the server normalizes it, whatever text it was typed as.
export type NormalizedScope = Pick<ScopeRow, "kind" | "domain" | "net" | "value">;

function scopeKey(rule: NormalizedScope): string {
  if (rule.domain) return `domain|${rule.domain}`;
  return rule.net ? `net|${rule.net}` : `${rule.kind}|${rule.value}`;
}

export function scopeTextLines(text: string): string[] {
  return text.split(/\r?\n/).filter((line) => line.trim());
}

// rebaseScopeText carries an edited textarea over to a newer scope: rules removed
// elsewhere leave it, so saving does not restore them, rules added elsewhere join
// it, so saving does not remove them, and every other typed line stays. normalized
// is the server's reading of each line, in order.
export function rebaseScopeText(text: string, normalized: NormalizedScope[], before: ScopeRow[], after: ScopeRow[]) {
  const lines = scopeTextLines(text);
  // Without a reading for every line a removed rule could slip back in.
  if (normalized.length !== lines.length) throw new Error(t("Please fix the invalid asset scope"));
  const approved = (rows: ScopeRow[]) => new Map(rows.filter(isApprovedScope).map((row) => [scopeKey(row), row]));
  const old = approved(before);
  const current = approved(after);
  const removed = [...old].filter(([key]) => !current.has(key));
  const added = [...current].filter(([key]) => !old.has(key));
  const gone = new Set(removed.map(([key]) => key));
  const typed = new Set(normalized.map(scopeKey));
  return {
    text: [
      ...lines.filter((_, index) => !gone.has(scopeKey(normalized[index]))),
      ...added.filter(([key]) => !typed.has(key)).map(([, row]) => scopeValue(row)),
    ].join("\n"),
    added: added.map(([, row]) => scopeValue(row)),
    removed: removed.map(([, row]) => scopeValue(row)),
  };
}

export type FrozenScopeTask = {
  id: number;
  name: string;
  finished: boolean;
  entries: FrozenScopeEntry[];
};

export function frozenScopeTasks(entries: FrozenScopeEntry[]): FrozenScopeTask[] {
  const tasks = new Map<number, FrozenScopeTask>();
  for (const entry of entries) {
    const task = tasks.get(entry.task_id) ?? {
      id: entry.task_id,
      name: entry.task_name,
      finished: entry.finished,
      entries: [],
    };
    task.entries.push(entry);
    tasks.set(entry.task_id, task);
  }
  return [...tasks.values()];
}
