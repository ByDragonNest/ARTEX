"use client";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { t } from "@/i18n";
import { type FrozenScopeTask, isApprovedScope, opensNetwork, scopeValue } from "@/lib/company-scope-review";
import type { ScopeRow } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

function NoNetwork({ row }: { row: ScopeRow }) {
  if (opensNetwork(row.kind)) return null;
  return <span className="text-muted-foreground"> · {t("does not open the network")}</span>;
}

export function ScopeBadges({ rows }: { rows: ScopeRow[] }) {
  return (
    <div className="flex flex-wrap gap-1">
      {rows.map((row) => (
        <Badge key={row.id} variant={isApprovedScope(row) ? "secondary" : "outline"} className="font-mono text-[11px]">
          {visibleText(scopeValue(row))}
          {!isApprovedScope(row) && <span className="text-muted-foreground"> · {t("proposal")}</span>}
          <NoNetwork row={row} />
        </Badge>
      ))}
    </div>
  );
}

// The normalized value leads; the author's raw text and reason are only a detail.
function ScopeRuleSummary({ row }: { row: ScopeRow }) {
  return (
    <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
      <span className="font-mono">{visibleText(scopeValue(row))}</span>
      <NoNetwork row={row} />
      <details className="text-muted-foreground">
        <summary className="cursor-pointer">{t("Details")}</summary>
        <div>{t("Original text: {text}", { text: visibleText(row.raw) })}</div>
        {row.reason && <div>{t("Reason: {text}", { text: visibleText(row.reason) })}</div>}
      </details>
    </div>
  );
}

export function ApprovedScopeDetails({ rows }: { rows: ScopeRow[] }) {
  if (rows.length === 0) return null;
  return (
    <details className="text-xs">
      <summary className="cursor-pointer">{t("Rule details ({count})", { count: rows.length })}</summary>
      <ul className="mt-1 max-h-40 space-y-1 overflow-y-auto">
        {rows.map((row) => (
          <li key={row.id}>
            <ScopeRuleSummary row={row} />
          </li>
        ))}
      </ul>
    </details>
  );
}

export type ProposalChoice = "approve" | "discard";

export function ScopeProposals({
  rows,
  choices,
  onChoose,
}: {
  rows: ScopeRow[];
  choices: Record<number, ProposalChoice>;
  onChoose: (id: number, choice: ProposalChoice | null) => void;
}) {
  return (
    <section className="flex flex-col gap-2 text-xs">
      <h3 className="font-medium text-sm">{t("Proposals (agents or ScopeSentry)")}</h3>
      <p className="text-muted-foreground">
        {t(
          "A proposal grants nothing until you approve it. While one is pending, tasks created by agents do not inherit this company.",
        )}
      </p>
      {rows.length === 0 && <p className="text-muted-foreground">{t("No pending proposals")}</p>}
      <ul className="max-h-60 space-y-1 overflow-y-auto">
        {rows.map((row) => (
          <li key={row.id} className="flex items-start gap-2 rounded-md border p-2">
            <ScopeRuleSummary row={row} />
            {(["approve", "discard"] as const).map((choice) => (
              <Button
                key={choice}
                size="sm"
                className="h-7"
                variant={choices[row.id] === choice ? "default" : "outline"}
                aria-pressed={choices[row.id] === choice}
                onClick={() => onChoose(row.id, choices[row.id] === choice ? null : choice)}
              >
                {choice === "approve" ? t("Approve") : t("Discard")}
              </Button>
            ))}
          </li>
        ))}
      </ul>
    </section>
  );
}

// Tasks that still hold a removed entry after the save. The rule is gone from the
// company, so this is where the operator learns which tasks to open.
export function ScopeKeptTasks({ tasks }: { tasks: FrozenScopeTask[] }) {
  return (
    <div className="flex flex-col gap-1">
      <p>
        {t(
          "These tasks still hold removed entries. To close them, open the task and delete this company from its scope. This closes every entry of the company: add it again to keep the approved ones.",
        )}
      </p>
      <ul className="max-h-40 overflow-y-auto">
        {tasks.map((task) => (
          <li key={task.id} className="[overflow-wrap:anywhere]">
            <a
              className="underline"
              href={`/function/tasks/detail/?id=${task.id}&tab=overview`}
              target="_blank"
              rel="noreferrer"
            >
              #{task.id} {visibleText(task.name)}
            </a>
            : <span className="font-mono">{visibleText(task.entries.map((entry) => entry.value).join(", "))}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ScopeRemovalTasks({
  tasks,
  selected,
  onToggle,
}: {
  tasks: FrozenScopeTask[];
  selected: number[];
  onToggle: (id: number) => void;
}) {
  const groups = [
    { label: t("Open tasks"), items: tasks.filter((task) => !task.finished) },
    {
      label: t("Finished tasks (they keep the network if restarted or retested)"),
      items: tasks.filter((task) => task.finished),
    },
  ];
  return (
    <div className="flex flex-col gap-2 text-sm">
      <h3 className="font-medium">{t("Tasks that still hold the removed entries")}</h3>
      <p className="text-muted-foreground text-xs">
        {t("Selected tasks lose them together with the company rule. Unselected tasks keep them.")}
      </p>
      <div className="max-h-72 space-y-3 overflow-y-auto">
        {groups.map(
          (group) =>
            group.items.length > 0 && (
              <div key={group.label} className="space-y-1">
                <p className="font-medium text-xs">{group.label}</p>
                {group.items.map((task) => (
                  <label
                    key={task.id}
                    htmlFor={`scope-removal-${task.id}`}
                    className="flex cursor-pointer items-start gap-2 rounded-md border p-2"
                  >
                    <Checkbox
                      id={`scope-removal-${task.id}`}
                      checked={selected.includes(task.id)}
                      onCheckedChange={() => onToggle(task.id)}
                    />
                    <span className="min-w-0 [overflow-wrap:anywhere]">
                      #{task.id} {visibleText(task.name)}
                      {task.entries.map((entry) => (
                        <span key={`${entry.kind}:${entry.value}`} className="block text-muted-foreground text-xs">
                          <span className="font-mono">{visibleText(entry.value)}</span>
                          {entry.also_in?.length ? (
                            <span className="block">
                              {t("Also approved by {names}: removing it closes it for that company too.", {
                                names: visibleText(entry.also_in.join(", ")),
                              })}
                            </span>
                          ) : null}
                        </span>
                      ))}
                    </span>
                  </label>
                ))}
              </div>
            ),
        )}
      </div>
      <p className="text-xs">
        {t("Removals also apply to the running commands of the selected tasks. Unselected tasks are not touched.")}
      </p>
    </div>
  );
}
