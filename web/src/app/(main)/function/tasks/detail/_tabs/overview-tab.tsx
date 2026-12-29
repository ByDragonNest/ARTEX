"use client";

import * as React from "react";

import Link from "next/link";

import { useQuery } from "@tanstack/react-query";
import {
  ActivityIcon,
  AlertTriangleIcon,
  BugIcon,
  CheckIcon,
  ClockIcon,
  CoinsIcon,
  ListChecksIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TargetIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { useBroadScopeConfirm } from "@/components/broad-scope-confirm";
import { EgressStatus } from "@/components/egress-status";
import { FrozenNetwork } from "@/components/frozen-network";
import { HostServicesWarning } from "@/components/host-services-warning";
import { NetworkRuleNote } from "@/components/network-rule-note";
import { PassthroughCard } from "@/components/passthrough";
import { ReadGate, readDetail, UnknownValue } from "@/components/read-state";
import { StatusBadge } from "@/components/status-badge";
import { TaskEgressAllowlist } from "@/components/task-egress-allowlist";
import { TaskSourcesCard } from "@/components/task-sources-card";
import { TurboNetworkNote } from "@/components/turbo-network-note";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { useExactDomains } from "@/hooks/use-exact-domains";
import { intlLocale, t } from "@/i18n";
import { ApiError, api, type TaskEgressView } from "@/lib/api";
import type { CompanyGrantPreview } from "@/lib/api-fetch";
import {
  canSubmitWaiver,
  frontierCellKey,
  frontierProgressPct,
  frontierWaiveKey,
  isSameFrontierKey,
  MAX_WAIVER_REASON_LEN,
} from "@/lib/coverage-frontier";
import { closedByLabel, mayStillBeOpen, policyStatusLabel, routeLabel } from "@/lib/egress";
import { formatBytes, formatShortDateTime, formatTokens } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { queryKeys } from "@/lib/query/keys";
import { READ_OK, type ReadStatus, readFailed } from "@/lib/read-status";
import { scopeAddTarget } from "@/lib/scope-approval";
import {
  companyEntryLabel,
  egressEntryLabel,
  egressReasonLabel,
  egressRowLabel,
  egressViaList,
  egressWarningLabel,
  frozenNetworkChange,
  openedByTurbo,
  panelToolsNote,
} from "@/lib/scope-state";
import { taskAssetTypeLabel } from "@/lib/task-assets";
import {
  egressEntryKey,
  egressRecentLimit,
  newestFirstEgressEntries,
  olderEgressEntriesHidden,
} from "@/lib/task-egress-view";
import type {
  AssetInterceptKind,
  AssetInterceptRule,
  EgressPolicyStatus,
  Finding,
  NewAssetType,
  Task,
  TaskConstraint,
  TaskEgressGrant,
  TaskGoal,
  TaskScopeRow,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { visibleText } from "@/lib/visible-text";

import { ApprovedTargetsCard } from "../_components/approved-targets-card";
import { TurboNetworkCard } from "../_components/turbo-network-card";
import { initialOverviewTabState, isRerunnable, overviewTabReducer } from "../_state/overview-tab.reducer";
import {
  initialTaskInterceptRulesCardState,
  taskInterceptRulesCardReducer,
} from "../_state/task-intercept-rules-card.reducer";

// Cache hit rate = cache read / input (InputTokens already includes the cache_read subset, so the ratio is 0–100%).
function cacheHitRate(cacheRead: number, input: number): string {
  if (input <= 0) return "—";
  return Math.round((cacheRead / input) * 100) + "%";
}

// Display value of one test-scope row: domain / CIDR / company.
function scopeValue(row: TaskScopeRow): string {
  if (row.value) return row.value;
  if (row.domain) return row.domain;
  if (row.net) return row.net;
  if (row.company_id) return row.company_name?.trim() ? row.company_name : t("Company #{id}", { id: row.company_id });
  return "—";
}

const SCOPE_KIND_LABELS: Record<TaskScopeRow["kind"], string> = {
  company: t("Company"),
  root_domain: t("Root domain"),
  subdomain: t("Subdomain"),
  ip: "IP",
  cidr: "CIDR",
  icp: "ICP",
  keyword: t("Keyword"),
};

const SCOPE_SOURCE_LABELS: Record<TaskScopeRow["source"], string> = {
  auto: t("Auto"),
  agent: t("Agent"),
  manual: t("Manual"),
  turbo: t("Turbo"),
};

type CompanyAdd = CompanyGrantPreview & { frozen: TaskEgressGrant[] };

// GoalProofLine says what a met goal was proven with.
function GoalProofLine({
  proof,
  findings,
  taskId,
}: {
  proof: NonNullable<TaskGoal["proof"]>;
  findings: Finding[];
  taskId: string;
}) {
  if (proof.kind === "legacy") {
    return (
      <p className="basis-full text-amber-600 text-xs dark:text-amber-400">
        {t("Closed with the previous rules: the proof was not checked.")}
      </p>
    );
  }
  // evidence_id is a graph node; a finding opens only when its row is among the loaded ones.
  const finding = proof.kind === "finding" ? findings.find((f) => f.id === proof.evidence_id) : undefined;
  const name = visibleText(finding?.name?.trim() || finding?.vulnclass || "");
  const id = proof.evidence_id ?? "—";
  // A graph node id is not a finding number, so it is not shown as one.
  const label =
    proof.kind === "finding" ? t("Proven by a finding (graph node #{id})", { id }) : t("Proven by fact #{id}", { id });
  return (
    <div className="wrap-anywhere flex basis-full flex-col gap-0.5 text-muted-foreground text-xs">
      {finding?.finding_id ? (
        <Link
          href={`/function/findings/detail?id=${finding.finding_id}&from_task=${taskId}`}
          className="w-fit text-primary hover:underline"
        >
          {t("Proven by finding #{id}", { id: finding.finding_id })}
          {name ? ` · ${name}` : ""}
        </Link>
      ) : (
        <span>{label}</span>
      )}
      {proof.note ? <span className="whitespace-pre-wrap">{visibleText(proof.note)}</span> : null}
    </div>
  );
}

type ListRead = "tokens" | "scope" | "goals" | "constraints";

// A delete removes the row at once, so a refusal must be said: the list is then read again.
function deleteFailed(e: unknown) {
  toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
}

// The states describe what the next command can reach; a removal also applies to running ones.
function ScopeStateNotice({
  sandboxOff,
  unread,
  finished,
}: {
  sandboxOff: boolean;
  unread: boolean;
  finished: boolean;
}) {
  if (sandboxOff) {
    return (
      <p className="font-medium text-amber-600 text-xs dark:text-amber-400">
        {t("The sandbox is off: the scope does not limit the network.")}
      </p>
    );
  }
  if (unread) {
    return (
      <p className="text-amber-600 text-xs dark:text-amber-400">
        {t("The sandbox state is unknown: it was not read whether the scope limits the network.")}
      </p>
    );
  }
  return (
    <p className="text-muted-foreground text-xs">
      {t(
        "Removing an entry also applies to commands already running; a new one applies from the next command. Open does not promise that the host answers.",
      )}
      {finished ? ` ${t("This task is finished: the states apply if it is resumed.")}` : ""}
    </p>
  );
}

function ScopeRowDetail({ row, sandboxOff }: { row: TaskScopeRow; sandboxOff: boolean }) {
  const isDomain = row.kind === "root_domain" || row.kind === "subdomain";
  const state = row.egress_state;
  const notes: string[] = [];
  if (state === "open") {
    if (isDomain) notes.push(t("and its subdomains"));
    if (row.egress_except_blocks) notes.push(t("except blocked destinations"));
    if (openedByTurbo(row)) notes.push(t("opened by Turbo"));
  }
  if (row.egress_reason) notes.push(egressReasonLabel(row.egress_reason));
  if (row.egress_via?.length) {
    notes.push(t("Already reachable through {list}", { list: egressViaList(row.egress_via) }));
  }
  if (row.egress_panel_tools) notes.push(panelToolsNote());
  const list = (entries: TaskEgressGrant[]) => entries.map(egressEntryLabel).join(", ");
  const warning = row.egress_warning
    ? egressWarningLabel(row.egress_warning, row.domain ?? row.net ?? row.company_name ?? "")
    : "";
  return (
    <>
      {notes.length > 0 && <span className="basis-full text-muted-foreground text-xs">{notes.join(" · ")}</span>}
      {warning && !sandboxOff && <span className="basis-full font-semibold text-red-500 text-xs">{warning}</span>}
      {row.kind === "company" && row.frozen && (
        <span className="max-h-32 basis-full overflow-y-auto break-all text-muted-foreground text-xs">
          {t("Frozen network ({count})", { count: row.frozen.length })}
          {": "}
          {row.frozen
            .map((e) => (e.open || sandboxOff ? egressEntryLabel(e) : companyEntryLabel(e, t("Not open"))))
            .join(", ")}
        </span>
      )}
      {row.not_frozen && (
        <span className="basis-full break-all text-amber-600 text-xs dark:text-amber-400">
          {t("In the company rules but not frozen for this task: {list}", {
            list: row.not_frozen.map((e) => companyEntryLabel(e, "")).join(", "),
          })}
        </span>
      )}
      {row.stale && (
        <span className="basis-full break-all text-amber-600 text-xs dark:text-amber-400">
          {t("Frozen for this task but no longer in the company rules: {list}", { list: list(row.stale) })}
        </span>
      )}
    </>
  );
}

function CompanyScopeDialog({
  pending,
  onCancel,
  onConfirm,
}: {
  pending: CompanyAdd | null;
  onCancel: () => void;
  onConfirm: (pending: CompanyAdd) => void;
}) {
  const change = frozenNetworkChange(pending?.frozen ?? [], pending?.egress ?? []);
  return (
    <AlertDialog open={pending !== null} onOpenChange={(open) => !open && onCancel()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {t("Approve {name} for this task?", { name: visibleText(pending?.name ?? "") })}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {t("The frozen network of this company is replaced with the entries below.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <FrozenNetwork entries={pending?.egress ?? []} />
        {pending && pending.frozen.length > 0 && (
          <div className="flex flex-col gap-1 text-xs">
            <span>{t("Entries added")}</span>
            <FrozenChange entries={change.added} />
            <span>{t("Entries removed")}</span>
            <FrozenChange entries={change.removed} />
          </div>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction onClick={() => pending && onConfirm(pending)}>{t("Approve")}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function FrozenChange({ entries }: { entries: TaskEgressGrant[] }) {
  return (
    <span className="max-h-24 overflow-y-auto break-all font-mono text-muted-foreground">
      {entries.length > 0 ? entries.map(egressEntryLabel).join(", ") : t("None")}
    </span>
  );
}

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" /> {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-xs text-muted-foreground">{sub}</CardContent>}
    </Card>
  );
}

export function OverviewTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(overviewTabReducer, initialOverviewTabState);
  const { data, rerunning, modelTokens, sideTokens } = state;
  const { task, stats, intents, findings, coverage, frontier } = data;
  const { cell: waiveCell, reason: waiveReason } = state.frontierWaive;
  const { pending: waiveBusy, error: waiveErr } = state.requests.frontierWaive;
  // Test scope list + add-form state.
  const { rows: scope } = state.scope;
  const { pending: scopeBusy, error: scopeErr } = state.requests.scope;
  const { kind: scopeKind, value: scopeValueInput } = state.scope.form;
  // Goal management: goal list + add form + inline edit state.
  const { items: goals } = state.goals;
  const { pending: goalBusy, error: goalErr } = state.requests.goals;
  const { text: goalText, vulnclass: goalVuln } = state.goals.form;
  const { id: editingGoalId, text: editText, vulnclass: editVuln } = state.goals.editor;
  // Inline operator-waiver form for a single goal (see waiveGoal below).
  const [goalWaiveId, setGoalWaiveId] = React.useState<string | null>(null);
  const [goalWaiveReason, setGoalWaiveReason] = React.useState("");
  const [goalWaiveBusy, setGoalWaiveBusy] = React.useState(false);
  const [goalWaiveErr, setGoalWaiveErr] = React.useState("");
  // Constraint management: constraint list + add form + inline edit state.
  const { items: constraints } = state.constraints;
  const { pending: conBusy, error: conErr } = state.requests.constraints;
  const { text: conText, kind: conKind } = state.constraints.form;
  const { id: editingConId, text: editConText, kind: editConKind } = state.constraints.editor;

  // What each list read last answered: an empty list is only "none" after a successful read.
  const [reads, setReads] = React.useState<Partial<Record<ListRead, ReadStatus>>>({});
  const lastReadRef = React.useRef(new Map<ListRead, number>());
  const markRead = React.useCallback((key: ListRead) => {
    lastReadRef.current.set(key, Date.now());
    setReads((prev) => (prev[key] === READ_OK ? prev : { ...prev, [key]: READ_OK }));
  }, []);
  const markFailed = React.useCallback((key: ListRead, e: unknown) => {
    setReads((prev) => ({ ...prev, [key]: readFailed(e, lastReadRef.current.get(key) ?? null) }));
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: another task starts with nothing read.
  React.useEffect(() => {
    lastReadRef.current.clear();
    setReads({});
  }, [taskId]);

  const loadTokens = React.useCallback(async () => {
    try {
      const resp = await api.tokensByModel(taskId);
      dispatch({ type: "tokensLoaded", models: resp.models, side: resp.side });
      markRead("tokens");
    } catch (e) {
      markFailed("tokens", e);
    }
  }, [taskId, markRead, markFailed]);

  const loadScope = React.useCallback(async () => {
    try {
      const resp = await api.taskScope(taskId);
      dispatch({ type: "scopeLoaded", rows: resp.scope });
      setSandboxOff(resp.sandbox_mode === "off");
      markRead("scope");
    } catch (e) {
      markFailed("scope", e);
    }
  }, [taskId, markRead, markFailed]);

  const loadGoals = React.useCallback(async () => {
    try {
      const resp = await api.taskGoals(taskId);
      dispatch({ type: "goalsLoaded", goals: resp.goals });
      markRead("goals");
    } catch (e) {
      markFailed("goals", e);
    }
  }, [taskId, markRead, markFailed]);

  const addGoal = async () => {
    const text = goalText.trim();
    if (!text) return;
    dispatch({ type: "request/started", key: "goals" });
    try {
      await api.addGoal(taskId, text, goalVuln.trim() || undefined);
      dispatch({ type: "goalAdded" });
      await loadGoals();
    } catch (e) {
      dispatch({ type: "request/failed", key: "goals", error: e instanceof Error ? e.message : t("Failed to add") });
    } finally {
      dispatch({ type: "request/finished", key: "goals" });
    }
  };

  const saveEditGoal = async (g: TaskGoal) => {
    const text = editText.trim();
    if (!text) return;
    dispatch({ type: "request/started", key: "goals" });
    try {
      await api.updateGoal(taskId, g.id, text, editVuln.trim() || undefined);
      dispatch({ type: "goalEditCancelled" });
      await loadGoals();
    } catch (e) {
      dispatch({ type: "request/failed", key: "goals", error: e instanceof Error ? e.message : t("Failed to save") });
    } finally {
      dispatch({ type: "request/finished", key: "goals" });
    }
  };

  const [reopening, setReopening] = React.useState<TaskGoal | null>(null);
  const reopenGoal = async (g: TaskGoal) => {
    setReopening(null);
    dispatch({ type: "request/started", key: "goals" });
    try {
      const { warning } = await api.reopenGoal(g.id);
      if (warning) toast.warning(visibleText(warning));
      else toast.success(t("Goal reopened"));
    } catch (e) {
      dispatch({ type: "request/failed", key: "goals", error: e instanceof Error ? e.message : t("Failed to save") });
    } finally {
      // Also after a failure: a 409 means the goal is no longer met.
      await loadGoals();
      dispatch({ type: "request/finished", key: "goals" });
    }
  };

  const removeGoal = async (g: TaskGoal) => {
    dispatch({ type: "goalRemoved", id: g.id });
    try {
      await api.deleteGoal(taskId, g.id);
    } catch (e) {
      deleteFailed(e);
      await loadGoals(); // delete failed: re-fetch to restore
    }
  };

  // Operator waiver of a single goal. Kept in local state: it is a transient
  // inline form, unlike the add/edit forms the reducer owns.
  const waiveGoal = async (g: TaskGoal) => {
    const reason = goalWaiveReason.trim();
    if (!reason || goalWaiveBusy) return;
    setGoalWaiveBusy(true);
    setGoalWaiveErr("");
    try {
      await api.waiveGoal(taskId, g.id, reason);
      setGoalWaiveId(null);
      setGoalWaiveReason("");
      await loadGoals();
    } catch (e) {
      setGoalWaiveErr(e instanceof Error ? e.message : t("Failed to save"));
    } finally {
      setGoalWaiveBusy(false);
    }
  };

  const loadConstraints = React.useCallback(async () => {
    try {
      const resp = await api.taskConstraints(taskId);
      dispatch({ type: "constraintsLoaded", constraints: resp.constraints });
      markRead("constraints");
    } catch (e) {
      markFailed("constraints", e);
    }
  }, [taskId, markRead, markFailed]);

  const addConstraint = async () => {
    const text = conText.trim();
    if (!text) return;
    dispatch({ type: "request/started", key: "constraints" });
    try {
      await api.addConstraint(taskId, text, conKind);
      dispatch({ type: "constraintAdded" });
      await loadConstraints();
    } catch (e) {
      dispatch({
        type: "request/failed",
        key: "constraints",
        error: e instanceof Error ? e.message : t("Failed to add"),
      });
    } finally {
      dispatch({ type: "request/finished", key: "constraints" });
    }
  };

  const saveEditConstraint = async (c: TaskConstraint) => {
    const text = editConText.trim();
    if (!text) return;
    dispatch({ type: "request/started", key: "constraints" });
    try {
      await api.updateConstraint(taskId, c.id, text, editConKind);
      dispatch({ type: "constraintEditCancelled" });
      await loadConstraints();
    } catch (e) {
      dispatch({
        type: "request/failed",
        key: "constraints",
        error: e instanceof Error ? e.message : t("Failed to save"),
      });
    } finally {
      dispatch({ type: "request/finished", key: "constraints" });
    }
  };

  const removeConstraint = async (c: TaskConstraint) => {
    dispatch({ type: "constraintRemoved", id: c.id });
    try {
      await api.deleteConstraint(taskId, c.id);
    } catch (e) {
      deleteFailed(e);
      await loadConstraints(); // delete failed: re-fetch to restore
    }
  };

  const { run: runScopeWrite, dialog: scopeConfirmDialog } = useBroadScopeConfirm();
  const [companyAdd, setCompanyAdd] = React.useState<CompanyAdd | null>(null);
  const [sandboxOff, setSandboxOff] = React.useState(false);

  const addScope = async () => {
    const value = scopeValueInput.trim();
    if (!value) return;
    dispatch({ type: "request/started", key: "scope" });
    try {
      // Read scope first: the banner may have approved a host since this tab
      // loaded, and reusing a stale row would create a second grant because the
      // server's conflict key includes kind.
      const current = (await api.taskScope(taskId)).scope;
      const target = scopeAddTarget(scopeKind, value, current, taskId);
      if (target.kind === "company") {
        // A company opens a whole network, and adding it again replaces what was
        // frozen: list both before writing.
        const preview = await api.previewTaskCompany(taskId, target.value);
        const row = current.find((r) => r.company_id === preview.company_id && String(r.task_id) === taskId);
        setCompanyAdd({ ...preview, frozen: row?.frozen ?? [] });
        return;
      }
      const wrote = await runScopeWrite(
        (c) => api.addTaskScope(taskId, target.kind, target.value, undefined, c),
        (typed, c) => api.addTaskScope(taskId, "subdomain", typed, undefined, c),
      );
      if (!wrote) return;
      dispatch({ type: "scopeAdded" });
      await loadScope();
    } catch (e) {
      dispatch({ type: "request/failed", key: "scope", error: e instanceof Error ? e.message : t("Failed to add") });
    } finally {
      dispatch({ type: "request/finished", key: "scope" });
    }
  };

  const addCompany = async (pending: CompanyAdd) => {
    setCompanyAdd(null);
    dispatch({ type: "request/started", key: "scope" });
    try {
      await api.addTaskScope(taskId, "company", String(pending.company_id), undefined, undefined, pending.version);
      dispatch({ type: "scopeAdded" });
      await loadScope();
    } catch (e) {
      const now = e instanceof ApiError ? e.companyPreview : undefined;
      if (now) {
        toast.warning(t("The company rules changed. Read the new list and approve again."));
        setCompanyAdd({ ...now, frozen: pending.frozen });
      } else {
        dispatch({ type: "request/failed", key: "scope", error: e instanceof Error ? e.message : t("Failed to add") });
      }
    } finally {
      dispatch({ type: "request/finished", key: "scope" });
    }
  };

  const removeScope = async (row: TaskScopeRow) => {
    dispatch({ type: "scopeRemoved", id: row.id });
    try {
      await api.deleteTaskScope(taskId, row.id);
    } catch (e) {
      deleteFailed(e); // Re-read below: the row comes back.
    }
    // The other rows' states depend on the one removed.
    await loadScope();
  };

  // Re-run one: set back to open (optimistic local state update, 3s poll as backstop); a worker re-claims it and runs from scratch.
  const rerunOne = async (id: string) => {
    dispatch({ type: "rerunMarked", key: id, on: true });
    try {
      await api.rerunIntent(taskId, id);
      dispatch({ type: "intentRerun", id });
    } catch {
      // Ignore failures: the next poll still shows blocked and the user can click again
    } finally {
      dispatch({ type: "rerunMarked", key: id, on: false });
    }
  };

  // Re-run all of this task's blocked and budget-cut intents in bulk.
  const rerunAll = async () => {
    dispatch({ type: "rerunMarked", key: "__all__", on: true });
    try {
      await api.rerunBlocked(taskId);
      dispatch({ type: "blockedIntentsRerun" });
    } catch {
      // ignore
    } finally {
      dispatch({ type: "rerunMarked", key: "__all__", on: false });
    }
  };

  React.useEffect(() => {
    let cancelled = false;
    let loading = false;

    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [taskResp, statsResp, intentsResp, findingsResp] = await Promise.all([
          api.task(taskId),
          api.stats(taskId),
          api.intents(taskId),
          api.findings(taskId),
        ]);
        if (cancelled) return;
        const activeTask = statsResp.active_task;
        dispatch({
          type: "overviewLoaded",
          task: activeTask
            ? {
                ...taskResp,
                in_flight: activeTask.in_flight,
                goals_total: activeTask.goals_total,
                goals_met: activeTask.goals_met,
                engine_mode: statsResp.engine_mode ?? activeTask.engine_mode,
                paused: activeTask.paused,
              }
            : taskResp,
          stats: statsResp,
          intents: intentsResp,
          findings: findingsResp,
        });
        // coverage is independent + may 503 when no asset store — fetch separately so
        // its failure never blocks the others. GET /tasks/{id}/coverage already embeds
        // `frontier` in coverage mode; only fall back to /coverage/frontier if absent.
        api
          .taskCoverage(taskId)
          .then((c) => {
            if (cancelled) return;
            dispatch({ type: "coverageLoaded", coverage: c });
            if (c.frontier) {
              dispatch({ type: "frontierLoaded", frontier: c.frontier });
            } else if (taskResp.task_mode === "coverage") {
              api
                .taskCoverageFrontier(taskId)
                .then((f) => {
                  if (!cancelled) dispatch({ type: "frontierLoaded", frontier: f });
                })
                .catch(() => {
                  // Degrade gracefully when frontier endpoint is unavailable or transient.
                });
            }
          })
          .catch(() => {
            // A transient coverage failure is retried by the next poll.
          });
      } catch {
        // transient errors are ignored; the next poll will retry
      } finally {
        loading = false;
      }
    };

    void load();
    void loadScope();
    void loadTokens();
    void loadGoals();
    void loadConstraints();
    // Scope states change with approvals made elsewhere (banner, Turbo card).
    const stopScopePolling = setVisibleInterval(() => void loadScope(), 15_000);
    const stopPolling = setVisibleInterval(() => {
      void load();
      void loadTokens();
      void loadGoals();
      void loadConstraints();
    }, 3000);
    return () => {
      cancelled = true;
      stopPolling();
      stopScopePolling();
    };
  }, [taskId, loadScope, loadTokens, loadGoals, loadConstraints]);

  const running = intents.filter((i) => i.state === "running");
  const open = intents.filter((i) => i.state === "open");
  const blocked = intents.filter((i) => i.state === "blocked");
  const rerunnable = intents.filter(isRerunnable);
  const taskFindings = findings.filter((f) => f.task_id === taskId);
  const goalsPct = task?.goals_total ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100) : 0;
  const frontierPct = frontier ? frontierProgressPct(frontier) : null;
  const submitFrontierWaive = async () => {
    if (!waiveCell || !canSubmitWaiver(waiveReason)) return;
    dispatch({ type: "request/started", key: "frontierWaive" });
    try {
      const resp = await api.waiveTaskCoverageFrontier(taskId, [frontierWaiveKey(waiveCell)], waiveReason.trim());
      dispatch({ type: "frontierWaived", frontier: resp.frontier });
    } catch (e) {
      dispatch({ type: "request/failed", key: "frontierWaive", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "frontierWaive" });
    }
  };
  // Token totals (across all models) for the card header overview.
  const tokenTotals = modelTokens.reduce(
    (acc, m) => {
      acc.input += m.input_tokens;
      acc.output += m.output_tokens;
      acc.cacheRead += m.cache_read_tokens;
      acc.cacheWrite += m.cache_write_tokens;
      acc.calls += m.calls;
      return acc;
    },
    { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 },
  );

  return (
    <div className="flex flex-col gap-4">
      {/* Original task description and goal (as filled in at creation), pinned at the top for reference. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <TargetIcon className="size-4 text-primary" /> {t("Task description & goal")}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">{t("Description")}</div>
            <p className="text-sm whitespace-pre-wrap break-words">{task?.description?.trim() || "—"}</p>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">{t("Goal")}</div>
            <p className="text-sm whitespace-pre-wrap break-words">{task?.goal?.trim() || "—"}</p>
          </div>
        </CardContent>
      </Card>
      <TaskSourcesCard key={taskId} taskId={taskId} sources={task?.sources ?? []} />
      {/* Goal management: view/add/edit/delete this task's exploration goals. Adds and edits notify the planner and revive the task;
          deletes only notify the planner (no revival). A goal = a final deliverable/verifiable outcome, not an attack step or recon action. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecksIcon className="size-4 text-primary" /> {t("Goal management")}
            <span className="text-muted-foreground text-xs font-normal">
              {t("(final verifiable goals, {count} in total; adds/edits notify the planner and revive the task)", {
                count: reads.goals?.ok || goals.length > 0 ? goals.length : "?",
              })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {task?.status === "paused" && (
            <p className="text-xs text-amber-500">
              {task.stopping
                ? t("This task is still stopping. It cannot be resumed until its processes are confirmed stopped.")
                : t("This task is paused. Adding, editing or waiving a goal resumes it.")}
            </p>
          )}
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder={t("Add a goal, e.g. 'gain unauthorized access with an admin account'")}
              value={goalText}
              onChange={(e) => dispatch({ type: "goalFormChanged", patch: { text: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Input
              className="h-7 w-32 text-sm"
              placeholder={t("Vulnerability class (optional)")}
              value={goalVuln}
              onChange={(e) => dispatch({ type: "goalFormChanged", patch: { vulnclass: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addGoal();
              }}
              disabled={goalBusy}
            />
            <Button size="sm" variant="outline" disabled={goalBusy || !goalText.trim()} onClick={() => void addGoal()}>
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {goalErr && <span className="text-xs text-red-500">{goalErr}</span>}
          </div>
          {/* Goal list */}
          <ReadGate
            read={reads.goals}
            empty={goals.length === 0}
            emptyText={t(
              "No goals yet. Once added, the planner dispatches exploration intents from them and judges completion.",
            )}
            onRetry={() => void loadGoals()}
          >
            <div className="flex flex-col gap-1.5">
              {goals.map((g) =>
                goalWaiveId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 flex-1 text-sm"
                      maxLength={MAX_WAIVER_REASON_LEN}
                      placeholder={t("Reason for waiving (required, max 500 chars)")}
                      value={goalWaiveReason}
                      disabled={goalWaiveBusy}
                      onChange={(e) => setGoalWaiveReason(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && canSubmitWaiver(goalWaiveReason)) void waiveGoal(g);
                        if (e.key === "Escape") setGoalWaiveId(null);
                      }}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      className="h-7 px-2.5 text-xs"
                      disabled={goalWaiveBusy || !canSubmitWaiver(goalWaiveReason)}
                      onClick={() => void waiveGoal(g)}
                    >
                      {t("Confirm waive")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      disabled={goalWaiveBusy}
                      onClick={() => setGoalWaiveId(null)}
                    >
                      {t("Cancel")}
                    </Button>
                    {goalWaiveErr && <span className="text-xs text-red-500">{goalWaiveErr}</span>}
                  </div>
                ) : editingGoalId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editText}
                      onChange={(e) => dispatch({ type: "goalEditorChanged", patch: { text: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") dispatch({ type: "goalEditCancelled" });
                      }}
                      disabled={goalBusy}
                      autoFocus
                    />
                    <Input
                      className="h-7 w-32 text-sm"
                      placeholder={t("Vulnerability class (optional)")}
                      value={editVuln}
                      onChange={(e) => dispatch({ type: "goalEditorChanged", patch: { vulnclass: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditGoal(g);
                        if (e.key === "Escape") dispatch({ type: "goalEditCancelled" });
                      }}
                      disabled={goalBusy}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy || !editText.trim()}
                      onClick={() => void saveEditGoal(g)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => dispatch({ type: "goalEditCancelled" })}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <StatusBadge domain="goal" value={g.state} />
                    <span className="min-w-0 flex-1 break-words">{visibleText(g.text)}</span>
                    {g.vulnclass && (
                      <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                        {g.vulnclass}
                      </span>
                    )}
                    {g.state === "abandoned" && (g.waiver_reason || g.waived_by || g.waived_at) && (
                      <span
                        className="text-muted-foreground max-w-64 shrink-0 truncate text-xs"
                        title={[g.waiver_reason, g.waived_by, g.waived_at].filter(Boolean).join(" · ")}
                      >
                        {g.waiver_reason ? `${t("Abandoned")}: ${g.waiver_reason}` : t("Abandoned")}
                        {g.waived_by ? ` — ${g.waived_by}` : ""}
                        {g.waived_at ? `, ${g.waived_at}` : ""}
                      </span>
                    )}
                    {g.state === "open" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 shrink-0 px-1.5"
                        disabled={goalBusy}
                        title={t("Waive")}
                        onClick={() => {
                          setGoalWaiveId(g.id);
                          setGoalWaiveReason("");
                          setGoalWaiveErr("");
                        }}
                      >
                        <ShieldCheckIcon className="size-3.5 text-amber-500" />
                      </Button>
                    )}
                    {g.state === "open" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 shrink-0 px-1.5"
                        disabled={goalBusy}
                        onClick={() => dispatch({ type: "goalEditStarted", goal: g })}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                    )}
                    {g.state === "met" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 shrink-0 px-1.5 text-xs"
                        disabled={goalBusy}
                        onClick={() => setReopening(g)}
                      >
                        <RotateCcwIcon className="size-3.5" /> {t("Reopen")}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => void removeGoal(g)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                    {g.proof && <GoalProofLine proof={g.proof} findings={findings} taskId={taskId} />}
                  </div>
                ),
              )}
            </div>
          </ReadGate>
        </CardContent>
      </Card>
      <AlertDialog open={reopening !== null} onOpenChange={(open) => !open && setReopening(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Reopen this goal?")}</AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">
              {t(
                "The proof is rejected, the goal is open again and the task resumes. A pause set by an operator stays.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <p className="wrap-anywhere text-sm">{visibleText(reopening?.text ?? "")}</p>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => reopening && void reopenGoal(reopening)}>{t("Reopen")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {/* Operation constraints: allow / deny. Constraints are injected into the planner/worker system prompt at the next
          planning round to bound exploration (injection can be toggled per planner/worker in system settings). Changes do not interrupt
          immediately; the next planning round picks them up naturally. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4 text-amber-500" /> {t("Operation constraints")}
            <span className="text-muted-foreground text-xs font-normal">
              {t(
                "(bounds planner/worker exploration, {count} in total; changes take effect at the next planning round)",
                { count: reads.constraints?.ok || constraints.length > 0 ? constraints.length : "?" },
              )}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={conKind}
              onChange={(e) =>
                dispatch({ type: "constraintFormChanged", patch: { kind: e.target.value as TaskConstraint["kind"] } })
              }
            >
              <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
              <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder={t("One operation constraint, e.g. 'test only the current port, do not scan other ports'")}
              value={conText}
              onChange={(e) => dispatch({ type: "constraintFormChanged", patch: { text: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addConstraint();
              }}
              disabled={conBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={conBusy || !conText.trim()}
              onClick={() => void addConstraint()}
            >
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {conErr && <span className="text-xs text-red-500">{conErr}</span>}
          </div>
          {/* Constraint list */}
          <ReadGate
            read={reads.constraints}
            empty={constraints.length === 0}
            emptyText={t(
              "No operation constraints yet. They are extracted automatically from the description/goal at task creation; you can also add, edit, or delete them here to bound which operations are allowed/denied.",
            )}
            onRetry={() => void loadConstraints()}
          >
            <div className="flex flex-col gap-1.5">
              {constraints.map((c) =>
                editingConId === c.id ? (
                  <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <NativeSelect
                      size="sm"
                      value={editConKind}
                      onChange={(e) =>
                        dispatch({
                          type: "constraintEditorChanged",
                          patch: { kind: e.target.value as TaskConstraint["kind"] },
                        })
                      }
                    >
                      <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
                      <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
                    </NativeSelect>
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editConText}
                      onChange={(e) => dispatch({ type: "constraintEditorChanged", patch: { text: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void saveEditConstraint(c);
                        if (e.key === "Escape") dispatch({ type: "constraintEditCancelled" });
                      }}
                      disabled={conBusy}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !editConText.trim()}
                      onClick={() => void saveEditConstraint(c)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => dispatch({ type: "constraintEditCancelled" })}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={c.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                        c.kind === "allow"
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-red-500/15 text-red-600 dark:text-red-400"
                      }`}
                    >
                      {c.kind === "allow" ? t("Allow") : t("Deny")}
                    </span>
                    <span className="min-w-0 flex-1 break-words">{c.text}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => dispatch({ type: "constraintEditStarted", constraint: c })}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => void removeConstraint(c)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          </ReadGate>
        </CardContent>
      </Card>
      <TaskInterceptRulesCard taskId={taskId} />
      {task?.task_mode === "coverage" && frontier && (
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <TargetIcon className="size-4 text-sky-500" /> {t("Coverage frontier")}
              <Badge variant="secondary">{t("Coverage mode")}</Badge>
              {frontier.coverage_profile && <Badge variant="outline">{frontier.coverage_profile}</Badge>}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">
                {frontierPct != null ? `${frontierPct}%` : "—"}
              </span>
              <span className="text-muted-foreground text-sm tabular-nums">
                {t("Closed {closed} / {total}", {
                  closed: Math.max(0, frontier.total_count - frontier.open_count),
                  total: frontier.total_count,
                })}
              </span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t("Open: {open}", { open: frontier.open_count })}
              </span>
            </div>
            {frontierPct != null && <Progress value={frontierPct} />}
            {frontier.capped && (
              <p className="flex items-center gap-1.5 text-xs text-amber-600 dark:text-amber-400">
                <AlertTriangleIcon className="size-3.5 shrink-0" />
                {t("Frontier cell cap reached; additional surfaces may not be tracked.")}
              </p>
            )}
            {Object.keys(frontier.counts_by_state ?? {}).length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {Object.entries(frontier.counts_by_state).map(([st, count]) => (
                  <span key={st} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">{st}</span>{" "}
                    <span className="tabular-nums font-medium">{count}</span>
                  </span>
                ))}
              </div>
            )}
            {frontier.top_uncovered.length > 0 ? (
              <div className="flex flex-col gap-2">
                <span className="text-xs font-medium">{t("Top uncovered blind spots")}</span>
                <div className="flex flex-col gap-1.5">
                  {frontier.top_uncovered.map((cell) => {
                    const key = frontierCellKey(cell);
                    const selected = isSameFrontierKey(waiveCell, cell);
                    return (
                      <div key={key} className="flex flex-col gap-2 rounded-md border px-2.5 py-1.5 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {cell.risk_area}
                          </Badge>
                          <code className="min-w-0 flex-1 truncate font-mono">{cell.surface}</code>
                          {cell.vector && (
                            <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono">
                              vector={cell.vector}
                            </span>
                          )}
                          {cell.actor && (
                            <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono">
                              actor={cell.actor}
                            </span>
                          )}
                          {cell.requires_device && (
                            <Badge variant="secondary" className="font-mono text-[11px]">
                              device
                            </Badge>
                          )}
                          <span className="text-muted-foreground">{cell.state}</span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-xs"
                            disabled={waiveBusy}
                            onClick={() => dispatch({ type: "frontierWaiveOpened", cell })}
                          >
                            {t("Waive")}
                          </Button>
                        </div>
                        {selected && (
                          <div className="flex flex-col gap-2 border-t pt-2">
                            <span className="font-medium">{t("Waive frontier cell")}</span>
                            <div className="flex flex-wrap items-center gap-2">
                              <Input
                                className="h-7 flex-1 text-xs"
                                maxLength={MAX_WAIVER_REASON_LEN}
                                placeholder={t("Reason for waiving (required, max 500 chars)")}
                                value={waiveReason}
                                disabled={waiveBusy}
                                onChange={(e) =>
                                  dispatch({ type: "frontierWaiveReasonChanged", reason: e.target.value })
                                }
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" && canSubmitWaiver(waiveReason)) void submitFrontierWaive();
                                  if (e.key === "Escape") dispatch({ type: "frontierWaiveClosed" });
                                }}
                              />
                              <Button
                                type="button"
                                size="sm"
                                className="h-7 px-2.5 text-xs"
                                disabled={waiveBusy || !canSubmitWaiver(waiveReason)}
                                onClick={() => void submitFrontierWaive()}
                              >
                                {t("Confirm waive")}
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                className="h-7 px-2 text-xs"
                                disabled={waiveBusy}
                                onClick={() => dispatch({ type: "frontierWaiveClosed" })}
                              >
                                {t("Cancel")}
                              </Button>
                            </div>
                            {waiveErr && <p className="text-xs text-red-500">{waiveErr}</p>}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">{t("All tracked frontier cells are covered or waived.")}</p>
            )}
          </CardContent>
        </Card>
      )}
      {coverage?.enabled && (coverage.scope_rows > 0 || (coverage.gaps?.length ?? 0) > 0 || coverage.excluded) && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TargetIcon className="size-4 text-emerald-500" /> {t("Asset test coverage")}
              <span className="text-muted-foreground text-xs font-normal">
                {t("(rough estimate, for reference only)")}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">
                {coverage.pct != null ? Math.round(coverage.pct * 100) + "%" : "—"}
              </span>
              <span className="text-muted-foreground text-sm">
                {t("Tested {tested} / in scope {total}", { tested: coverage.tested, total: coverage.denominator })}
              </span>
            </div>
            {coverage.pct != null && <Progress value={Math.round(coverage.pct * 100)} />}
            {coverage.by_type.length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {coverage.by_type.map((b) => (
                  <span key={b.type} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">
                      {(taskAssetTypeLabel as (x: NewAssetType) => string | undefined)(b.type as NewAssetType) ||
                        b.type}
                    </span>{" "}
                    <span className="tabular-nums font-medium">
                      {b.tested}/{b.total}
                    </span>
                  </span>
                ))}
              </div>
            )}
            {coverage.excluded?.map((e) => (
              <p key={e.company} className="text-muted-foreground text-xs">
                {t(
                  "Assets of {company} left out of this coverage: {count}. Link the company to the task to include them.",
                  { company: e.company, count: e.count },
                )}
              </p>
            ))}
            {coverage.completeness && !coverage.completeness.complete && (
              <p className="text-muted-foreground text-xs">{coverage.completeness.caveat}</p>
            )}
            {coverage.gaps && (
              <div className="text-xs">
                <span className="font-medium">{t("Coverage gaps: {count}", { count: coverage.gaps.length })}</span>
                <ul className="text-muted-foreground mt-1 list-disc pl-4">
                  {coverage.gaps.map((g, i) => (
                    <li key={i}>
                      {t(g.kind)} {g.surface ? g.surface + " " : ""}
                      {g.risk_area}
                      {g.vector ? ` [vector=${g.vector}]` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {/* LLM token usage: grouped by model, data from llm_records (requires LLM recording enabled). */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> {t("LLM token usage")}
            <span className="text-muted-foreground text-xs font-normal">
              {tokenTotals.calls > 0
                ? t("(per model, {count} calls in total)", { count: tokenTotals.calls })
                : t("(per model)")}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <ReadGate
            read={reads.tokens}
            empty={modelTokens.length === 0}
            emptyText={t("No LLM usage yet (the task has made no calls, or records are still being written).")}
            onRetry={() => void loadTokens()}
          >
            <div className="flex flex-col gap-3">
              {/* Totals overview */}
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Input")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.input)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Output")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.output)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Cache read")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.cacheRead)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Cache hit rate")} </span>
                  <span className="font-semibold text-emerald-500">
                    {cacheHitRate(tokenTotals.cacheRead, tokenTotals.input)}
                  </span>
                </span>
              </div>
              {/* Per-model detail table */}
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-muted-foreground border-b text-left text-xs">
                      <th className="py-1.5 pr-3 font-medium">{t("Model")}</th>
                      <th className="py-1.5 pr-3 text-right font-medium">{t("Calls")}</th>
                      <th className="py-1.5 pr-3 text-right font-medium">{t("Input")}</th>
                      <th className="py-1.5 pr-3 text-right font-medium">{t("Output")}</th>
                      <th className="py-1.5 pr-3 text-right font-medium">{t("Cache read")}</th>
                      <th className="py-1.5 text-right font-medium">{t("Hit rate")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {modelTokens.map((m) => (
                      <tr key={m.model} className="border-b last:border-0">
                        <td className="max-w-[16rem] truncate py-1.5 pr-3 font-mono text-xs" title={m.model}>
                          {m.model}
                        </td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{m.calls}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{formatTokens(m.input_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{formatTokens(m.output_tokens)}</td>
                        <td className="py-1.5 pr-3 text-right tabular-nums">{formatTokens(m.cache_read_tokens)}</td>
                        <td className="py-1.5 text-right tabular-nums text-emerald-500">
                          {cacheHitRate(m.cache_read_tokens, m.input_tokens)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {sideTokens.btw > 0 && (
                <p className="text-muted-foreground text-xs">
                  {t("Side questions (/btw): {count} tokens, outside the budget", {
                    count: formatTokens(sideTokens.btw),
                  })}
                </p>
              )}
              {sideTokens.reporter > 0 && (
                <p className="text-muted-foreground text-xs">
                  {t("Reporter: {count} tokens, outside the budget", { count: formatTokens(sideTokens.reporter) })}
                </p>
              )}
            </div>
          </ReadGate>
        </CardContent>
      </Card>
      {/* Test scope: coverage denominator (only approved entries grant egress); can be edited manually. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Test scope")}
            <span className="text-muted-foreground text-xs font-normal">
              {t("(coverage scope; only approved entries grant worker egress, {count} in total)", {
                count: reads.scope?.ok || scope.length > 0 ? scope.length : "?",
              })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={scopeKind}
              onChange={(e) =>
                dispatch({ type: "scopeFormChanged", patch: { kind: e.target.value as TaskScopeRow["kind"] } })
              }
            >
              <NativeSelectOption value="root_domain">{t("Root domain")}</NativeSelectOption>
              <NativeSelectOption value="subdomain">{t("Subdomain")}</NativeSelectOption>
              <NativeSelectOption value="ip">IP</NativeSelectOption>
              <NativeSelectOption value="cidr">CIDR</NativeSelectOption>
              <NativeSelectOption value="icp">ICP</NativeSelectOption>
              <NativeSelectOption value="keyword">{t("Keyword")}</NativeSelectOption>
              <NativeSelectOption value="company">{t("Company")}</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 w-56 text-sm"
              placeholder={
                scopeKind === "company"
                  ? t("Company name or id")
                  : scopeKind === "ip" || scopeKind === "cidr"
                    ? t("e.g. 10.0.0.1 or 10.0.0.0/24")
                    : scopeKind === "icp"
                      ? t("e.g. Beijing ICP No.12345678-1")
                      : scopeKind === "keyword"
                        ? t("e.g. a company-name keyword")
                        : t("e.g. example.com")
              }
              value={scopeValueInput}
              onChange={(e) => dispatch({ type: "scopeFormChanged", patch: { value: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addScope();
              }}
              disabled={scopeBusy}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={scopeBusy || !scopeValueInput.trim()}
              onClick={() => void addScope()}
            >
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {scopeErr && <span className="text-xs text-red-500">{scopeErr}</span>}
            <HostServicesWarning value={scopeValueInput} />
          </div>
          <ScopeStateNotice
            sandboxOff={sandboxOff}
            unread={!reads.scope?.ok}
            finished={task?.status === "done" || task?.status === "failed" || task?.status === "timeout"}
          />
          {/* Scope list */}
          <ReadGate
            read={reads.scope}
            empty={scope.length === 0}
            emptyText={t("No test scope yet; once added it serves as the asset coverage denominator.")}
            onRetry={() => void loadScope()}
          >
            <div className="flex flex-col gap-1.5">
              {scope.map((row) => (
                <div key={row.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                    {SCOPE_KIND_LABELS[row.kind]}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">
                    {visibleText(row.display ?? scopeValue(row))}
                  </span>
                  {row.egress_state && (
                    <Badge variant={row.egress_state === "open" ? "default" : "outline"}>{egressRowLabel(row)}</Badge>
                  )}
                  <span className="text-muted-foreground shrink-0 text-xs">{SCOPE_SOURCE_LABELS[row.source]}</span>
                  {row.task_id.toString() === taskId ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      onClick={() => void removeScope(row)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  ) : (
                    <span className="text-muted-foreground shrink-0 text-xs">{t("Inherited")}</span>
                  )}
                  <ScopeRowDetail row={row} sandboxOff={sandboxOff} />
                </div>
              ))}
            </div>
          </ReadGate>
        </CardContent>
      </Card>
      {scopeConfirmDialog}
      <CompanyScopeDialog pending={companyAdd} onCancel={() => setCompanyAdd(null)} onConfirm={addCompany} />
      <TurboNetworkCard taskId={taskId} />
      <ApprovedTargetsCard key={`pins-${taskId}`} taskId={taskId} />
      {/* Egress: what the per-task proxy enforces and its recent decisions */}
      <TaskEgressCard taskId={taskId} />
      <PassthroughCard key={taskId} taskId={taskId} />
      {/* World model: renders nothing while the optional feature is off and has recorded nothing */}
      <TaskJepaCard taskId={taskId} />
      {/* Heartbeat */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ActivityIcon className="size-4 text-blue-500" /> {t("Heartbeat")}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <div className="text-xs text-muted-foreground">{t("Engine state")}</div>
            <StatusBadge
              domain="engine"
              value={stats?.engine_mode ?? task?.engine_mode ?? "idle"}
              dot
              className="mt-1"
            />
          </div>
          <div>
            <div className="text-xs text-muted-foreground">{t("Running workers")}</div>
            <div className="mt-1 text-lg font-semibold tabular-nums">{running.length}</div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">{t("Last activity")}</div>
            <div className="mt-1 inline-flex items-center gap-1 text-sm">
              <ClockIcon className="size-3.5" />
              {task?.last_activity ? new Date(task.last_activity).toLocaleTimeString(intlLocale) : "—"}
            </div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">
              {t("Goals {met}/{total}", { met: task?.goals_met ?? 0, total: task?.goals_total ?? 0 })}
            </div>
            <Progress value={goalsPct} className="mt-2" />
          </div>
          {task?.completed_unix && task.completed_unix > 0 ? (
            <div>
              <div className="text-xs text-muted-foreground">{t("Completed at")}</div>
              <div className="mt-1 inline-flex items-center gap-1 text-sm">
                <ClockIcon className="size-3.5" />
                {new Date(task.completed_unix * 1000).toLocaleString(intlLocale)}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Work set */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <TargetIcon className="size-4" /> {t("Running intents")}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {running.slice(0, 6).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
              </div>
            ))}
            {running.length === 0 && <p className="text-sm text-muted-foreground">{t("No running intents")}</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-amber-500" /> {t("Needs attention")}
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-sm">
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{taskFindings.length}</div>
              <div className="text-xs text-muted-foreground">{t("Confirmed vulnerabilities")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-blue-600">{running.length}</div>
              <div className="text-xs text-muted-foreground">{t("Running")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums">{open.length}</div>
              <div className="text-xs text-muted-foreground">{t("frontier open")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{blocked.length}</div>
              <div className="text-xs text-muted-foreground">{t("Blocked intents")}</div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BugIcon className="size-4 text-red-500" /> {t("Recent findings")}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {taskFindings.slice(0, 6).map((f) => (
              <div key={f.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="severity" value={f.severity} dot />
                <span className="min-w-0 flex-1 truncate">{f.summary}</span>
              </div>
            ))}
            {taskFindings.length === 0 && <p className="text-sm text-muted-foreground">{t("No findings yet")}</p>}
          </CardContent>
        </Card>
      </div>

      {/* Blocked intents — errored/blocked intents (e.g. LLM network issues), or ones the run budget cut short, that can be re-run in one click: set back to open,
          a worker re-claims and re-runs from scratch (data already written to the graph is kept); a terminal/paused task is revived automatically. */}
      {rerunnable.length > 0 && (
        <Card className="border-red-500/30">
          <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-red-500" /> {t("Blocked/errored intents")}
              <span className="text-xs font-normal text-muted-foreground">
                {t("({count} in total, re-runnable)", { count: rerunnable.length })}
              </span>
            </CardTitle>
            <Button size="sm" variant="outline" disabled={rerunning.has("__all__")} onClick={() => void rerunAll()}>
              <RefreshCwIcon className={`size-3.5 ${rerunning.has("__all__") ? "animate-spin" : ""}`} />
              {t("Re-run all")}
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {task?.status === "paused" && (
              <p className="text-xs text-amber-500">
                {task.stopping
                  ? t("This task is still stopping. It cannot be resumed until its processes are confirmed stopped.")
                  : t("This task is paused. Rerunning an intent resumes it.")}
              </p>
            )}
            {rerunnable.slice(0, 20).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 shrink-0 px-2 text-xs"
                  disabled={rerunning.has(i.id)}
                  onClick={() => void rerunOne(i.id)}
                >
                  <RefreshCwIcon className={`size-3 ${rerunning.has(i.id) ? "animate-spin" : ""}`} />
                  {t("Re-run")}
                </Button>
              </div>
            ))}
            {rerunnable.length > 20 && (
              <p className="text-xs text-muted-foreground">
                {t('Only the first 20 are shown; click "Re-run all" to handle the remaining {count}.', {
                  count: rerunnable.length - 20,
                })}
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">
        <StatCard label={t("Open intents")} value={open.length} icon={ShieldCheckIcon} sub={t("frontier open")} />
        <StatCard label={t("Confirmed findings")} value={taskFindings.length} icon={BugIcon} sub={t("this task")} />
        <StatCard
          label={t("Total intents")}
          value={intents.length}
          icon={AlertTriangleIcon}
          sub={t("all intents of this task")}
        />
      </div>
    </div>
  );
}

function egressDecisionVariant(decision: string) {
  if (decision === "deny" || decision === "deny_proxy" || decision === "proxy_error") return "destructive" as const;
  if (decision === "error") return "secondary" as const;
  return "default" as const;
}

// EgressPolicyLine says whether the latest network policy reached the task's sandbox.
function EgressPolicyLine({ policy }: { policy: EgressPolicyStatus }) {
  // "none": nothing was sent since the panel or the runner started; the next command brings the policy.
  if (policy.status === "none") return null;
  const bad = mayStillBeOpen(policy) || policy.status === "stopped" || Boolean(policy.closed_by);
  return (
    <div className={cn("flex flex-col gap-0.5 break-words text-xs", bad ? "text-red-500" : "text-muted-foreground")}>
      <span>
        {policyStatusLabel(policy.status)}
        {policy.applied_at ? ` · ${formatShortDateTime(policy.applied_at)}` : ""}
      </span>
      {mayStillBeOpen(policy) ? <span>{t("The host may still be reachable.")}</span> : null}
      {policy.closed_by ? <span>{closedByLabel(visibleText(policy.closed_by))}</span> : null}
      {policy.detail ? <span>{visibleText(policy.detail)}</span> : null}
    </div>
  );
}

// TaskEgressCard shows what the per-task egress proxy actually enforces (the allowlist it was started
// with) and what it decided lately, so an operator can tell a blocked host from an unapproved one.
// Read-only; no polling — refresh re-reads on demand.
function TaskEgressCard({ taskId }: { taskId: string }) {
  const [view, setView] = React.useState<TaskEgressView | null>(null);
  const [task, setTask] = React.useState<Task | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  // Switching between two task details keeps this card mounted, so a response must not land on the
  // task shown now; the request counter drops a response a newer read has superseded.
  const taskIdRef = React.useRef(taskId);
  taskIdRef.current = taskId;
  const requestRef = React.useRef(0);
  const readAtRef = React.useRef<number | null>(null);

  const load = React.useCallback(async () => {
    const request = ++requestRef.current;
    setBusy(true);
    setErr("");
    try {
      // The policy state comes with the task; the card still works without it.
      const [next, row] = await Promise.all([api.taskEgress(taskId), api.task(taskId).catch(() => null)]);
      if (taskIdRef.current !== taskId || requestRef.current !== request) return;
      setView(next);
      setTask(row);
      readAtRef.current = Date.now();
    } catch (e) {
      if (taskIdRef.current !== taskId || requestRef.current !== request) return;
      setErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && requestRef.current === request) setBusy(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    setView(null);
    setTask(null);
    readAtRef.current = null;
    void load();
  }, [load]);

  // Until the first answer arrives, every field is unknown: rendering defaults here would warn about an
  // empty allowlist and a missing audit file that the response has not denied yet.
  if (!view && !err) return null;

  // view is the last answer read; with an error it is stale, so no "nothing" below is a claim.
  const read = err ? readFailed(err, readAtRef.current) : READ_OK;
  // Newest first, whether the backend appended the entries oldest- or
  // newest-first. The notice below also fires when this cap hides entries the
  // response still carries, so a slice of 11 to 100 is not silently truncated.
  const allEntries = view?.entries ?? [];
  const recent = newestFirstEgressEntries(allEntries, egressRecentLimit);
  const olderHidden = olderEgressEntriesHidden(allEntries.length, recent.length, Boolean(view?.entries_truncated));

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Task egress")}
          {view?.sandbox_mode ? <Badge variant="secondary">{view.sandbox_mode}</Badge> : null}
        </CardTitle>
        <Button size="icon-xs" variant="ghost" aria-label={t("Refresh")} disabled={busy} onClick={() => void load()}>
          <RefreshCwIcon className={busy ? "animate-spin" : undefined} />
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {err ? <p className="text-xs text-red-500">{t("Load failed: {error}", { error: err })}</p> : null}
        {err && view ? <p className="text-muted-foreground text-xs">{readDetail(read)}</p> : null}
        {view?.scope_error ? <p className="text-xs text-amber-600 dark:text-amber-400">{view.scope_error}</p> : null}
        {task?.egress_state ? <EgressStatus state={task.egress_state} /> : null}
        {task?.egress_policy ? <EgressPolicyLine policy={task.egress_policy} /> : null}

        <TaskEgressAllowlist view={view} read={read} />

        {view && (
          <>
            <div className="text-muted-foreground text-xs">
              {view?.audit_written ? (
                <span>
                  {formatBytes(view.audit_size)} ·{" "}
                  {view.audit_mtime ? new Date(view.audit_mtime).toLocaleString(intlLocale) : "—"} ·{" "}
                  {t("decisions from egress.jsonl")}
                </span>
              ) : (
                <span>
                  {err ? <UnknownValue read={read} /> : t("The per-task audit file is not being written yet.")}
                </span>
              )}
            </div>

            {recent.length > 0 ? (
              <div className="flex flex-col gap-1">
                {recent.map((entry, i) => (
                  <div
                    key={egressEntryKey(i, entry)}
                    className="flex items-center gap-2 rounded-md border px-2 py-1 text-xs"
                  >
                    <span className="min-w-0 flex-1 truncate font-mono">
                      {entry.host}:{entry.port}
                    </span>
                    <Badge variant={egressDecisionVariant(entry.decision)}>{entry.decision}</Badge>
                    {entry.route ? <Badge variant="outline">{routeLabel(entry.route)}</Badge> : null}
                    <span className="text-muted-foreground truncate font-mono">{entry.resolved_ip}</span>
                    <span className="text-muted-foreground shrink-0">{formatShortDateTime(entry.ts)}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">
                {err ? <UnknownValue read={read} /> : t("No decisions recorded yet.")}
              </p>
            )}
            {olderHidden ? <p className="text-muted-foreground text-xs">{t("Older entries are not shown.")}</p> : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}

const JEPA_MODE_LABELS: Record<string, string> = {
  off: t("Off"),
  shadow: t("Shadow"),
  active: t("Active"),
};

// Operator wording of the world model service state the backend reports.
const JEPA_SERVICE_LABELS: Record<string, string> = {
  off: t("Not used"),
  closed: t("Reachable"),
  open: t("Unreachable"),
  half_open: t("Retrying"),
};

const JEPA_SURPRISE_LABELS: Record<string, string> = {
  structural_shift: t("Structure changed"),
  status_shift: t("Status changed"),
  new_route: t("New route"),
};

const jepaSurprisesShown = 5;

function jepaServiceVariant(service: string) {
  if (service === "open") return "destructive" as const;
  if (service === "half_open") return "secondary" as const;
  if (service === "off") return "outline" as const;
  return "default" as const;
}

// jepaRate is hit / (hit + other) as a whole percentage, or a dash when nothing was counted.
function jepaRate(hit: number, other: number): string {
  if (hit + other <= 0) return "-";
  return Math.round((hit / (hit + other)) * 100) + "%";
}

// TaskJepaCard shows the optional world model for this task: the service state, what it read and
// scored, how its predictions held up and the latest surprises. Read-only; no polling, refresh re-reads
// on demand. It renders nothing until the first answer arrives, and nothing while the feature is off
// and has recorded nothing for this task, so a default install keeps the tab unchanged.
function TaskJepaCard({ taskId }: { taskId: string }) {
  const jepa = useQuery({ queryKey: queryKeys.taskJepa(taskId), queryFn: () => api.taskJepa(taskId) });

  const view = jepa.data;
  if (!view) return null;
  const { status, counters, calibration, surprises } = view;
  if (status.mode === "off" && !status.recording && counters.observed === 0 && surprises.length === 0) return null;

  const cells: [string, number][] = [
    [t("Exchanges read"), counters.observed],
    [t("Calls scored"), counters.advised],
    [t("Held back, no change expected"), counters.pruned_noop],
    [t("Held back, refusal expected"), counters.pruned_block],
    [t("Surprises"), counters.surprises],
    [t("Surprises filtered out"), counters.suppressed],
  ];
  if (status.recording) cells.push([t("Transitions written (all tasks)"), status.transitions_written]);
  const dropping = status.recording && (status.transitions_dropped > 0 || status.exchanges_dropped > 0);

  const compared = calibration.compared;
  const calibrationCells: [string, string | number][] =
    compared > 0
      ? [
          [t("Transitions compared"), compared],
          [t("Mean uncertainty"), (calibration.uncertainty_sum / compared).toFixed(2)],
          [t("Mean surprise"), (calibration.surprise_sum / compared).toFixed(2)],
          [t("No-change precision"), jepaRate(calibration.noop_hit, calibration.noop_false)],
          [t("No-change recall"), jepaRate(calibration.noop_hit, calibration.noop_miss)],
          [t("Refusal precision"), jepaRate(calibration.block_hit, calibration.block_false)],
          [t("Refusal recall"), jepaRate(calibration.block_hit, calibration.block_miss)],
        ]
      : [];

  const shown = surprises.slice(0, jepaSurprisesShown);

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ActivityIcon className="size-4 text-violet-500" /> {t("World model")}
          <Badge variant="secondary">{JEPA_MODE_LABELS[status.mode] ?? status.mode}</Badge>
          <Badge variant={jepaServiceVariant(status.service)}>
            {JEPA_SERVICE_LABELS[status.service] ?? status.service}
          </Badge>
        </CardTitle>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={t("Refresh")}
          disabled={jepa.isFetching}
          onClick={() => void jepa.refetch()}
        >
          <RefreshCwIcon className={jepa.isFetching ? "animate-spin" : undefined} />
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {jepa.error ? <p className="text-xs text-red-500">{jepa.error.message}</p> : null}

        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">{t("Model")}</span>
            {status.model ? <span className="font-mono">{status.model}</span> : null}
            <span>{status.trained ? t("Trained") : t("Not trained yet")}</span>
          </div>
          {status.mode !== "off" && !status.trained ? (
            <p className="text-muted-foreground text-xs">{t("An untrained model is never acted on.")}</p>
          ) : null}
          {status.last_error && status.service !== "closed" ? (
            <p className="text-xs text-amber-600 dark:text-amber-400">
              {t("Last service error: {error}", { error: status.last_error })}
            </p>
          ) : null}
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {cells.map(([label, value]) => (
            <div key={label}>
              <div className="text-xs text-muted-foreground">{label}</div>
              <div className="mt-1 text-lg font-semibold tabular-nums">{value}</div>
            </div>
          ))}
        </div>
        {dropping ? (
          <p className="text-xs text-amber-600 dark:text-amber-400">
            {t("Recording is dropping under load: {transitions} transitions and {exchanges} exchanges dropped.", {
              transitions: status.transitions_dropped,
              exchanges: status.exchanges_dropped,
            })}
          </p>
        ) : null}

        {calibrationCells.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            <div className="text-muted-foreground text-xs">{t("Calibration")}</div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {calibrationCells.map(([label, value]) => (
                <div key={label}>
                  <div className="text-xs text-muted-foreground">{label}</div>
                  <div className="mt-1 text-sm font-semibold tabular-nums">{value}</div>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        {shown.length > 0 ? (
          <div className="flex flex-col gap-1">
            <div className="text-muted-foreground text-xs">{t("Latest surprises")}</div>
            {shown.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2 py-1 text-xs">
                <span className="text-muted-foreground shrink-0">{formatShortDateTime(s.created_at)}</span>
                <Badge variant="secondary">{JEPA_SURPRISE_LABELS[s.code] ?? s.code}</Badge>
                {s.asset_id != null ? <span>{t("Asset {id}", { id: s.asset_id })}</span> : null}
                <span className="min-w-0 truncate font-mono">{s.actor}</span>
                <span className="text-muted-foreground min-w-0 truncate font-mono">{s.exchange_id}</span>
                <span className="tabular-nums">{t("Score {score}", { score: s.surprise.toFixed(2) })}</span>
                {s.node_id != null ? <Badge variant="outline">{t("Hint written")}</Badge> : null}
              </div>
            ))}
            {surprises.length > shown.length ? (
              <p className="text-muted-foreground text-xs">
                {t("{count} more", { count: surprises.length - shown.length })}
              </p>
            ) : null}
            {status.mode === "shadow" ? (
              <p className="text-muted-foreground text-xs">{t("In shadow mode nothing acts on these.")}</p>
            ) : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

const TASK_RULE_KIND_OPTIONS: { value: AssetInterceptKind; label: string; placeholder: string }[] = [
  { value: "exact_domain", label: t("Domain (exact)"), placeholder: "example.gov.cn" },
  { value: "exact_ip", label: t("IP (exact)"), placeholder: "203.0.113.10" },
  { value: "exact_url", label: t("URL (exact)"), placeholder: "https://example.com/login" },
  { value: "domain_suffix", label: t("Domain (suffix)"), placeholder: "example.com" },
  { value: "fuzzy_domain", label: t("Domain (fuzzy)"), placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: t("IP (fuzzy)"), placeholder: "203.0.113." },
  { value: "fuzzy_url", label: t("URL (fuzzy)"), placeholder: "/admin" },
  { value: "cidr", label: "CIDR", placeholder: "192.168.0.0/16" },
];

const TASK_RULE_KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  TASK_RULE_KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

// An exact domain is exact for a block rule; as an allow rule it also opens the subdomains
// in the sandbox of a server that cannot enforce it exactly.
function taskRuleKindLabel(kind: AssetInterceptKind, action?: "block" | "allow", exactDomains?: boolean): string {
  return kind === "exact_domain" && action === "allow" && !exactDomains
    ? t("Domain (exact) and its subdomains")
    : TASK_RULE_KIND_LABEL[kind];
}

// TaskInterceptRulesCard manages "task-level asset intercept / allow rules" on the task detail overview:
// list + add + inline edit + delete + enable toggle. Rules apply to this task only and never enter the global table.
function TaskInterceptRulesCard({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(taskInterceptRulesCardReducer, initialTaskInterceptRulesCardState);
  const { rules } = state;
  const { pending: busy, error: err } = state.requests.save;
  const { action: newAction, kind: newKind, pattern: newPattern, note: newNote } = state.form;
  const { id: editId, action: editAction, kind: editKind, pattern: editPattern, note: editNote } = state.editor;
  // The gate is its own read and its own write, so it keeps local state beside the reducer.
  // targetGate is undefined until the task row is read, so the switch never shows a guessed state.
  const [targetGate, setTargetGate] = React.useState<boolean | undefined>(undefined);
  const [taskFinished, setTaskFinished] = React.useState(false);
  const [gateBusy, setGateBusy] = React.useState(false);
  const [gateErr, setGateErr] = React.useState("");
  // Turbo is read with the gate (same task row) but written on its own. undefined = not read yet,
  // null = the backend did not report the field, so the switch never shows a guessed state.
  const [turbo, setTurbo] = React.useState<boolean | null | undefined>(undefined);
  const [turboBusy, setTurboBusy] = React.useState(false);
  const [turboErr, setTurboErr] = React.useState("");
  // Switching between two task details keeps this card mounted, so a response can arrive after the
  // operator moved to another task. Two things guard every state write: taskIdRef names the task the
  // card shows now (a write started for the previous task returns early), and the request counters drop
  // a response that a newer request for the same task has already superseded.
  const taskIdRef = React.useRef(taskId);
  taskIdRef.current = taskId;
  const rulesRequestRef = React.useRef(0);
  const [rulesRead, setRulesRead] = React.useState<ReadStatus | undefined>(undefined);
  const rulesReadAtRef = React.useRef<number | null>(null);
  const gateRequestRef = React.useRef(0);
  const turboRequestRef = React.useRef(0);

  const load = React.useCallback(async () => {
    if (taskIdRef.current !== taskId) return;
    const request = ++rulesRequestRef.current;
    try {
      const next = await api.taskInterceptRules(taskId);
      if (taskIdRef.current !== taskId || rulesRequestRef.current !== request) return;
      dispatch({ type: "rulesLoaded", rules: next });
      rulesReadAtRef.current = Date.now();
      setRulesRead(READ_OK);
    } catch (e) {
      if (taskIdRef.current !== taskId || rulesRequestRef.current !== request) return;
      setRulesRead(readFailed(e, rulesReadAtRef.current));
    }
  }, [taskId]);

  const loadGate = React.useCallback(async () => {
    if (taskIdRef.current !== taskId) return;
    const request = ++gateRequestRef.current;
    // A Turbo toggle that starts while this read is in flight wins over the read's Turbo value.
    const turboRequest = turboRequestRef.current;
    setGateErr("");
    try {
      const task = await api.task(taskId);
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      // A backend that omits the field reads as unknown, never as "off".
      setTargetGate(typeof task.target_gate === "boolean" ? task.target_gate : undefined);
      if (turboRequestRef.current === turboRequest) setTurbo(typeof task.turbo === "boolean" ? task.turbo : null);
      setTaskFinished(task.status === "done" || task.status === "failed" || task.status === "timeout");
    } catch (e) {
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setTargetGate(undefined);
      setGateErr((e as Error).message);
    }
  }, [taskId]);

  // The rules and the gate are read separately: a failure in one must not hide the other, and a failed
  // gate read must never leave the switch disabled with no way to retry. The gate state is dropped on a
  // task switch so the switch cannot show, or write, the previous task's value.
  React.useEffect(() => {
    setRulesRead(undefined);
    rulesReadAtRef.current = null;
    setTargetGate(undefined);
    setTaskFinished(false);
    setGateErr("");
    setGateBusy(false);
    setTurbo(undefined);
    setTurboErr("");
    setTurboBusy(false);
    void load();
    void loadGate();
  }, [load, loadGate]);

  // toggleTargetGate flips the task's target gate. The API answers the patched task, so the switch shows
  // the state the backend actually stored rather than the one that was clicked.
  async function toggleTargetGate(next: boolean) {
    const request = ++gateRequestRef.current;
    setGateBusy(true);
    setGateErr("");
    try {
      const task = await api.setTaskTargetGate(taskId, next);
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setTargetGate(typeof task.target_gate === "boolean" ? task.target_gate : undefined);
    } catch (e) {
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setGateErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && gateRequestRef.current === request) setGateBusy(false);
    }
  }

  // toggleTurbo flips the task's Turbo mode the same way: the switch shows the value the backend stored.
  // The PATCH goes through http(), which fires the posture refresh event so the global banner updates.
  async function toggleTurbo(next: boolean) {
    const request = ++turboRequestRef.current;
    setTurboBusy(true);
    setTurboErr("");
    try {
      const task = await api.setTaskTurbo(taskId, next);
      if (taskIdRef.current !== taskId || turboRequestRef.current !== request) return;
      setTurbo(typeof task.turbo === "boolean" ? task.turbo : null);
    } catch (e) {
      if (taskIdRef.current !== taskId || turboRequestRef.current !== request) return;
      setTurboErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && turboRequestRef.current === request) setTurboBusy(false);
    }
  }

  const { run, dialog: ruleConfirmDialog } = useBroadScopeConfirm();
  const exactDomains = useExactDomains();

  async function add() {
    if (!newPattern.trim()) return;
    dispatch({ type: "request/started", key: "save" });
    try {
      const added = await run((confirm) =>
        api.createTaskInterceptRule(taskId, {
          action: newAction,
          kind: newKind,
          pattern: newPattern.trim(),
          note: newNote.trim(),
          enabled: true,
          confirm,
        }),
      );
      if (!added) return;
      if (taskIdRef.current !== taskId) return;
      dispatch({ type: "ruleAdded" });
      await load();
    } catch (e) {
      if (taskIdRef.current !== taskId) return;
      dispatch({ type: "request/failed", key: "save", error: (e as Error).message });
    } finally {
      // The pending flag is shared state, so it is always cleared: a request that belongs to the
      // previous task must not leave the next task's form disabled.
      dispatch({ type: "request/finished", key: "save" });
    }
  }

  async function saveEdit(r: AssetInterceptRule) {
    if (!editPattern.trim()) return;
    dispatch({ type: "request/started", key: "save" });
    try {
      const saved = await run((confirm) =>
        api.updateTaskInterceptRule(taskId, r.id, {
          action: editAction,
          kind: editKind,
          pattern: editPattern.trim(),
          note: editNote.trim(),
          enabled: r.enabled,
          confirm,
        }),
      );
      if (!saved) return;
      if (taskIdRef.current !== taskId) return;
      dispatch({ type: "ruleSaved" });
      await load();
    } catch (e) {
      if (taskIdRef.current !== taskId) return;
      dispatch({ type: "request/failed", key: "save", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  }

  async function remove(r: AssetInterceptRule) {
    dispatch({ type: "ruleRemoved", id: r.id });
    try {
      await api.deleteTaskInterceptRule(taskId, r.id);
    } catch (e) {
      deleteFailed(e);
      await load();
    }
  }

  async function toggle(r: AssetInterceptRule) {
    dispatch({ type: "ruleToggled", id: r.id });
    try {
      // A declined confirmation leaves the rule off: read back what is stored.
      if (!(await run((confirm) => api.toggleTaskInterceptRule(taskId, r.id, !r.enabled, confirm)))) await load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
      await load();
    }
  }

  // Only an enabled block rule is affected by the gate; an allow rule or a switched-off rule is not, so the
  // amber warning below must not fire for them.
  const blockRuleCount = rules.filter((r) => r.enabled && r.action !== "allow").length;
  const placeholder = TASK_RULE_KIND_OPTIONS.find((o) => o.value === newKind)?.placeholder ?? "";

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-sky-500" /> {t("Task-level asset intercept / allow")}
          <span className="text-muted-foreground text-xs font-normal">
            {t("(this task only, never global; block rules evaluate before allow rules, {count} in total)", {
              count: rulesRead?.ok || rules.length > 0 ? rules.length : "?",
            })}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {/* Target gate: the switch that decides whether the block rules below are matched against outbound
            network targets at all. It is editable mid-run; the next tool call reads the new value. */}
        <div className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-2 text-sm">
          <Switch
            id={`task-target-gate-${taskId}`}
            aria-describedby={`task-target-gate-note-${taskId}`}
            checked={targetGate === true}
            disabled={gateBusy || targetGate === undefined || taskFinished}
            onCheckedChange={(checked) => void toggleTargetGate(checked)}
          />
          <label htmlFor={`task-target-gate-${taskId}`} className="cursor-pointer font-medium">
            {t("Target gate (approve outbound network targets)")}
          </label>
          {turbo === true && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-300">
              {t("Turbo on")}
            </Badge>
          )}
          <span
            id={`task-target-gate-note-${taskId}`}
            className={`text-xs ${
              targetGate === false && blockRuleCount > 0
                ? "text-amber-600 dark:text-amber-400"
                : "text-muted-foreground"
            }`}
          >
            {targetGate === undefined
              ? gateErr
                ? t("The gate state could not be read.")
                : t("Reading the gate state…")
              : targetGate
                ? t(
                    "On: a block rule stops the call before it runs. A target that no approval pin covers waits about five minutes for your decision, then the call is refused.",
                  )
                : blockRuleCount > 0
                  ? t(
                      "Off: outbound connections are not checked, so the block rules below are NOT evaluated for network targets. Turn the gate on to enforce them.",
                    )
                  : t("Off: outbound connections are not checked against these rules.")}
          </span>
          {targetGate === undefined && gateErr && (
            <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" onClick={() => void loadGate()}>
              <RefreshCwIcon className="size-3.5" /> {t("Retry")}
            </Button>
          )}
          {gateErr && targetGate !== undefined && <span className="text-xs text-red-500">{gateErr}</span>}
          {taskFinished && (
            <span className="text-muted-foreground text-xs">
              {t("This task has finished, so no tool call reads this gate.")}
            </span>
          )}
        </div>
        {/* Turbo: accepts this task's approval requests automatically. It does not touch the gate above,
            the block rules or any network control. Editable mid-run like the gate. */}
        <div className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-2 text-sm">
          <Switch
            id={`task-turbo-${taskId}`}
            aria-describedby={`task-turbo-note-${taskId}`}
            checked={turbo === true}
            disabled={turboBusy || typeof turbo !== "boolean" || taskFinished}
            onCheckedChange={(checked) => void toggleTurbo(checked)}
          />
          <label htmlFor={`task-turbo-${taskId}`} className="cursor-pointer font-medium">
            {t("Turbo mode (accept approvals automatically)")}
          </label>
          <span
            id={`task-turbo-note-${taskId}`}
            className={`text-xs ${turbo === true ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground"}`}
          >
            {turbo === undefined
              ? gateErr
                ? t("The Turbo state could not be read.")
                : t("Reading the Turbo state...")
              : turbo === null
                ? t("This server does not report Turbo mode.")
                : turbo
                  ? t(
                      "On: command and tool approvals of this task are accepted automatically and recorded as Turbo decisions. Turbo never approves a new target or scope entry: those wait for an operator, as do approvals of persistent changes and of commands a deny rule may match.",
                    )
                  : t("Off: approvals of this task wait for an operator.")}
          </span>
          {turboErr && <span className="text-red-500 text-xs">{turboErr}</span>}
          {turbo === true && <TurboNetworkNote gate={targetGate !== false} />}
        </div>
        {ruleConfirmDialog}
        <p className="text-muted-foreground text-xs">
          {t(
            "Allow rules do not apply to this gate: they set asset scope and the sandbox egress list. The gate asks for every target until an approval pins it.",
          )}
        </p>
        {/* Add form */}
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect
            size="sm"
            value={newAction}
            onChange={(e) => dispatch({ type: "formChanged", patch: { action: e.target.value as "block" | "allow" } })}
          >
            <NativeSelectOption value="block">{t("Block")}</NativeSelectOption>
            <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
          </NativeSelect>
          <NativeSelect
            size="sm"
            value={newKind}
            onChange={(e) => dispatch({ type: "formChanged", patch: { kind: e.target.value as AssetInterceptKind } })}
          >
            {TASK_RULE_KIND_OPTIONS.map((o) => (
              <NativeSelectOption key={o.value} value={o.value}>
                {taskRuleKindLabel(o.value, newAction, exactDomains)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Input
            className="h-7 min-w-56 flex-1 text-sm"
            placeholder={placeholder}
            value={newPattern}
            onChange={(e) => dispatch({ type: "formChanged", patch: { pattern: e.target.value } })}
            onKeyDown={(e) => {
              if (e.key === "Enter") void add();
            }}
            disabled={busy}
          />
          <Input
            className="h-7 w-36 text-sm"
            placeholder={t("Note (optional)")}
            value={newNote}
            onChange={(e) => dispatch({ type: "formChanged", patch: { note: e.target.value } })}
            disabled={busy}
          />
          <Button size="sm" variant="outline" disabled={busy || !newPattern.trim()} onClick={() => void add()}>
            <PlusIcon className="size-3.5" /> {t("Add")}
          </Button>
          {err && <span className="text-xs text-red-500">{err}</span>}
          <NetworkRuleNote action={newAction} kind={newKind} />
          {newAction === "allow" && <HostServicesWarning value={newPattern} />}
        </div>
        {/* Rule list: "no rules" is said only after a successful read. */}
        <ReadGate
          read={rulesRead}
          empty={rules.length === 0}
          emptyText={t(
            'No task-level rules. A "Block" hit forbids testing; "Allow" is a whitelist — once configured, this task only permits assets that match an allow rule (no whitelist when unconfigured).',
          )}
          onRetry={() => void load()}
        >
          <div className="flex flex-col gap-1.5">
            {rules.map((r) =>
              editId === r.id ? (
                <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <NativeSelect
                    size="sm"
                    value={editAction}
                    onChange={(e) =>
                      dispatch({ type: "editorChanged", patch: { action: e.target.value as "block" | "allow" } })
                    }
                  >
                    <NativeSelectOption value="block">{t("Block")}</NativeSelectOption>
                    <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
                  </NativeSelect>
                  <NativeSelect
                    size="sm"
                    value={editKind}
                    onChange={(e) =>
                      dispatch({ type: "editorChanged", patch: { kind: e.target.value as AssetInterceptKind } })
                    }
                  >
                    {TASK_RULE_KIND_OPTIONS.map((o) => (
                      <NativeSelectOption key={o.value} value={o.value}>
                        {taskRuleKindLabel(o.value, editAction, exactDomains)}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <Input
                    className="h-7 min-w-56 flex-1 text-sm"
                    value={editPattern}
                    onChange={(e) => dispatch({ type: "editorChanged", patch: { pattern: e.target.value } })}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void saveEdit(r);
                      if (e.key === "Escape") dispatch({ type: "editCancelled" });
                    }}
                    disabled={busy}
                    autoFocus
                  />
                  <Input
                    className="h-7 w-36 text-sm"
                    placeholder={t("Note (optional)")}
                    value={editNote}
                    onChange={(e) => dispatch({ type: "editorChanged", patch: { note: e.target.value } })}
                    disabled={busy}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !editPattern.trim()}
                    onClick={() => void saveEdit(r)}
                  >
                    <CheckIcon className="size-3.5 text-emerald-500" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => dispatch({ type: "editCancelled" })}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                  <NetworkRuleNote action={editAction} kind={editKind} />
                  {editAction === "allow" && <HostServicesWarning value={editPattern} />}
                </div>
              ) : (
                <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                      r.action === "allow"
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                        : "bg-red-500/15 text-red-600 dark:text-red-400"
                    }`}
                  >
                    {r.action === "allow" ? t("Allow") : t("Block")}
                  </span>
                  <span className="text-muted-foreground shrink-0 text-xs">
                    {taskRuleKindLabel(r.kind, r.action, exactDomains)}
                  </span>
                  <code className="bg-muted min-w-0 flex-1 truncate rounded px-1.5 py-0.5 text-xs">{r.pattern}</code>
                  {r.note && (
                    <span className="text-muted-foreground max-w-[120px] shrink-0 truncate text-xs">{r.note}</span>
                  )}
                  <Switch checked={r.enabled} onCheckedChange={() => void toggle(r)} />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => dispatch({ type: "editStarted", rule: r })}
                  >
                    <PencilIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => void remove(r)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ),
            )}
          </div>
        </ReadGate>
      </CardContent>
    </Card>
  );
}
