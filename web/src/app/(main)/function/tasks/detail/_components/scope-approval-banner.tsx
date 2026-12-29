"use client";

import { useEffect, useRef, useState } from "react";

import { ChevronDownIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { HiddenTextWarning } from "@/components/approval-request";
import { useBroadScopeConfirm } from "@/components/broad-scope-confirm";
import { FrozenNetwork } from "@/components/frozen-network";
import { HostServicesWarning } from "@/components/host-services-warning";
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
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import {
  confirmedStillPending,
  emptyScopeView,
  pendingScopeApprovals,
  type ScopeApproval,
  type ScopeView,
  scopeViewFailed,
  scopeViewLoaded,
} from "@/lib/scope-approval";
import { egressEntryLabel, egressWarningLabel } from "@/lib/scope-state";
import { cn } from "@/lib/utils";
import { visibleText } from "@/lib/visible-text";

const SCOPE_BANNER_INLINE_LIMIT = 6;

// The kind and value that get posted; the label only when it says something else
// (a company is posted by id).
function ScopeEntry({ target }: { target: ScopeApproval }) {
  const domain = target.kind === "root_domain" || target.kind === "subdomain";
  const value = target.display ?? target.value;
  const label = target.display ? target.value : target.label;
  return (
    <span className="break-all font-mono">
      {target.kind} {domain ? egressEntryLabel({ kind: "domain", value }) : visibleText(value)}
      {label !== value ? ` (${visibleText(label)})` : ""}
      {target.warning && (
        <span className="block font-sans text-red-500">{egressWarningLabel(target.warning, value)}</span>
      )}
    </span>
  );
}

// Agent-added scope rows only cover the task until an operator promotes them;
// without this banner the worker just 403s.
type Confirmation = Pick<ScopeView, "preview" | "versions"> & { targets: ScopeApproval[] };

export function ScopeApprovalBanner({ taskId }: { taskId: string }) {
  const [view, setView] = useState(emptyScopeView);
  const { rows, egress, preview, versions, failed } = view;
  const { run, dialog } = useBroadScopeConfirm();
  // The entries listed in the open "Approve all" dialog, frozen when it opened.
  // Company lists and their versions are frozen with them: what is approved is
  // what was read, not what a later poll returned.
  const [confirming, setConfirming] = useState<Confirmation | null>(null);
  const [busy, setBusy] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const loadedTaskID = useRef<string | null>(null);
  const requestSeq = useRef(0);

  useEffect(() => {
    let live = true;
    if (loadedTaskID.current !== taskId) {
      loadedTaskID.current = taskId;
      setView(emptyScopeView);
      setConfirming(null);
    }
    const load = () => {
      const seq = ++requestSeq.current;
      return (
        api
          .taskScope(taskId)
          .then((result) => {
            if (!live || seq !== requestSeq.current) return;
            setView(scopeViewLoaded(result));
          })
          // A 503 without an asset store is expected; an unknown list renders nothing.
          .catch(() => {
            if (live && seq === requestSeq.current) setView(scopeViewFailed);
          })
      );
    };
    void load();
    const stop = setVisibleInterval(load, 15_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId]);

  const pending = rows ? pendingScopeApprovals(rows, taskId, egress) : [];
  // The banner hides with nothing pending: drop the open dialog too, or it would
  // come back with its old list when the next entry arrives.
  if (confirming && pending.length === 0) setConfirming(null);
  if (!rows || pending.length === 0) return null;
  // A long list (an agent can add hundreds of hosts) stays folded: the banner sits in
  // the sticky page header, and every row it takes comes out of the tab below it.
  const collapsible = pending.length > SCOPE_BANNER_INLINE_LIMIT;

  const openConfirm = (targets: ScopeApproval[]) => setConfirming({ targets, preview, versions });

  const approve = async (targets: ScopeApproval[], listed: Record<string, string> = {}) => {
    setBusy(true);
    try {
      // Another operator may have approved the host since this banner loaded.
      // Posting the stale canonical target would then create an ip/cidr twin,
      // because the server conflict key includes kind. Read the current scope
      // first; if the read fails, abort the approval so the operator can retry
      // instead of writing from a stale snapshot.
      const fresh = await api.taskScope(taskId);
      const current = scopeViewLoaded(fresh);
      let wrote = false;
      let declined = false;
      // A refused entry does not stop the others; each is named with the reason.
      const refused: string[] = [];
      // Companies whose rules changed since they were listed: ask again.
      const changed: Confirmation = { targets: [], preview: {}, versions: {} };
      for (const target of confirmedStillPending(targets, current.rows ?? [], taskId, current.egress)) {
        // A broad value asks first; declining it leaves that entry pending.
        try {
          if (
            await run(
              (confirm) =>
                api.addTaskScope(taskId, target.kind, target.value, undefined, confirm, listed[target.value]),
              (value, confirm) => api.addTaskScope(taskId, "subdomain", value, undefined, confirm),
            )
          ) {
            wrote = true;
          } else {
            declined = true;
          }
        } catch (e) {
          const now = e instanceof ApiError ? e.companyPreview : undefined;
          if (now) {
            changed.targets.push(target);
            changed.preview[target.value] = now.egress;
            changed.versions[target.value] = now.version;
          } else {
            refused.push(`${visibleText(target.value)}: ${(e as Error).message}`);
          }
        }
      }
      if (changed.targets.length > 0) {
        toast.warning(t("The company rules changed. Read the new list and approve again."));
        setConfirming(changed);
      }
      if (refused.length > 0) {
        toast.error(t("Failed to approve scope."), { description: refused.join("\n"), duration: 15000 });
      }
      if (wrote) {
        toast.success(t("Scope approved. Worker egress opens on the task's next command."));
      } else if (!declined && refused.length === 0 && changed.targets.length === 0) {
        // Another operator approved or removed every selected entry before the
        // fresh read; do not claim a grant this click did not create.
        toast.info(t("Scope was already approved or is no longer pending."));
      }
    } catch {
      toast.error(t("Failed to approve scope."));
    } finally {
      // Approve all can fail part way; always show what the server now holds, and a
      // failed refresh must not turn a successful approval into an error toast.
      const seq = ++requestSeq.current;
      await api.taskScope(taskId).then(
        (result) => {
          if (seq !== requestSeq.current) return;
          // Approving a company row freezes its egress server-side; refresh the
          // grants too so the IPs it now covers stop being listed as pending.
          setView(scopeViewLoaded(result));
        },
        () => {
          if (seq === requestSeq.current) setView(scopeViewFailed);
        },
      );
      setBusy(false);
    }
  };

  return (
    <div
      role="alert"
      className="fade-in slide-in-from-top-1 flex shrink-0 animate-in flex-wrap items-center gap-x-2 gap-y-1 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-amber-900 text-xs duration-200 dark:text-amber-200"
    >
      <ShieldAlertIcon className="size-3.5 shrink-0" />
      <span className="font-semibold">{t("Scope approval needed")}</span>
      <span>
        {t(
          "Unapproved scope entries: {count}. Worker egress is deny-by-default, and an unapproved entry grants nothing until an operator approves it.",
          { count: pending.length },
        )}
      </span>
      {collapsible && (
        <Button size="xs" variant="outline" aria-expanded={expanded} onClick={() => setExpanded((open) => !open)}>
          <ChevronDownIcon className={cn("transition-transform", expanded && "rotate-180")} />
          {expanded ? t("Collapse") : t("Expand")}
        </Button>
      )}
      {pending.length > 1 && (
        <Button
          size="xs"
          disabled={busy}
          onClick={() => {
            setExpanded(true);
            openConfirm(pending);
          }}
        >
          {t("Approve all")}
        </Button>
      )}
      {failed && (
        <span className="basis-full font-semibold">
          {t("The scope list could not be refreshed. This is the last list that was loaded.")}
        </span>
      )}
      <HiddenTextWarning value={pending.map((target) => [target.value, target.label])} />
      <HostServicesWarning value={pending.map((target) => target.value)} />
      <div
        className={cn(
          "flex max-h-24 min-w-0 basis-full flex-wrap items-center gap-1 overflow-y-auto",
          collapsible && !expanded && "hidden",
        )}
      >
        {pending.map((target) => (
          <span
            key={target.key}
            className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-background/60 py-0.5 pr-0.5 pl-1.5"
          >
            <ScopeEntry target={target} />
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              aria-label={t("Approve {value}", { value: visibleText(target.value) })}
              // A company is approved from the dialog, which lists what it opens.
              onClick={() => (target.kind === "company" ? openConfirm([target]) : void approve([target]))}
            >
              {t("Approve")}
            </Button>
          </span>
        ))}
      </div>
      <AlertDialog open={confirming !== null} onOpenChange={(open) => !open && setConfirming(null)}>
        <AlertDialogContent className="data-[size=default]:max-w-lg data-[size=default]:sm:max-w-lg">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("Approve {count} scope entries?", { count: confirming?.targets.length ?? 0 })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("Only the entries listed here are approved. Each one opens worker egress for this task.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <HiddenTextWarning value={(confirming?.targets ?? []).map((target) => [target.value, target.label])} />
          <HostServicesWarning value={(confirming?.targets ?? []).map((target) => target.value)} />
          <ul className="max-h-[50vh] min-w-0 overflow-y-auto">
            {(confirming?.targets ?? []).map((target) => (
              <li key={target.key}>
                <ScopeEntry target={target} />
                {target.kind === "company" && <FrozenNetwork entries={confirming?.preview[target.value] ?? []} />}
              </li>
            ))}
          </ul>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={() => {
                setConfirming(null);
                if (confirming) void approve(confirming.targets, confirming.versions);
              }}
            >
              {t("Approve all")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {dialog}
    </div>
  );
}
