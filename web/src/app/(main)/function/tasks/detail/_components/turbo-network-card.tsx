"use client";

import { useCallback, useEffect, useState } from "react";

import { ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { useBroadScopeConfirm } from "@/components/broad-scope-confirm";
import { FrozenNetwork } from "@/components/frozen-network";
import { ReadErrorNotice } from "@/components/read-error-notice";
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
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { ApiError, api, type TaskScopeResult } from "@/lib/api";
import type { CompanyGrantPreview } from "@/lib/api-fetch";
import { setVisibleInterval } from "@/lib/polling";
import { scopeApprovalTarget } from "@/lib/scope-approval";
import { egressEntryLabel, egressWarningLabel } from "@/lib/scope-state";
import { remainingSummary } from "@/lib/target-access";
import { visibleText } from "@/lib/visible-text";

type Opened = NonNullable<TaskScopeResult["turbo_opened"]>;
type OpenedRow = Opened["rows"][number];
type CompanyList = Pick<CompanyGrantPreview, "egress" | "version">;

// The network Turbo opened on this task in an earlier version. Nothing is
// removed automatically: each entry is removed, or approved as the operator's.
export function TurboNetworkCard({ taskId }: { taskId: string }) {
  const [result, setResult] = useState<TaskScopeResult | null>(null);
  // The list and version as they were when the dialog opened.
  const [company, setCompany] = useState<{ row: OpenedRow; list?: CompanyList } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const { run, dialog } = useBroadScopeConfirm();

  const load = useCallback(
    () =>
      api
        .taskScope(taskId)
        .then((next) => {
          setResult(next);
          setError(null);
        })
        // A failed read keeps the last list and says so.
        .catch((e: Error) => setError(e)),
    [taskId],
  );

  useEffect(() => {
    setResult(null);
    void load();
    return setVisibleInterval(load, 15_000);
  }, [load]);

  const act = async (write: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await write();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      await load();
      setBusy(false);
    }
  };

  const takeOver = (row: OpenedRow, version?: string) => {
    const target = scopeApprovalTarget(row);
    if (!target) return;
    void act(() =>
      run(
        (confirm) =>
          api.addTaskScope(taskId, target.kind, target.value, undefined, confirm, version).catch((e) => {
            const now = e instanceof ApiError ? e.companyPreview : undefined;
            if (now) setCompany({ row, list: now });
            throw e;
          }),
        (value, confirm) => api.addTaskScope(taskId, "subdomain", value, undefined, confirm),
      ),
    );
  };

  const openCompany = (row: OpenedRow) => {
    const id = String(row.company_id);
    const version = result?.company_preview_version?.[id];
    setCompany({ row, list: version ? { egress: result?.company_preview?.[id] ?? [], version } : undefined });
  };

  const opened = result?.turbo_opened;
  if (!error && (!opened || opened.rows.length + opened.pins.length === 0)) return dialog;

  return (
    <Card className="border-amber-500/50">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldAlertIcon className="size-4 text-amber-500" /> {t("Network opened by Turbo")}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1.5">
        {error && <ReadErrorNotice error={error} onRetry={() => void load()} />}
        <p className="text-muted-foreground text-xs">
          {t("No person approved these entries. Removing one also applies to commands already running.")}
        </p>
        {opened?.rows.map((row) => (
          <div key={row.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
            <span className="min-w-0 flex-1 break-all font-mono text-xs">
              {row.kind}{" "}
              {row.domain
                ? egressEntryLabel({ kind: "domain", value: row.display ?? row.domain })
                : visibleText(row.net || row.company_name || String(row.company_id ?? ""))}{" "}
              ({row.source})
              {row.egress_warning && row.kind !== "company" && (
                <span className="block font-sans text-red-500">
                  {egressWarningLabel(row.egress_warning, row.display ?? row.domain ?? row.net ?? "")}
                </span>
              )}
            </span>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => (row.kind === "company" ? openCompany(row) : takeOver(row))}
            >
              {t("Approve as mine")}
            </Button>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() => void act(() => api.deleteTaskScope(taskId, row.id))}
            >
              {t("Remove")}
            </Button>
            {row.kind === "company" && (
              <div className="basis-full">
                <FrozenNetwork entries={row.egress ?? []} />
              </div>
            )}
          </div>
        ))}
        {opened?.pins.map((pin) => (
          <div key={pin.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
            <span className="min-w-0 flex-1 break-all font-mono text-xs">
              {t("pin")} {visibleText(pin.host)}
              {pin.port ? `:${pin.port}` : ""} ({pin.pinned_ips.join(", ")})
            </span>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              onClick={() =>
                void act(async () => {
                  const { remaining } = await api.revokeTargetPin(taskId, pin.id);
                  toast.info(remainingSummary(remaining), { duration: 15_000 });
                })
              }
            >
              {t("Revoke")}
            </Button>
          </div>
        ))}
      </CardContent>
      <AlertDialog open={company !== null} onOpenChange={(open) => !open && setCompany(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Approve as mine")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("The frozen network of this company is replaced with the entries below.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <FrozenNetwork entries={company?.list?.egress ?? []} />
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!company?.list}
              onClick={() => {
                setCompany(null);
                if (company?.list) takeOver(company.row, company.list.version);
              }}
            >
              {t("Approve")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {dialog}
    </Card>
  );
}
