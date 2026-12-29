"use client";

import * as React from "react";

import { XIcon } from "lucide-react";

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
import { api } from "@/lib/api";
import { hostsContaining } from "@/lib/traffic-access";
import type { TrafficHostsImpact } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

// DeleteHostsDialog confirms a host-scoped deletion: it shows the exact hosts
// that will be deleted and what goes with them.
export function DeleteHostsDialog({
  mode,
  filterText,
  hosts,
  otherFilters,
  deleting,
  onListed,
  onDrop,
  onClose,
  onConfirm,
}: {
  mode: "filter" | "selected";
  filterText: string;
  // Null until the filter's matches are listed.
  hosts: string[] | null;
  // Filters beyond the host are narrowing the table behind the dialog.
  otherFilters: boolean;
  deleting: boolean;
  onListed: (hosts: string[]) => void;
  onDrop: (host: string) => void;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const [impact, setImpact] = React.useState<TrafficHostsImpact | null>(null);
  const [error, setError] = React.useState("");

  // biome-ignore lint/correctness/useExhaustiveDependencies: the matches are listed once, when the dialog opens.
  React.useEffect(() => {
    if (hosts !== null) return;
    api
      .trafficHosts()
      .then((r) => onListed(hostsContaining(r.hosts ?? [], filterText)))
      .catch((e: unknown) => setError((e as Error).message));
  }, []);

  React.useEffect(() => {
    setImpact(null);
    if (!hosts?.length) return;
    setError("");
    let alive = true;
    api
      .trafficHostsImpact(hosts)
      .then((r) => {
        if (alive) setImpact(r);
      })
      .catch((e: unknown) => {
        if (alive) setError((e as Error).message);
      });
    return () => {
      alive = false;
    };
  }, [hosts]);

  const counts = new Map(impact?.hosts.map((h) => [h.host, h.count]));

  return (
    <AlertDialog
      open
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {mode === "filter"
              ? t("Delete all traffic for this target?")
              : t("Delete all traffic for the {count} selected targets?", { count: hosts?.length ?? 0 })}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {t("All recorded traffic of the hosts listed below is deleted, for every task and company.")}{" "}
            {otherFilters && t("That includes the rows your other filters hide.")}{" "}
            {t("Traffic not yet linked to a finding is lost; linked evidence is kept. This action cannot be undone.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {error && <p className="break-all text-destructive text-sm">{t("Delete failed: {error}", { error })}</p>}
        {hosts === null && !error && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {hosts?.length === 0 && <p className="text-sm">{t("No recorded host matches.")}</p>}
        {impact && (
          <p className="font-medium text-sm">
            {t("Targets: {hosts} · traffic records: {exchanges} · tasks affected: {tasks}", {
              hosts: impact.hosts.length,
              exchanges: impact.exchanges,
              tasks: impact.tasks,
            })}
          </p>
        )}
        {!!impact?.retest_exchanges && (
          <p className="text-sm">
            {t("{count} of these records were captured by retests; their tasks are not counted above.", {
              count: impact.retest_exchanges,
            })}
          </p>
        )}
        {!!hosts?.length && (
          <ul className="max-h-48 overflow-auto rounded-md border text-xs">
            {hosts.map((host) => (
              <li key={host} className="flex items-center gap-2 px-2 py-1">
                <span className="min-w-0 flex-1 break-all font-mono">{visibleText(host)}</span>
                <span className="text-muted-foreground tabular-nums">{counts.get(host.toLowerCase())}</span>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  disabled={deleting}
                  aria-label={t("Keep {host}", { host: visibleText(host) })}
                  onClick={() => onDrop(host)}
                >
                  <XIcon />
                </Button>
              </li>
            ))}
          </ul>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction
            onClick={(e) => {
              e.preventDefault();
              onConfirm();
            }}
            disabled={deleting || !hosts?.length || !impact}
            className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
          >
            {deleting ? t("Deleting…") : t("Confirm delete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
