"use client";

import * as React from "react";

import { CircleCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type { Finding, RetestProposal } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

export function RetestProposalBadge() {
  return (
    <Badge
      variant="outline"
      className="h-auto whitespace-normal border-amber-500/50 text-amber-700 dark:text-amber-400"
    >
      {t("Retest: fixed, to confirm")}
    </Badge>
  );
}

function NoControlWarning() {
  return (
    <p className="font-medium text-amber-700 text-xs dark:text-amber-400">
      {t("No equivalent negative control was recorded.")}
    </p>
  );
}

// A retest never changes the status by itself: the operator decides here.
export function RetestProposalNotice({ proposal, onDecided }: { proposal: RetestProposal; onDecided: () => void }) {
  const [busy, setBusy] = React.useState(false);

  async function decide(decision: "confirmed" | "rejected") {
    setBusy(true);
    try {
      await api.decideFindingRetest(proposal.retest_id, decision);
      toast.success(decision === "confirmed" ? t("Marked as fixed") : t("Proposal rejected"));
      onDecided();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        toast.warning(t("This proposal is no longer valid. The data has been reloaded."));
        onDecided();
      } else {
        toast.error(t("Update failed: {error}", { error: (e as Error).message }));
        // Only here: after a decision or a 409 the buttons stay off until the reload.
        setBusy(false);
      }
    }
  }

  return (
    <Alert className="border-amber-500/40 bg-amber-500/5">
      <CircleCheckIcon className="text-amber-700 dark:text-amber-400" />
      <AlertTitle>{t("Retest: fixed. Confirm?")}</AlertTitle>
      <AlertDescription className="wrap-anywhere flex min-w-0 flex-col gap-2 text-foreground">
        <p className="whitespace-pre-wrap">{visibleText(proposal.summary)}</p>
        {proposal.missing_negative_control && <NoControlWarning />}
        <details className="min-w-0">
          <summary className="cursor-pointer">{t("Retest evidence")}</summary>
          <div className="mt-2 max-h-96 overflow-auto">
            <Markdown text={visibleText(proposal.evidence)} />
          </div>
        </details>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={busy} onClick={() => void decide("confirmed")}>
            {t("Confirm fixed")}
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void decide("rejected")}>
            {t("Not fixed")}
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  );
}

// Confirms several proposals at once, each one listed before the operator agrees.
export function BulkConfirmFixed({
  findings,
  selectedCount,
  onDone,
}: {
  findings: Finding[];
  selectedCount: number;
  /** ids: the listed findings that no longer wait for a decision. */
  onDone: (ids: string[]) => void;
}) {
  // Frozen when the dialog opens: what is read is what gets confirmed.
  const [listed, setListed] = React.useState<Finding[] | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function confirm(targets: Finding[]) {
    setListed(null);
    setBusy(true);
    let confirmed = 0;
    const settled: string[] = [];
    for (const f of targets) {
      if (!f.retest_proposal || !f.finding_id) continue;
      try {
        await api.decideFindingRetest(f.retest_proposal.retest_id, "confirmed");
        confirmed++;
        settled.push(f.finding_id);
      } catch (e) {
        const stale = e instanceof ApiError && e.status === 409;
        if (stale) settled.push(f.finding_id);
        const reason = stale
          ? t("This proposal is no longer valid. The data has been reloaded.")
          : (e as Error).message;
        toast.error(`#${f.finding_id}: ${reason}`);
      }
    }
    const result = t("Confirmed as fixed: {count} of {total}", { count: confirmed, total: targets.length });
    if (confirmed < targets.length) toast.warning(result);
    else toast.success(result);
    setBusy(false);
    onDone(settled);
  }

  if (findings.length === 0 && !listed) return null;
  return (
    <>
      <Button size="sm" variant="outline" disabled={busy} onClick={() => setListed(findings)}>
        {t("Confirm fixed ({count})", { count: findings.length })}
      </Button>
      <AlertDialog open={listed !== null} onOpenChange={(open) => !open && setListed(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Confirm these vulnerabilities as fixed?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("Only the selected vulnerabilities with a retest proposal are listed.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {listed && selectedCount > listed.length && (
            <p className="text-amber-600 text-xs dark:text-amber-400">
              {t("Selected but not listed (no proposal loaded on this page): {count}. They stay selected.", {
                count: selectedCount - listed.length,
              })}
            </p>
          )}
          <ul className="wrap-anywhere flex max-h-72 flex-col gap-2 overflow-y-auto text-sm">
            {listed?.map((f) => (
              <li key={f.finding_id}>
                <span className="font-medium">
                  #{f.finding_id} · {visibleText(f.name || f.vulnclass || t("Uncategorized"))}
                </span>
                <p className="whitespace-pre-wrap text-muted-foreground text-xs">
                  {visibleText(f.retest_proposal?.summary ?? "")}
                </p>
                {f.retest_proposal?.missing_negative_control && <NoControlWarning />}
              </li>
            ))}
          </ul>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => listed && void confirm(listed)}>{t("Confirm fixed")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
