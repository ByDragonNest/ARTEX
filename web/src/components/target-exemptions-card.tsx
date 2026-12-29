"use client";

import { useCallback, useEffect, useState } from "react";

import { toast } from "sonner";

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
import { ApiError, api, type TargetExemptions } from "@/lib/api";
import { exemptionRemovalWarning } from "@/lib/target-access";
import { visibleText } from "@/lib/visible-text";

// The hosts that need no target approval: seen and removed here, never added.
export function TargetExemptionsCard() {
  const [data, setData] = useState<TargetExemptions | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  // The list as it was when the dialog opened, with the entry to remove.
  const [asked, setAsked] = useState<{ list: TargetExemptions; index: number } | null>(null);
  const load = useCallback(
    () =>
      api
        .targetExemptions()
        .then((next) => {
          setData(next);
          setError(null);
        })
        .catch((e: Error) => setError(e)),
    [],
  );

  useEffect(() => void load(), [load]);

  const remove = async ({ list, index }: { list: TargetExemptions; index: number }) => {
    setAsked(null);
    setBusy(true);
    try {
      await api.setTargetExemptions(
        list.exemptions.filter((_, i) => i !== index),
        list.digest,
      );
    } catch (e) {
      const changed = e instanceof ApiError && e.status === 409;
      toast.error(
        changed
          ? t("The exemption list changed in the meantime; it was read again. Nothing was removed.")
          : t("Operation failed: {error}", { error: (e as Error).message }),
      );
    } finally {
      await load();
      setBusy(false);
    }
  };

  const name = (e: { host: string; port: number }) => `${visibleText(e.host)}:${e.port}`;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("Target approval exemptions")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1.5">
        <p className="text-muted-foreground text-xs">
          {t(
            "They apply to every task and every client. A block rule always wins. They do not open the sandbox network.",
          )}
        </p>
        {error && <ReadErrorNotice error={error} onRetry={() => void load()} />}
        {!data && !error && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {data?.exemptions.map((entry, i) => (
          <div key={name(entry)} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5">
            <span className="min-w-0 flex-1 break-all text-xs">
              <span className="font-mono">{name(entry)}</span>
              {entry.note && <span className="text-muted-foreground"> {visibleText(entry.note)}</span>}
            </span>
            <Button size="xs" variant="outline" disabled={busy} onClick={() => setAsked({ list: data, index: i })}>
              {t("Remove")}
            </Button>
          </div>
        ))}
        {data && data.derived.length > 0 && (
          <p className="break-all text-muted-foreground text-xs">
            {t("Taken from the configuration (not removable):")}{" "}
            <span className="font-mono">{data.derived.map(name).join(", ")}</span>
          </p>
        )}
      </CardContent>
      <AlertDialog open={asked !== null} onOpenChange={(open) => !open && setAsked(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="break-all">
              {t("Remove the exemption of {target}?", {
                target: asked ? name(asked.list.exemptions[asked.index]) : "",
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>{exemptionRemovalWarning()}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => asked && void remove(asked)}>{t("Remove")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
