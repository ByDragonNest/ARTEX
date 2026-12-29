"use client";

import { useCallback, useEffect, useState } from "react";

import { CrosshairIcon } from "lucide-react";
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
import { intlLocale, t } from "@/i18n";
import { api, type TargetPin } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { remainingLines, revocationNotice, type TargetRemaining } from "@/lib/target-access";
import { visibleText } from "@/lib/visible-text";

function pinName(pin: TargetPin): string {
  return `${visibleText(pin.host)}:${pin.port || t("all")}`;
}

function PinRow({ pin, onRevoke }: { pin: TargetPin; onRevoke?: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
      <div className="min-w-0 flex-1 break-all text-xs">
        <span className="font-mono">
          {pinName(pin)} ({pin.pinned_ips.map(visibleText).join(", ")})
        </span>
        <span className="block text-muted-foreground">
          {visibleText(pin.decided_by)} · {new Date(pin.created_at).toLocaleString(intlLocale)} ·{" "}
          {visibleText(pin.decided_from)} · {t(pin.status)}
        </span>
      </div>
      {onRevoke && (
        <Button size="xs" variant="outline" onClick={onRevoke}>
          {t("Revoke")}
        </Button>
      )}
    </div>
  );
}

// The targets a person approved for this task. Those Turbo approved have their
// own card (TurboNetworkCard).
export function ApprovedTargetsCard({ taskId }: { taskId: string }) {
  const [pins, setPins] = useState<TargetPin[]>([]);
  const [gate, setGate] = useState<boolean | undefined>(undefined);
  const [error, setError] = useState<Error | null>(null);
  const [asked, setAsked] = useState<{ pin: TargetPin; remaining?: TargetRemaining; error?: string } | null>(null);
  const load = useCallback(
    () =>
      Promise.all([api.taskTargetPins(taskId), api.task(taskId)])
        .then(([all, task]) => {
          setPins(all.filter((p) => p.decided_by !== "turbo"));
          setGate(task.target_gate);
          setError(null);
        })
        .catch((e: Error) => setError(e)),
    [taskId],
  );

  useEffect(() => {
    setPins([]);
    void load();
    return setVisibleInterval(load, 15_000);
  }, [load]);

  const ask = (pin: TargetPin) => {
    setAsked({ pin });
    api
      .taskTargetPinRemaining(taskId, pin.id)
      .then((remaining) => setAsked({ pin, remaining }))
      .catch((e: Error) => setAsked({ pin, error: e.message }));
  };

  const revoke = async (pin: TargetPin) => {
    setAsked(null);
    try {
      await api.revokeTargetPin(taskId, pin.id);
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
    await load();
  };

  const active = pins.filter((p) => p.status === "active");
  const past = pins.filter((p) => p.status !== "active");
  // A failed read is never "no approved target".
  if (!error && pins.length === 0) return null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CrosshairIcon className="size-4" /> {t("Approved targets")}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1.5">
        {error && <ReadErrorNotice error={error} onRetry={() => void load()} />}
        {gate === false && (
          <p className="text-amber-600 text-xs">{t("The target gate is off: these approvals have no effect now.")}</p>
        )}
        {active.map((pin) => (
          <PinRow key={pin.id} pin={pin} onRevoke={() => ask(pin)} />
        ))}
        {past.length > 0 && (
          <details>
            <summary className="cursor-pointer text-muted-foreground text-xs">
              {t("Revoked and replaced ({count})", { count: past.length })}
            </summary>
            <div className="mt-1.5 flex flex-col gap-1.5">
              {past.map((pin) => (
                <PinRow key={pin.id} pin={pin} />
              ))}
            </div>
          </details>
        )}
      </CardContent>
      <AlertDialog open={asked !== null} onOpenChange={(open) => !open && setAsked(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="break-all">
              {t("Revoke the approval of {target}?", { target: asked ? pinName(asked.pin) : "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>{revocationNotice()}</AlertDialogDescription>
          </AlertDialogHeader>
          {asked?.remaining ? (
            <ul className="list-disc pl-4 text-sm">
              {remainingLines(asked.remaining).map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground text-sm">
              {asked?.error ? t("Load failed: {error}", { error: asked.error }) : t("Loading…")}
            </p>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!asked?.remaining && !asked?.error}
              onClick={() => asked && void revoke(asked.pin)}
            >
              {t("Revoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
