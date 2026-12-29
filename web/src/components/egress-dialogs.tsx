"use client";

import * as React from "react";

import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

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
import { t } from "@/i18n";
import { api } from "@/lib/api";
import {
  mayStillBeOpen,
  mergeRevocations,
  PENDING_CHECK_MS,
  REVOCATION_EVENT,
  revocationNeedsAttention,
  revocationStatusLabel,
  SETTINGS_WARNING_EVENT,
  setDirectEgressAsker,
  watchPending,
} from "@/lib/egress";
import { queryKeys } from "@/lib/query/keys";
import type { Revocation } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

function interruptionNote() {
  return t("Closing a destination also interrupts for a moment the task's connections to its other hosts.");
}

function RevocationList({ revocation }: { revocation: Revocation }) {
  return (
    <ul className="flex flex-col gap-1">
      {revocation.tasks.map((task) => (
        <li key={task.task_id} className="break-words [overflow-wrap:anywhere]">
          #{task.task_id} {visibleText(task.name ?? "")}
          {": "}
          <span className={task.status === "failed" ? "font-semibold text-red-500" : "font-medium"}>
            {revocationStatusLabel(task.status)}
          </span>
          {mayStillBeOpen(task) ? (
            <span className="text-red-500"> · {t("The host may still be reachable.")}</span>
          ) : null}
          {task.detail ? <span className="block text-muted-foreground">{visibleText(task.detail)}</span> : null}
        </li>
      ))}
      {revocation.pending > 0 ? <li>{t("Still in progress: {count}", { count: revocation.pending })}</li> : null}
    </ul>
  );
}

// RevocationNotice reports what every change that restricts the network did to the tasks it
// touched. api.http raises the event, so no screen has to handle the response itself.
function RevocationNotice() {
  const queryClient = useQueryClient();
  const [alarm, setAlarm] = React.useState<Revocation | null>(null);

  React.useEffect(() => {
    let alive = true;
    const refresh = () => void queryClient.invalidateQueries({ queryKey: queryKeys.taskNetworks() });
    const onRevocation = (event: Event) => {
      const revocation = (event as CustomEvent<Revocation>).detail;
      refresh();
      // A pending task can still fail after this answer: follow it until it settles.
      void watchPending(
        revocation.tasks,
        (id) => api.task(id).then((task) => task.egress_policy),
        (task) => {
          refresh();
          setAlarm((shown) => mergeRevocations(shown, { tasks: [task], pending: 0 }));
        },
        () => new Promise((resolve) => setTimeout(() => resolve(alive), PENDING_CHECK_MS)),
      );
      if (revocationNeedsAttention(revocation)) {
        setAlarm((shown) => mergeRevocations(shown, revocation));
        return;
      }
      toast.info(t("Network change"), {
        duration: 15000,
        description: (
          <div className="flex max-h-40 flex-col gap-1 overflow-y-auto">
            <RevocationList revocation={revocation} />
            <span>{interruptionNote()}</span>
          </div>
        ),
      });
    };
    window.addEventListener(REVOCATION_EVENT, onRevocation);
    const onSettingsWarning = (event: Event) => {
      const error = (event as CustomEvent<string>).detail;
      toast.warning(t("Settings saved, but the agents were not rebuilt with them: {error}", { error }), {
        duration: 15000,
      });
    };
    window.addEventListener(SETTINGS_WARNING_EVENT, onSettingsWarning);
    return () => {
      alive = false;
      window.removeEventListener(SETTINGS_WARNING_EVENT, onSettingsWarning);
      window.removeEventListener(REVOCATION_EVENT, onRevocation);
    };
  }, [queryClient]);

  const unsure = alarm?.tasks.some((task) => mayStillBeOpen(task));
  return (
    <AlertDialog open={alarm !== null} onOpenChange={(open) => !open && setAlarm(null)}>
      <AlertDialogContent className="data-[size=default]:max-w-lg data-[size=default]:sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Network change")}</AlertDialogTitle>
          <AlertDialogDescription>
            {unsure
              ? t("The host may still be reachable. Check the status of each task.")
              : t("The commands were stopped to close the network.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="max-h-[50vh] min-w-0 overflow-y-auto text-sm">
          {alarm ? <RevocationList revocation={alarm} /> : null}
        </div>
        <p className="text-muted-foreground text-xs">{interruptionNote()}</p>
        <AlertDialogFooter>
          <AlertDialogAction onClick={() => setAlarm(null)}>{t("Close")}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// DirectEgressConfirm answers the server's request to confirm a task that would go out directly.
function DirectEgressConfirm() {
  const [waiting, setWaiting] = React.useState<((ok: boolean) => void)[]>([]);

  React.useEffect(() => {
    setDirectEgressAsker(() => new Promise<boolean>((resolve) => setWaiting((list) => [...list, resolve])));
    return () => setDirectEgressAsker(null);
  }, []);

  const answer = (ok: boolean) => {
    for (const resolve of waiting) resolve(ok);
    setWaiting([]);
  };

  return (
    <AlertDialog open={waiting.length > 0} onOpenChange={(open) => !open && answer(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Start with a direct connection?")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t(
              "A global proxy is set but the sandbox is off: commands, nmap and ping will reach targets from the IP address of this PC.",
            )}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel onClick={() => answer(false)}>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction onClick={() => answer(true)}>{t("Start anyway")}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function EgressDialogs() {
  return (
    <>
      <RevocationNotice />
      <DirectEgressConfirm />
    </>
  );
}
