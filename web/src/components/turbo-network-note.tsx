"use client";

import { useEffect, useState } from "react";

import { toast } from "sonner";

import { t } from "@/i18n";
import { api } from "@/lib/api";

// What Turbo can and cannot do to the network when nothing isolates it. Empty
// with the sandbox on. gate is false when the target gate is off too.
export function turboNetworkWarning(sandboxMode: string | undefined, gate: boolean): string {
  if (sandboxMode !== "off") return "";
  const note = t("The network is not isolated. Turbo does not approve new targets.");
  return gate ? note : `${note} ${t("No check on the destination.")}`;
}

export function TurboNetworkNote({ gate }: { gate: boolean }) {
  const [mode, setMode] = useState<string>();
  useEffect(() => {
    let live = true;
    api
      .targetGatePosture()
      .then((posture) => {
        if (live) setMode(posture.sandbox_mode);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  const warning = turboNetworkWarning(mode, gate);
  if (!warning) return null;
  return <p className="font-medium text-amber-600 text-xs dark:text-amber-400">{warning}</p>;
}

// The same warning as a toast, for a switch with no room for a note.
export function warnTurboNetwork(gate: boolean) {
  void api
    .targetGatePosture()
    .then((posture) => {
      const warning = turboNetworkWarning(posture.sandbox_mode, gate);
      if (warning) toast.warning(warning);
    })
    .catch(() => undefined);
}

// Shown when a task that still has network access opened by Turbo is resumed.
// Nothing is removed automatically: the operator reviews it in the overview.
export function warnTurboOpened(taskId: string) {
  void api
    .taskScope(taskId)
    .then((result) => {
      const opened = result.turbo_opened;
      if (opened && opened.rows.length + opened.pins.length > 0) {
        toast.warning(
          t("Task #{id} still has network access opened by Turbo. Review it in the task overview.", { id: taskId }),
        );
      }
    })
    .catch(() => undefined);
}
