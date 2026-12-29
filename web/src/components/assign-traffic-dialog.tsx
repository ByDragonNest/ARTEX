"use client";

import * as React from "react";

import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { exchangeOwnerLabel } from "@/lib/traffic-access";
import type { Task, TrafficExchange } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

// Gives an unassigned exchange to a task. onDone runs when the list is out of date.
export function AssignTrafficDialog({
  exchange,
  tasks,
  error,
  onClose,
  onDone,
}: {
  exchange: TrafficExchange;
  tasks: Task[];
  /** Why the task list could not be loaded. */
  error?: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const [taskId, setTaskId] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function assign() {
    setBusy(true);
    try {
      await api.assignTraffic(exchange.id, taskId);
      toast.success(t("Traffic assigned"));
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      if (status === 409) {
        toast.warning(t("This traffic already belongs to a task. The list has been reloaded."));
      } else if (status === 404) {
        toast.warning(t("The traffic record or the task no longer exists. The list has been reloaded."));
      } else {
        toast.error(t("Update failed: {error}", { error: (e as Error).message }));
        setBusy(false);
        return;
      }
    }
    onDone();
    onClose();
  }

  return (
    <AlertDialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Assign to task")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t("Agents of that task will be able to read this traffic. This cannot be undone.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p className="break-all font-mono text-xs">
          {visibleText(exchange.method)} {visibleText(exchange.url)}
        </p>
        {error ? <p className="text-red-500 text-xs">{t("Failed to load the task list: {error}", { error })}</p> : null}
        <NativeSelect
          className="w-full"
          aria-label={t("Task")}
          value={taskId}
          onChange={(e) => setTaskId(e.target.value)}
        >
          <NativeSelectOption value="">{t("Select a task")}</NativeSelectOption>
          {tasks.map((task) => (
            <NativeSelectOption key={task.id} value={task.id}>
              #{task.id} · {exchangeOwnerLabel(task.id, tasks)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t("Cancel")}</AlertDialogCancel>
          <Button disabled={busy || !taskId} onClick={() => void assign()}>
            {t("Assign to task")}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
