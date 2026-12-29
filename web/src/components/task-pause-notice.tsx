"use client";

import { AlertTriangleIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import type { Task } from "@/lib/types";

// Who paused the task and whether its processes are confirmed stopped. keepPaused
// takes over a pause that an agent could otherwise lift.
export function TaskPauseNotice({ task, keepPaused }: { task: Task; keepPaused: () => void }) {
  const paused = task.status === "paused";
  // A finished task may still be stopping what it left running.
  if (!paused && !task.stopping) return null;
  const owner = {
    operator: t("Paused by the operator."),
    agent: t("Paused by the orchestrating agent. A new goal from an agent can resume it."),
    system: t("Paused because the sandbox was unavailable. A new goal from an agent can resume it."),
    safety: t("Paused for safety. Only the operator can resume it."),
  }[task.pause_owner ?? "operator"];
  return (
    <div className="flex flex-col gap-1 text-xs text-muted-foreground">
      {task.stopping && (
        <p className="flex items-center gap-1.5 font-medium text-amber-500">
          <AlertTriangleIcon className="size-3.5 shrink-0" />
          {t("Stopping the processes of this task. It cannot be resumed until they are confirmed stopped.")}
        </p>
      )}
      {task.stop_error && (
        <p role="alert" className="break-words font-medium text-red-500">
          {t("Processes may still be running: {error}", { error: task.stop_error })}
        </p>
      )}
      {task.stopping && /\brunner\b/i.test(task.stop_error ?? "") && (
        <p className="font-medium text-amber-500">
          {t(
            "The sandbox runner cannot confirm the stop. If it is outdated, update it: until then the task stays stopping.",
          )}
        </p>
      )}
      <div className={paused ? "flex flex-wrap items-center gap-2" : "hidden"}>
        <span>
          {owner} {t("Until you resume the task, its chat answers but runs no command and sends no traffic.")}
        </span>
        {(task.pause_owner === "agent" || task.pause_owner === "system") && (
          <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={keepPaused}>
            {t("Keep paused")}
          </Button>
        )}
      </div>
    </div>
  );
}
