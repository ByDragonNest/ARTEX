"use client";

import { egressNoteLabel, egressStateText, isBlockedMode } from "@/lib/egress";
import type { EgressState } from "@/lib/types";
import { cn } from "@/lib/utils";

// The route targets are reached by, computed by the server from the saved settings.
export function EgressStatus({ state }: { state: EgressState }) {
  const { mode, notes } = egressStateText(state);
  return (
    <div className="flex min-w-0 flex-col gap-1 break-words text-xs">
      <p
        className={cn(
          "font-medium",
          state.mode === "partial" && "text-amber-600 dark:text-amber-400",
          (isBlockedMode(state) || state.notes?.includes("proxy_invalid")) && "text-red-500",
        )}
      >
        {mode}
      </p>
      {notes.length ? (
        <ul className="list-disc pl-4 text-muted-foreground">
          {notes.map((note) => (
            <li key={note}>{egressNoteLabel(note)}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
