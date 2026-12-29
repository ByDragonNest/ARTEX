"use client";

import * as React from "react";

import { GlobeIcon } from "lucide-react";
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
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

// The operator's per-chat switch to search the traffic of every task.
export function ChatTrafficWide({
  conversationId,
  enabled,
  onChanged,
}: {
  conversationId: number;
  enabled: boolean;
  onChanged: () => Promise<void>;
}) {
  const [asking, setAsking] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const id = `conv-wide-${conversationId}`;

  async function set(next: boolean) {
    setBusy(true);
    try {
      await api.setConversationTrafficWide(conversationId, next);
    } catch (e) {
      toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      // Also after an error: the server may have applied it and lost the answer.
      await onChanged();
      setBusy(false);
    }
  }

  return (
    <>
      <label
        htmlFor={id}
        className={cn(
          "flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs",
          enabled ? "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400" : "text-muted-foreground",
        )}
      >
        <GlobeIcon className="size-3 shrink-0" />
        <span>{t("Wide traffic search")}</span>
        <Switch
          id={id}
          checked={enabled}
          disabled={busy}
          onCheckedChange={(next) => (next ? setAsking(true) : void set(false))}
          className="scale-75"
        />
      </label>
      {enabled && (
        <Badge variant="outline" className="shrink-0 border-amber-500/50 text-amber-700 dark:text-amber-400">
          {t("Reads every client's traffic")}
        </Badge>
      )}
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Turn on wide traffic search?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("The agents of this chat will be able to read traffic of every task, of every client.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void set(true)}>{t("Turn on")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
