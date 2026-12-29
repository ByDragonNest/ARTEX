"use client";

import * as React from "react";

import Link from "next/link";

import { LinkIcon } from "lucide-react";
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
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { TaskSource } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

const sourceName = (s: TaskSource) => visibleText(s.name?.trim() || `#${s.id}`);

// TaskSourcesCard lists the linked source tasks and lets the operator confirm a link.
export function TaskSourcesCard({ taskId, sources }: { taskId: string; sources: TaskSource[] }) {
  const [confirming, setConfirming] = React.useState<TaskSource | null>(null);
  const [busy, setBusy] = React.useState(false);
  // Confirmed here and not yet in the polled task.
  const [confirmed, setConfirmed] = React.useState<string[]>([]);

  async function trust(source: TaskSource) {
    setConfirming(null);
    setBusy(true);
    try {
      await api.trustTaskSource(taskId, source.id);
      setConfirmed((ids) => [...ids, source.id]);
      toast.success(t("Link confirmed"));
    } catch (e) {
      toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  if (sources.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <LinkIcon className="size-4 text-primary" /> {t("Linked sources")}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-1.5">
        {sources.map((s) => {
          const trusted = s.trusted || confirmed.includes(s.id);
          return (
            <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
              <Link
                href={`/function/tasks/detail?id=${encodeURIComponent(s.id)}`}
                className="wrap-anywhere min-w-0 flex-1 text-primary hover:underline"
              >
                {sourceName(s)}
              </Link>
              {!trusted && (
                <>
                  <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
                    {t("To be confirmed")}
                  </Badge>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirming(s)}>
                    {t("Confirm link")}
                  </Button>
                  <p className="basis-full text-muted-foreground text-xs">
                    {t(
                      "Not confirmed yet. Its data is shared only if both tasks belong to the same company, until you confirm it.",
                    )}
                  </p>
                </>
              )}
            </div>
          );
        })}
      </CardContent>
      <AlertDialog open={confirming !== null} onOpenChange={(open) => !open && setConfirming(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Confirm this link?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("Agents of this task will be able to read the traffic, graph and findings of the source task.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <p className="wrap-anywhere text-sm">{confirming ? sourceName(confirming) : ""}</p>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => confirming && void trust(confirming)}>
              {t("Confirm link")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
