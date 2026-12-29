"use client";

import * as React from "react";

import { Trash2Icon } from "lucide-react";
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
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { visibleText } from "@/lib/visible-text";

// DeleteExchangeButton deletes the exchange open in the detail panel, after a
// confirmation.
export function DeleteExchangeButton({ id, owner, onDeleted }: { id: string; owner: string; onDeleted: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const confirm = () => {
    setDeleting(true);
    api
      .trafficDeleteExchange(id)
      .then((r) => {
        setOpen(false);
        if (r.cleanup_incomplete) {
          toast.warning(t("Deleted {count} traffic records; the file cleanup did not finish", { count: r.deleted }));
        }
        onDeleted();
      })
      .catch((e: unknown) => toast.error(t("Delete failed: {error}", { error: (e as Error).message })))
      .finally(() => setDeleting(false));
  };

  return (
    <>
      <Button variant="ghost" size="sm" className="text-destructive" onClick={() => setOpen(true)}>
        <Trash2Icon />
        {t("Delete exchange")}
      </Button>
      <AlertDialog open={open} onOpenChange={(o) => !deleting && setOpen(o)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete this exchange?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("This recorded exchange and its messages are deleted.")}{" "}
              {t("Traffic not yet linked to a finding is lost; linked evidence is kept. This action cannot be undone.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <p className="break-all font-mono text-xs">{visibleText(id)}</p>
          <p className="text-muted-foreground text-xs">{visibleText(owner)}</p>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                confirm();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? t("Deleting…") : t("Confirm delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
