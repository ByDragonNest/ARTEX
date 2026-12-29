"use client";

import { useCallback, useState } from "react";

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

type Question = { name: string; answer: (ok: boolean) => void };

// useConfirmDelete asks before an element is deleted, naming it. Closing the
// dialog in any way but the delete button answers no.
export function useConfirmDelete() {
  const [question, setQuestion] = useState<Question | null>(null);
  const confirm = useCallback(
    (name: string) =>
      new Promise<boolean>((resolve) =>
        setQuestion({
          name,
          answer: (ok) => {
            setQuestion(null);
            resolve(ok);
          },
        }),
      ),
    [],
  );

  const dialog = (
    <AlertDialog open={question !== null} onOpenChange={(open) => !open && question?.answer(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle className="[overflow-wrap:anywhere]">
            {t('Delete "{name}"?', { name: question?.name ?? "" })}
          </AlertDialogTitle>
          <AlertDialogDescription>{t("This action cannot be undone.")}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => question?.answer(true)}>
            {t("Delete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );

  return { confirm, dialog };
}
