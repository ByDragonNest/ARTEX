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
import { type BroadScopeQuestion, runBroadScopeWrite } from "@/lib/broad-scope";
import { visibleText } from "@/lib/visible-text";

type Question = BroadScopeQuestion & { answer: (ok: boolean | "narrow") => void };

// useBroadScopeConfirm is runBroadScopeWrite with its question in a dialog.
export function useBroadScopeConfirm() {
  const [question, setQuestion] = useState<Question | null>(null);
  const run = useCallback(
    (
      write: (confirm?: string) => Promise<unknown>,
      narrow?: (value: string, confirm?: string) => Promise<unknown>,
    ): Promise<boolean> =>
      runBroadScopeWrite(
        async (broad) => {
          const ok = await new Promise<boolean | "narrow">((answer) => setQuestion({ ...broad, answer }));
          setQuestion(null);
          return ok;
        },
        write,
        narrow,
      ),
    [],
  );

  // The server asks the same way when a change of rules moves existing assets.
  const moving = question?.value.startsWith("move-assets:") === true;

  const dialog = (
    <AlertDialog open={question !== null} onOpenChange={(open) => !open && question?.answer(false)}>
      <AlertDialogContent className="grid-cols-[minmax(0,1fr)] data-[size=default]:max-w-lg data-[size=default]:sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle>
            {moving ? t("Change the company of existing assets?") : t("Approve a broad scope value?")}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {moving
              ? t("Deleting a company with its assets deletes what is assigned to it. Links set by hand stay.")
              : t("Approving it opens the network to everything it covers. Check the normalized value.")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {!moving && <p className="break-all font-mono text-sm">{visibleText(question?.value ?? "")}</p>}
        <p
          className={
            moving ? "text-sm [overflow-wrap:anywhere]" : "text-muted-foreground text-xs [overflow-wrap:anywhere]"
          }
        >
          {visibleText(question?.reason ?? "")}
        </p>
        <AlertDialogFooter className="sm:flex-wrap">
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          {question?.narrower && (
            <AlertDialogAction
              variant="outline"
              className="h-auto! min-h-8 max-w-full shrink! whitespace-normal! [overflow-wrap:anywhere]"
              onClick={() => question.answer("narrow")}
            >
              {t("{value} and its subdomains", { value: visibleText(question.narrower) })}
            </AlertDialogAction>
          )}
          <AlertDialogAction onClick={() => question?.answer(true)}>{t("Approve")}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );

  return { run, dialog };
}
