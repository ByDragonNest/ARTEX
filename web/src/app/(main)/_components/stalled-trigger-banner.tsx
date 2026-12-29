"use client";

import Link from "next/link";

import { usePendingApprovals } from "@/hooks/use-pending-approvals";
import { t } from "@/i18n";

// A trigger run that waits for a person holds every fire queued behind it, and
// nothing else says so while nobody watches that chat.
export function StalledTriggerBanner() {
  const stalled = usePendingApprovals()?.stalled ?? [];

  if (stalled.length === 0) return null;
  return (
    <div
      role="alert"
      className="shrink-0 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1 text-center text-amber-900 text-xs dark:text-amber-200"
    >
      {stalled.map((item) => (
        <p key={item.conversation_id}>
          <Link prefetch={false} href={`/chat?c=${item.conversation_id}`} className="underline underline-offset-2">
            {t("The trigger queue of {agent} waits for an approval; {count} runs are queued behind it.", {
              agent: item.agent_key,
              count: item.queued,
            })}
          </Link>
        </p>
      ))}
    </div>
  );
}
