import Link from "next/link";

import { ArrowUpRightIcon, ShieldCheckIcon } from "lucide-react";

import { readDetail, UnknownValue } from "@/components/read-state";
import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import { isCurrent, type ReadStatus } from "@/lib/read-status";
import type { InterceptPending } from "@/lib/types";
import { cn } from "@/lib/utils";

// A yes/no state of the system card. Neither answer is shown unless it is current.
export function SystemStateBadge({
  read,
  on,
  onText,
  offText,
  onClass,
  offClass,
}: {
  read: ReadStatus | undefined;
  on: boolean;
  onText: string;
  offText: string;
  onClass: string;
  offClass: string;
}) {
  if (!isCurrent(read)) return <UnknownValue read={read} className="text-[10px]" />;
  return (
    <Badge variant="outline" className={cn("text-[10px]", on ? onClass : offClass)}>
      {on ? onText : offText}
    </Badge>
  );
}

export function PendingApprovalsPanel({
  pending,
  read,
}: {
  pending: InterceptPending[];
  read: ReadStatus | undefined;
}) {
  if (pending.length === 0) {
    return (
      <div className="mt-3 rounded-lg border bg-muted/10 px-3 py-3 text-center text-[10px] text-muted-foreground">
        {isCurrent(read) ? (
          <>
            <ShieldCheckIcon className="mx-auto mb-1 size-4 text-emerald-500/50" />
            {t("No pending interception approvals")}
          </>
        ) : (
          <>
            <div className="mb-1 font-medium text-amber-500">{t("Pending approvals")}</div>
            <UnknownValue read={read} />
          </>
        )}
      </div>
    );
  }
  return (
    <div className="mt-3">
      <div className="mb-1.5 text-[10px] font-medium text-amber-400">
        {t("Pending approvals ({count})", { count: pending.length })}
        {!isCurrent(read) && <span className="ml-1 font-normal">{readDetail(read)}</span>}
      </div>
      <div className="flex flex-col gap-1.5">
        {pending.slice(0, 3).map((p) => (
          <Link
            key={p.id}
            href="/system/intercept/approvals"
            className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 hover:bg-amber-500/10"
          >
            <div className="min-w-0">
              <div className="text-[10px] font-medium">{p.tool_name}</div>
              <div className="text-[9px] text-muted-foreground">{p.agent_name}</div>
            </div>
            <ArrowUpRightIcon className="size-3 shrink-0 text-amber-400" />
          </Link>
        ))}
        {pending.length > 3 && (
          <Link
            href="/system/intercept/approvals"
            className="text-center text-[10px] text-muted-foreground hover:text-foreground"
          >
            {t("{count} more…", { count: pending.length - 3 })}
          </Link>
        )}
      </div>
    </div>
  );
}
