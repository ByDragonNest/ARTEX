import type * as React from "react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { intlLocale, t } from "@/i18n";
import { isCurrent, type ReadStatus } from "@/lib/read-status";
import { cn } from "@/lib/utils";

// Why a value is unknown, and how old the data on screen is.
export function readDetail(read: ReadStatus | undefined): string {
  if (!read) return t("still loading");
  if (read.ok || read.at === null) return t("no data was read");
  return t("last data at {time}", { time: new Date(read.at).toLocaleTimeString(intlLocale) });
}

// UnknownValue stands where "0", "none", "off" or "not configured" would be an
// answer that no current read gave.
export function UnknownValue({ read, className }: { read: ReadStatus | undefined; className?: string }) {
  return (
    <span className={cn("text-muted-foreground", className)}>
      <span className="font-semibold">?</span>{" "}
      <span className="font-normal text-[10px]">{t("Unknown: {detail}", { detail: readDetail(read) })}</span>
    </span>
  );
}

// ReadGate renders a list. The empty text appears only after a successful read;
// after a failed one, the data already read stays below the error.
export function ReadGate({
  read,
  empty,
  emptyText,
  onRetry,
  children,
}: {
  read: ReadStatus | undefined;
  empty: boolean;
  emptyText: React.ReactNode;
  onRetry: () => void;
  children: React.ReactNode;
}) {
  if (read && !read.ok) {
    return (
      <div className="flex flex-col gap-2">
        <ReadErrorNotice error={new Error(read.error)} onRetry={onRetry} />
        {read.at !== null && <p className="text-muted-foreground text-xs">{readDetail(read)}</p>}
        {!empty && children}
      </div>
    );
  }
  if (!empty) return children;
  return isCurrent(read) ? <p className="text-muted-foreground text-sm">{emptyText}</p> : <UnknownValue read={read} />;
}

// The menu badge. Nothing for a current "0 pending"; a "?" when it is not current.
export function PendingCount({ count, read }: { count: number; read: ReadStatus | undefined }) {
  const shown = count > 99 ? "99+" : String(count);
  if (isCurrent(read)) return count === 0 ? null : <span>{shown}</span>;
  return <span title={t("Unknown: {detail}", { detail: readDetail(read) })}>{count === 0 ? "?" : `${shown}?`}</span>;
}
