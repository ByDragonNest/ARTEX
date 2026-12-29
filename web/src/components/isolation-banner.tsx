import { t } from "@/i18n";

// Not dismissible: it stays as long as the server runs without agent isolation,
// or while that state could not be read. degraded is the self-test failure.
export function IsolationBanner({
  degraded,
  unread,
  onRetry,
}: {
  degraded: string | null;
  unread: boolean;
  onRetry: () => void;
}) {
  if (unread) {
    return (
      <div
        role="alert"
        className="flex shrink-0 items-center justify-center gap-2 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1 text-amber-900 text-xs dark:text-amber-200"
      >
        {t("Isolation status unknown: the server state could not be read.")}
        <button type="button" className="underline" onClick={onRetry}>
          {t("Retry")}
        </button>
      </div>
    );
  }
  if (degraded === null) return null;
  return (
    <div
      role="alert"
      title={degraded}
      className="flex shrink-0 items-center justify-center gap-2 border-b border-destructive/40 bg-destructive/10 px-4 py-1 text-destructive text-xs"
    >
      {t(
        "Agent isolation is degraded: agent shells, tools and file tools run with the server's identity and may read its keys, config and database credentials.",
      )}
    </div>
  );
}
