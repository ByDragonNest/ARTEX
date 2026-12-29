import { HostServicesWarning } from "@/components/host-services-warning";
import { t } from "@/i18n";
import { egressEntryLabel, egressWarningLabel } from "@/lib/scope-state";
import type { TaskEgressGrant } from "@/lib/types";

// The domains and networks a company approval freezes for a task.
export function FrozenNetwork({ entries }: { entries: TaskEgressGrant[] }) {
  if (entries.length === 0) {
    return <span className="text-muted-foreground text-xs">{t("No approved domain or network: nothing opens.")}</span>;
  }
  return (
    <>
      <HostServicesWarning value={entries.map((entry) => entry.value)} />
      <span className="block max-h-32 overflow-y-auto break-all font-mono text-muted-foreground text-xs">
        {entries.map(egressEntryLabel).join(", ")}
        {entries.map(
          (entry) =>
            entry.warning && (
              <span key={entry.value} className="block font-sans text-red-500">
                {egressWarningLabel(entry.warning, entry.value)}
              </span>
            ),
        )}
      </span>
    </>
  );
}
