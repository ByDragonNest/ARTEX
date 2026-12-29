import { UnknownValue } from "@/components/read-state";
import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import type { TaskEgressView } from "@/lib/api";
import type { ReadStatus } from "@/lib/read-status";

// The "Allowed destinations" block of the task egress card. view is the last
// answer read, if any; "the proxy denies everything" is a claim about a current
// read with a running sandbox, never about a missing one.
export function TaskEgressAllowlist({ view, read }: { view: TaskEgressView | null; read: ReadStatus | undefined }) {
  if (view?.sandbox_mode === "off") {
    return (
      <p className="font-medium text-amber-600 text-xs dark:text-amber-400">
        {t("Sandbox off: no egress proxy is active.")}
      </p>
    );
  }
  // Never read: the card shows the error alone.
  if (!view) return null;
  const listed = [...(view.domains ?? []), ...(view.cidrs ?? [])];
  const exact = view.exact_domains ?? [];
  const allowRuleCount = view.allow_rule_count ?? 0;
  const empty = listed.length + exact.length === 0;
  return (
    <div className="flex flex-col gap-1.5">
      <div className="text-muted-foreground text-xs">{t("Allowed destinations")}</div>
      {!empty ? (
        <div className="flex flex-wrap gap-1">
          {listed.map((value) => (
            <Badge key={value} variant="outline" className="font-mono">
              {value}
            </Badge>
          ))}
          {exact.map((value) => (
            <Badge key={`exact ${value}`} variant="outline" className="font-mono">
              {value}
              <span className="font-sans text-muted-foreground">{t("this name only")}</span>
            </Badge>
          ))}
        </div>
      ) : read?.ok && view.sandbox_mode ? (
        <p className="text-xs text-amber-600 dark:text-amber-400">
          {t("The allowlist is empty: the proxy denies every connection until an operator approves task scope.")}
        </p>
      ) : (
        <UnknownValue read={read} />
      )}
      {allowRuleCount > 0 ? (
        <p className="text-muted-foreground text-xs">
          {t("Task allow rules also grant egress: {count}.", { count: allowRuleCount })}
        </p>
      ) : null}
    </div>
  );
}
