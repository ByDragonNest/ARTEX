import { t } from "@/i18n";
import type { CompanyNetworkEntry, EgressVia, TaskEgressGrant, TaskScopeRow } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

// Labels for what the server says a scope row does to the task's network. The
// state is computed there, from the policy the runner gets; nothing is derived
// here.

export function egressStateLabel(state: NonNullable<TaskScopeRow["egress_state"]>): string {
  return {
    open: t("Open"),
    pending: t("Waiting for approval"),
    coverage: t("Coverage only"),
    closed: t("Not open"),
  }[state];
}

// A state other than open never stands alone when the value is reachable.
export function egressRowLabel(row: TaskScopeRow): string {
  if (row.egress_state === "closed") {
    if (row.egress_via?.length) return t("Not opened by this row");
    if (row.egress_panel_tools) return t("Closed to commands");
  }
  return row.egress_state ? egressStateLabel(row.egress_state) : "";
}

export function panelToolsNote(): string {
  return t("Panel tools (WebFetch, RawHTTP, RaceHTTP, custom HTTP tools) can still reach it.");
}

// A company entry the row does not open says what does.
export function companyEntryLabel(entry: CompanyNetworkEntry, closedNote: string): string {
  const value = egressEntryLabel(entry);
  if (entry.via?.length) {
    return t("{value} (already reachable through {list})", { value, list: egressViaList(entry.via) });
  }
  if (entry.panel_tools) return t("{value} (panel tools can still reach it)", { value });
  return closedNote ? `${value} (${closedNote})` : value;
}

// The host an asset stands for, as the server picks it to revoke the scope.
export function assetHost(asset: { type: string; domain?: string; url?: string; ip?: string }): string {
  let host = asset.domain ?? "";
  if (!host && asset.url) {
    try {
      host = new URL(asset.url).hostname;
    } catch {
      // Not a URL: the address is what is left.
    }
  }
  if (!host || asset.type === "ip") host = asset.ip ?? "";
  return host;
}

export function egressReasonLabel(reason: string): string {
  const labels: Record<string, string> = {
    blocked: t("Blocked by a block rule or a fixed ban."),
    invalid_name: t("Invalid name."),
    invalid_address: t("Invalid address."),
    no_frozen_entries: t("No approved domain or network was frozen for this company."),
    inherited: t("Inherited from a source task: it grants nothing here."),
    policy_error: t("The network policy is not valid."),
  };
  return labels[reason] ?? "";
}

export function egressViaList(via: EgressVia[]): string {
  return via
    .map((entry) => {
      const value = visibleText(entry.value);
      if (entry.type === "company") {
        return t("company {name} ({value})", { name: visibleText(entry.name ?? ""), value });
      }
      return entry.type === "allow" ? t("allow rule {value}", { value }) : t("scope entry {value}", { value });
    })
    .join(", ");
}

export function egressWarningLabel(warning: string, value: string): string {
  const shown = { value: visibleText(value) };
  if (warning === "public_suffix")
    return t("Warning: {value} is a public suffix. It opens every domain under it.", shown);
  if (warning === "shared_suffix") {
    return t("Warning: {value} is a suffix shared by third parties. It opens their hosts too.", shown);
  }
  return warning === "broad_network" ? t("Warning: {value} is a very broad network.", shown) : "";
}

// A domain entry also opens every name under it.
export function egressEntryLabel(entry: TaskEgressGrant): string {
  const value = visibleText(entry.value);
  return entry.kind === "domain" ? t("{value} and its subdomains", { value }) : value;
}

// An approved row nobody typed: before this version, Turbo could approve one.
export function openedByTurbo(row: TaskScopeRow): boolean {
  return row.approved_by_operator && (row.source === "turbo" || row.source === "auto");
}

// What re-approving a company changes: its frozen network is replaced.
export function frozenNetworkChange(frozen: TaskEgressGrant[], next: TaskEgressGrant[]) {
  const key = (entry: TaskEgressGrant) => `${entry.kind} ${entry.value}`;
  const old = new Set(frozen.map(key));
  const now = new Set(next.map(key));
  return {
    added: next.filter((entry) => !old.has(key(entry))),
    removed: frozen.filter((entry) => !now.has(key(entry))),
  };
}
