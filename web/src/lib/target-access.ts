// What an approved target, or an exemption, still lets through (D-27).
import { t } from "@/i18n";

export type TargetRemaining = {
  pin_ports: number[]; // other active pins on the host; 0 = every port
  scope: boolean;
  exemption: boolean;
  network: boolean; // the sandbox allowlist holds the host
  sandbox_off: boolean;
  gate_off: boolean;
  unread: string[]; // what could not be checked
};

export function revocationNotice(): string {
  return t(
    "The revocation applies from the next requests, not to those in progress. If the host is in the approved scope or in an exemption, ARTEX will not ask again: to close the network remove the row from Test scope.",
  );
}

// One line for each thing that still lets the host pass. "Nothing else" is only
// said when every check was read.
export function remainingLines(r: TargetRemaining): string[] {
  const lines: string[] = [];
  if (r.pin_ports.length > 0) {
    lines.push(
      t("Still approved by another pin, on port: {ports}", {
        ports: r.pin_ports.map((p) => (p === 0 ? t("all") : String(p))).join(", "),
      }),
    );
  }
  if (r.scope) lines.push(t("The host is in the approved scope: ARTEX will not ask again."));
  if (r.exemption) lines.push(t("The host has an exemption: ARTEX will not ask again."));
  if (r.network) lines.push(t("The sandbox network stays open to this host."));
  if (r.sandbox_off) {
    lines.push(t("Without a sandbox there is no network limit; the running commands are cancelled."));
  }
  if (r.unread.length > 0) {
    lines.push(t("Not everything could be checked: the host may still be reachable."));
  } else if (!r.gate_off && r.pin_ports.length === 0 && !r.scope && !r.exemption && !r.network) {
    lines.push(t("Nothing else approves this host: ARTEX will ask again."));
  }
  if (r.gate_off) lines.push(t("The target gate is off: these approvals have no effect now."));
  return lines;
}

// What the operator reads after revoking a pin without the confirmation dialog.
export function remainingSummary(r: TargetRemaining): string {
  return remainingLines(r).join(" ");
}

export function exemptionRemovalWarning(): string {
  return t(
    "Removing it stops what may still use it, for every task and chat: without a sandbox the running commands are cancelled; with a sandbox the shared browser is closed, whoever is using it.",
  );
}
