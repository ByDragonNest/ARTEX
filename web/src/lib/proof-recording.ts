import { t } from "@/i18n";
import type { Finding, PassthroughException, PassthroughWindow } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

// The selected findings that have a "fixed" proposal, one per finding.
export function proposalTargets(findings: Finding[], selectedIds: Set<string>): Finding[] {
  const out = new Map<string, Finding>();
  for (const f of findings) {
    if (f.finding_id && f.retest_proposal && !f.inherited && selectedIds.has(f.finding_id)) out.set(f.finding_id, f);
  }
  return [...out.values()];
}

// The server sends these reasons as fixed English sentences; any other is shown as it is.
export function proofReason(reason: string): string {
  switch (reason) {
    case "not a complete exchange of this finding's task or of its retests":
      return t("not a complete exchange of this finding's task or of its retests");
    case "incomplete exchange: it proves nothing":
      return t("incomplete exchange: it proves nothing");
    case "origin can no longer be checked: bound before its owner was saved, and the capture no longer tells":
      return t("Linked before its owner was saved, and the capture no longer tells.");
    default:
      return visibleText(reason);
  }
}

export function passthroughReason(errorClass: string): string {
  switch (errorClass) {
    case "operator_exception":
      return t("Exception added by an operator");
    case "h2_protocol_error":
      return t("HTTP/2 protocol error during interception");
    case "h2_goaway":
      return t("The server closed the HTTP/2 connection");
    case "h2_error":
      return t("HTTP/2 error during interception");
    default:
      return visibleText(errorClass);
  }
}

const RECENT_SECONDS = 24 * 60 * 60;

// Windows still open (no end yet) or ended in the last 24 hours.
export function recentWindows(windows: PassthroughWindow[], now = Date.now()): PassthroughWindow[] {
  return windows.filter((w) => !w.ends_at || w.ends_at >= now / 1000 - RECENT_SECONDS);
}

export function exceptionState(e: PassthroughException, now = Date.now()): "active" | "expired" | "revoked" {
  // The server closes an expired exception with revoked_at = expires_at when another takes its place.
  if (e.revoked_at) return e.revoked_at === e.expires_at ? "expired" : "revoked";
  return e.expires_at && Date.parse(e.expires_at) <= now ? "expired" : "active";
}
