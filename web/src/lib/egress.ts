// Network egress as the server reports it: the state of the route out, the outcome of a
// revocation, and the confirmation asked before a task goes out directly. Fields may be
// absent on an older backend.
import { t } from "@/i18n";
import type { EgressPolicyStatus, EgressState, Revocation, RevocationStatus } from "@/lib/types";

// "Through the proxy" means configured: nothing here has checked the address a target sees.
const MODE_LABELS: Record<EgressState["mode"], string> = {
  direct: t("Direct: targets see the IP address of this PC."),
  proxy: t("Through the proxy (configured, not verified)."),
  blocked_proxy: t("Stopped: the saved proxy is not valid, so nothing goes out to targets."),
  blocked_runner: t("Stopped: the sandbox runner is too old for this configuration. Update it."),
  partial: t("Partial: the sandbox is off, so commands go out directly from this PC."),
};

const NOTE_LABELS: Record<string, string> = {
  dns_local: t("Target names are resolved by this PC, not by the proxy."),
  adb_direct: t("ADB devices are reached directly, without the proxy."),
  exceptions: t("The private networks listed as exceptions are reached directly."),
  sandbox_off: t("The sandbox is off: commands, nmap and ping ignore the proxy and go out directly."),
  proxy_https_unverified: t(
    "The certificate of this https proxy is not verified: someone in between could read its credentials.",
  ),
  loopback_proxy: t("The proxy is on 127.0.0.1, which the sandbox cannot reach: use host.docker.internal."),
  kube_unsupported: t("The Kubernetes runner does not support the global proxy."),
  proxy_invalid: t("The saved proxy is not valid."),
  runner_unreachable: t("The sandbox runner is not reachable."),
};

// The mode in words, with the notes it does not already say. Two notes change what the mode means.
export function egressStateText(state: EgressState): { mode: string; notes: string[] } {
  const notes = state.notes ?? [];
  let mode: string = MODE_LABELS[state.mode] ?? state.mode;
  let said = "";
  if (state.mode === "partial" && notes.includes("proxy_invalid")) {
    said = "proxy_invalid";
    mode = t(
      "Partial: the saved proxy is not valid and the sandbox is off, so commands go out with the IP address of this PC.",
    );
  } else if (state.mode === "blocked_proxy") {
    said = "proxy_invalid";
  } else if (state.mode === "blocked_runner" && notes.includes("runner_unreachable")) {
    said = "runner_unreachable";
    mode = t("Stopped: the sandbox runner is not reachable.");
  }
  return { mode, notes: notes.filter((note) => note !== said) };
}

export function egressNoteLabel(note: string): string {
  return NOTE_LABELS[note] ?? note;
}

// Whether something still running may be using the old network. The server says so: a pending change
// of a task with nothing running is not confirmed either, but leaves nothing open.
export function mayStillBeOpen(result?: { status: string; maybe_open?: boolean }): boolean {
  return result?.status === "failed" || result?.maybe_open === true;
}

// What closed the network. Only a reason that names a rule is blamed on an invalid rule.
export function closedByLabel(closedBy: string): string {
  return /\brule\b/i.test(closedBy)
    ? t("Network closed by an invalid rule: {rule}", { rule: closedBy })
    : t("Network closed: {reason}", { reason: closedBy });
}

// A plain direct route needs no notice on a task.
export function networkNeedsNotice(state?: EgressState, policy?: EgressPolicyStatus): boolean {
  if (policy?.closed_by || policy?.status === "stopped" || mayStillBeOpen(policy)) return true;
  return !!state && (state.mode !== "direct" || (state.notes?.length ?? 0) > 0);
}

export function isBlockedMode(state?: EgressState): boolean {
  return state?.mode === "blocked_proxy" || state?.mode === "blocked_runner";
}

// An exact domain allow rule opens only that name when the server says its runner enforces it. An
// older backend reports nothing and still opens the subdomains.
export function exactDomainsSupported(state?: EgressState): boolean {
  return state?.exact_domains === true;
}

const HOST_SERVICES = /host\.docker\.internal\.?(?![\w.-])|(?<![\d.])192\.168\.65\.254(?![\d.]*\d)/i;

// True when a value names the Docker Desktop host, whose loopback services it reaches.
export function namesDockerHost(value: unknown): boolean {
  return HOST_SERVICES.test(typeof value === "string" ? value : (JSON.stringify(value) ?? ""));
}

const REVOCATION_LABELS: Record<RevocationStatus, string> = {
  applied: t("Network updated"),
  recorded: t("Saved, applies at the next command"),
  closed: t("Network closed"),
  pending: t("In progress"),
  stopped: t("Commands stopped"),
  failed: t("Failed"),
};

export function revocationStatusLabel(status: string): string {
  return REVOCATION_LABELS[status as RevocationStatus] ?? status;
}

const POLICY_LABELS: Record<EgressPolicyStatus["status"], string> = {
  applied: t("Network updated"),
  closed: t("Network closed"),
  pending: t("In progress"),
  failed: t("Failed"),
  stopped: t("Commands stopped"),
  none: t("Not applied yet"),
};

export function policyStatusLabel(status: string): string {
  return POLICY_LABELS[status as EgressPolicyStatus["status"]] ?? status;
}

const ROUTE_LABELS: Record<string, string> = {
  proxy: t("via proxy"),
  exception: t("exception, direct"),
  direct: t("direct"),
};

export function routeLabel(route: string): string {
  return ROUTE_LABELS[route] ?? route;
}

// The revocation a response carries, or null when it restricted no task.
export function revocationOf(result: unknown): Revocation | null {
  const revocation = (result as { revocation?: Partial<Revocation> } | null | undefined)?.revocation;
  if (!revocation) return null;
  const tasks = revocation.tasks ?? [];
  const pending = revocation.pending ?? 0;
  return tasks.length > 0 || pending > 0 ? { tasks, pending } : null;
}

// A failed or stopped task is shown in a window the operator has to close.
export function revocationNeedsAttention(revocation: Revocation): boolean {
  return revocation.tasks.some((task) => task.status === "failed" || task.status === "stopped");
}

// Adds the newer outcomes to the ones still on screen; the latest result of a task wins.
export function mergeRevocations(shown: Revocation | null, next: Revocation): Revocation {
  if (!shown) return next;
  const ids = new Set(next.tasks.map((task) => task.task_id));
  return { tasks: [...shown.tasks.filter((task) => !ids.has(task.task_id)), ...next.tasks], pending: next.pending };
}

export const PENDING_CHECK_MS = 10_000;
export const PENDING_CHECKS = 60;

// Reads again the tasks whose revocation was still pending, and reports those that end up failed or
// stopped, or are still not confirmed when the checks run out. wait resolves false to give up.
export async function watchPending(
  tasks: Revocation["tasks"],
  read: (taskId: string) => Promise<EgressPolicyStatus | undefined>,
  report: (task: Revocation["tasks"][number]) => void,
  wait: () => Promise<boolean>,
): Promise<void> {
  let left = tasks.filter((task) => task.status === "pending");
  for (let check = 0; check < PENDING_CHECKS && left.length > 0; check++) {
    if (!(await wait())) return;
    const still: Revocation["tasks"] = [];
    await Promise.all(
      left.map(async (task) => {
        const policy = await read(task.task_id).catch(() => undefined);
        if (!policy || policy.status === "pending") {
          still.push({ ...task, maybe_open: policy?.maybe_open ?? task.maybe_open });
        } else if (policy.status === "failed" || policy.status === "stopped") {
          report({ ...task, status: policy.status, detail: policy.detail });
        }
      }),
    );
    left = still;
  }
  for (const task of left) if (task.maybe_open !== false) report(task);
}

export const REVOCATION_EVENT = "artex:revocation";
export const SETTINGS_WARNING_EVENT = "artex:settings-warning";

// The confirmation dialog registers itself here. Without it the answer is no.
type Asker = () => Promise<boolean>;
let asker: Asker | null = null;

export function setDirectEgressAsker(next: Asker | null) {
  asker = next;
}

export function askDirectEgress(): Promise<boolean> {
  return asker ? asker() : Promise.resolve(false);
}

export function withDirectConfirm(body: unknown): string {
  const sent = typeof body === "string" && body ? JSON.parse(body) : {};
  return JSON.stringify({ ...sent, confirm_direct_egress: true });
}
