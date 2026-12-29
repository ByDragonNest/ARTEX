// The words of the pre-flight card (D-29.1): one per row code of /api/preflight.
import { t } from "@/i18n";
import { visibleText } from "@/lib/visible-text";

export type PreflightState = "ok" | "attention" | "unknown" | "info";

export type PreflightRow = {
  id: string;
  state: PreflightState;
  code: string;
  params?: Record<string, string | number>;
};

export type PreflightRequest = {
  task?: string;
  description?: string;
  goal?: string;
  company_ids?: number[];
  intercept_rules?: { enabled?: boolean; action: string; kind: string; pattern: string }[];
  target_gate?: boolean;
  turbo?: boolean;
  timeout_seconds?: number;
};

const TITLES: Record<string, string> = {
  sandbox: t("Sandbox and runner"),
  isolation: t("Agent isolation"),
  egress: t("Exit of the traffic"),
  network: t("Open network"),
  scope_pending: t("Scope rows waiting"),
  block_rules: t("Block rules"),
  target_gate: t("Target gate"),
  turbo: t("Turbo"),
  judge: t("Fallback judge"),
  capture: t("Traffic recording"),
  limits: t("Budget and time"),
  first_contact: t("First contact"),
  egress_ip: t("Exit IP"),
  dns: t("Name resolution"),
};

// Why one side of a measurement has no address.
const IP_REASONS: Record<string, string> = {
  failed: t("not measured"),
  route_blocked: t("no usable route"),
  blocked_by_rule: t("blocked by a block rule"),
  rules_unread: t("block rules not read"),
  private_address: t("the service is at a private address"),
  runner_unknown: t("the runner did not answer"),
  runner_unsupported: t("the runner is too old"),
  sandbox_off: t("sandbox off"),
};

// Never only a colour: each state also has its word.
export const STATE_LABELS: Record<PreflightState, string> = {
  ok: t("OK"),
  attention: t("Attention"),
  unknown: t("Unknown"),
  info: t("Info"),
};

const TEXTS: Record<string, string> = {
  runner_ready: t("Ready."),
  sandbox_off: t("Sandbox off: no network limit."),
  runner_unknown: t("The runner did not answer."),
  runner_recovering: t("The runner is recovering."),
  runner_not_ready: t("The runner cannot reach Docker."),
  isolated: t("Agents run isolated."),
  isolation_degraded: t("Isolation is reduced."),
  isolation_unknown: t("The isolation state is not known."),
  egress_direct: t("Direct connection: the traffic leaves from this machine's address."),
  proxy_unverified: t("Global proxy: configured, not verified."),
  egress_partial: t("Part of the traffic does not go through the proxy."),
  egress_blocked: t("The traffic cannot leave by the configured route."),
  egress_runner_unknown: t("Not known while the runner does not answer."),
  no_network_limit: t("No network limit."),
  network_empty: t("Empty: the sandbox will not reach anything."),
  network_scope: t("Open entries: {count}."),
  network_unknown: t("The network of the task was not read."),
  scope_none_pending: t("No scope row is waiting for approval."),
  scope_pending: t("Scope rows waiting for approval: {count}."),
  scope_unknown: t("The scope was not read."),
  no_block_rules: t("No block rule."),
  block_rules: t("Active block rules: {count}."),
  block_rules_unknown: t("The block rules were not read."),
  gate_on: t("On."),
  gate_off: t("Off: no approval is asked for new targets."),
  turbo_on: t("On: approval requests are accepted automatically."),
  turbo_off: t("Off."),
  task_unknown: t("The task settings were not read."),
  judge_on: t("On."),
  judge_off: t("Off."),
  judge_unknown: t("The setting was not read."),
  capture_on: t("Recording."),
  capture_off: t("Off: the traffic is not recorded."),
  capture_excluded: t("Recording with temporary exclusions: {count}."),
  capture_unknown: t("The exclusions were not read."),
  no_limit: t("No limit on tokens, turns or time."),
  limits: t("Tokens: {tokens} · turns: {turns} · minutes: {minutes} (0 = no limit)."),
  limits_unknown: t("The budget setting is not valid."),
  first_contact: t(
    "Creating the task, ARTEX will try to contact {url} right away (the scope may deny it). Other requests to the same host may follow.",
  ),
  proxy_measured: t("Global proxy: see the measured exit IP."),
  dns_from_pc: t("With a proxy, the sandbox still resolves target names from this PC."),
  ip_unknown: t("The IP check service setting was not read or is not valid."),
  ip_no_service: t("Not measured: no service chosen."),
  ip_never: t("Not measured."),
  ip_same: t("Same address from the panel and the sandbox: {panel} ({at})."),
  ip_different: t("Different addresses. Panel: {panel} · sandbox: {sandbox} ({at})."),
  ip_not_comparable: t("Not comparable (IPv4 and IPv6). Panel: {panel} · sandbox: {sandbox} ({at})."),
  ip_panel_only: t("Panel only: {panel}. The sandbox is off ({at})."),
  ip_failed: t("Not measured completely. Panel: {panel} · sandbox: {sandbox} ({at})."),
};

export function preflightTitle(row: PreflightRow): string {
  return TITLES[row.id] ?? row.id;
}

export function preflightText(row: PreflightRow): string {
  let text = TEXTS[row.code] ?? row.code;
  for (const [key, raw] of Object.entries(row.params ?? {})) {
    let value = String(raw);
    if (key === "panel" || key === "sandbox") value = IP_REASONS[value] ?? value;
    if (key === "at") value = new Date(value).toLocaleString();
    text = text.replaceAll(`{${key}}`, visibleText(value));
  }
  return text;
}

// Answers can arrive out of order: only that of the last request is applied.
export function latestOnly() {
  let last = 0;
  return <T>(request: Promise<T>, apply: (value: T) => void, fail: (error: Error) => void): Promise<void> => {
    const turn = ++last;
    return request.then(
      (value) => {
        if (turn === last) apply(value);
      },
      (error: Error) => {
        if (turn === last) fail(error);
      },
    );
  };
}
