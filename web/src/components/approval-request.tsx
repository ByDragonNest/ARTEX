"use client";

import { CheckIcon, XIcon } from "lucide-react";

import { HostServicesWarning } from "@/components/host-services-warning";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import type { InterceptPending } from "@/lib/types";
import { hasHiddenText, visibleText } from "@/lib/visible-text";

export function HiddenTextWarning({ value }: { value: unknown }) {
  if (!hasHiddenText(value)) return null;
  return (
    <Alert variant="destructive">
      <AlertDescription>
        {t("This content has invisible or text-reordering characters, shown as ⟨U+XXXX⟩. Check them before approving.")}
      </AlertDescription>
    </Alert>
  );
}

function FullText({ label, text }: { label: string; text: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-muted-foreground">{label}</span>
      {/* Never clipped: everything that gets approved has to be on screen. */}
      <pre className="min-w-0 whitespace-pre-wrap break-words rounded-lg bg-muted/60 p-2 font-mono [overflow-wrap:anywhere]">
        {visibleText(text)}
      </pre>
    </div>
  );
}

// ApprovalRequest shows the whole stored request a decision applies to: tool,
// agent, rule, reason (on target requests it names the hosts and addresses the
// approval pins) and the complete input.
export function ApprovalRequest({ request, ruleName }: { request: InterceptPending; ruleName?: string }) {
  const { command, ...rest } = request.tool_input ?? {};
  const isCommand = typeof command === "string";
  let rule = ruleName;
  if (!rule && request.rule_id) rule = t("Rule #{id}", { id: request.rule_id });
  if (!rule) {
    rule = request.reason?.startsWith("[model]") ? t("Model decision") : t("Rule not recorded or deleted");
  }
  return (
    <div className="flex min-w-0 flex-col gap-2 text-xs">
      <HiddenTextWarning
        value={[request.tool_name, request.agent_name, rule, request.reason, request.tool_input ?? {}]}
      />
      <HostServicesWarning value={[request.reason, request.tool_input]} />
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 break-words [overflow-wrap:anywhere]">
        <dt className="text-muted-foreground">{t("Tool")}</dt>
        <dd className="font-mono">{visibleText(request.tool_name)}</dd>
        <dt className="text-muted-foreground">{t("Agent")}</dt>
        <dd>{visibleText(request.agent_name || "—")}</dd>
        <dt className="text-muted-foreground">{t("Matched rule")}</dt>
        <dd>{visibleText(rule)}</dd>
      </dl>
      <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere]">
        {visibleText(request.reason?.replace(/^\[model\]\s*/, "") || t("No approval reason recorded"))}
      </p>
      {isCommand ? <FullText label={t("Command content")} text={command} /> : null}
      {!isCommand || Object.keys(rest).length ? (
        <FullText
          label={t("Arguments")}
          text={JSON.stringify((isCommand ? rest : request.tool_input) ?? {}, null, 2)}
        />
      ) : null}
    </div>
  );
}

export function InterceptDecisionButtons({
  allowDisabled,
  denyDisabled,
  onAllow,
  onDeny,
}: {
  allowDisabled: boolean;
  denyDisabled: boolean;
  onAllow: () => void;
  onDeny: () => void;
}) {
  return (
    <div className="flex shrink-0 gap-1.5">
      <Button size="sm" className="h-6 px-2 text-xs" disabled={allowDisabled} onClick={onAllow}>
        <CheckIcon className="h-3 w-3" />
        {t("Allow")}
      </Button>
      <Button size="sm" variant="destructive" className="h-6 px-2 text-xs" disabled={denyDisabled} onClick={onDeny}>
        <XIcon className="h-3 w-3" />
        {t("Deny")}
      </Button>
    </div>
  );
}

export function ApprovalLoadError({ error, onRetry }: { error: string; onRetry: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2" role="alert">
      <span>{error}</span>
      <Button variant="outline" size="sm" onClick={onRetry}>
        {t("Retry details")}
      </Button>
    </div>
  );
}
