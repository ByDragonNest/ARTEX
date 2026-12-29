"use client";

import { useCallback, useEffect, useState } from "react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import {
  latestOnly,
  type PreflightRequest,
  type PreflightRow,
  preflightText,
  preflightTitle,
  STATE_LABELS,
} from "@/lib/preflight";
import type { AssetInterceptRuleInput } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATE_CLASSES = {
  ok: "text-emerald-600",
  attention: "text-amber-600",
  unknown: "text-red-600",
  info: "text-muted-foreground",
};

// The values of the creation form the card looks at.
type PreflightForm = {
  description: string;
  goal: string;
  companyIDs: number[];
  interceptRules: AssetInterceptRuleInput[];
  targetGateMode: "auto" | "on" | "off";
  turbo: boolean;
  timeoutMin: string;
};

function formRequest(form: PreflightForm): PreflightRequest {
  return {
    description: form.description.trim(),
    goal: form.goal.trim(),
    company_ids: form.companyIDs,
    intercept_rules: form.interceptRules,
    target_gate: form.targetGateMode === "auto" ? undefined : form.targetGateMode === "on",
    turbo: form.turbo,
    timeout_seconds: Math.max(0, Math.floor(Number(form.timeoutMin) || 0)) * 60,
  };
}

// What to look at before a task touches a target. It only informs: it approves,
// changes and starts nothing.
export function PreflightCard({ taskId, form }: { taskId?: string; form?: PreflightForm }) {
  const [rows, setRows] = useState<PreflightRow[] | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [measuring, setMeasuring] = useState(false);
  const [measureError, setMeasureError] = useState("");
  const body = JSON.stringify(form ? formRequest(form) : { task: taskId });
  const [latest] = useState(latestOnly);
  const load = useCallback(
    () =>
      latest(
        api.preflight(JSON.parse(body) as PreflightRequest),
        (next) => {
          setRows(next);
          setError(null);
        },
        // Rows of an earlier read are not shown as current ones.
        (e) => {
          setRows(null);
          setError(e);
        },
      ),
    [body, latest],
  );

  useEffect(() => {
    // Wait for a pause in the typing.
    const timer = setTimeout(() => void load(), 600);
    const stop = setVisibleInterval(load, 15_000);
    return () => {
      clearTimeout(timer);
      stop();
    };
  }, [load]);

  // Contacts the service, from the panel and from a sandbox: on this click only.
  const measure = async () => {
    setMeasuring(true);
    setMeasureError("");
    try {
      await api.measureEgressIP();
    } catch (e) {
      setMeasureError((e as Error).message);
    } finally {
      setMeasuring(false);
      void load();
    }
  };
  const exit = rows?.find((row) => row.id === "egress_ip");

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="text-base">{t("Pre-flight check")}</CardTitle>
        <Button type="button" size="xs" variant="outline" onClick={() => void load()}>
          {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-1">
        {error && <ReadErrorNotice error={error} onRetry={() => void load()} />}
        {!rows && !error && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {rows?.map((row) => (
          <div key={row.id} className="flex gap-2 text-xs">
            <span className={cn("w-20 shrink-0 font-semibold", STATE_CLASSES[row.state])}>
              {STATE_LABELS[row.state]}
            </span>
            <span className="min-w-0 flex-1 break-words">
              <span className="font-medium">{preflightTitle(row)}: </span>
              {preflightText(row)}
            </span>
          </div>
        ))}
        {measureError && (
          <p role="alert" className="text-destructive text-xs">
            {measureError}
          </p>
        )}
        {exit && (
          <Button
            type="button"
            size="xs"
            variant="outline"
            className="self-start"
            disabled={measuring || exit.code === "ip_no_service" || exit.code === "ip_unknown"}
            onClick={() => void measure()}
          >
            {measuring ? t("Measuring…") : t("Measure exit IP")}
          </Button>
        )}
        <p className="text-muted-foreground text-xs">
          {t("This card only informs. It does not replace the client's authorization.")}
        </p>
      </CardContent>
    </Card>
  );
}
