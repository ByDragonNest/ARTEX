"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { EyeOffIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { exceptionState, passthroughReason, recentWindows } from "@/lib/proof-recording";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { PassthroughWindow } from "@/lib/types";
import { visibleText } from "@/lib/visible-text";

const REFRESH_MS = 15_000;

const EXCEPTION_STATES = { active: t("Active"), expired: t("Expired"), revoked: t("Revoked") };

function windowsQuery(taskId: string) {
  return {
    queryKey: queryKeys.passthroughWindows(taskId),
    queryFn: () => api.passthroughWindows(taskId || undefined),
    refetchInterval: REFRESH_MS,
  };
}

function windowTime(seconds: number | undefined): string {
  return seconds ? formatShortDateTime(seconds * 1000) : t("in progress");
}

function WindowRow({ w }: { w: PassthroughWindow }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border px-2 py-1 text-xs">
      <span className="min-w-0 flex-1 break-all font-mono">{visibleText(w.host)}</span>
      <span className="text-muted-foreground">
        {windowTime(w.started_at)} → {windowTime(w.ends_at)}
      </span>
      <span>{passthroughReason(w.error_class)}</span>
      <span className="text-muted-foreground tabular-nums">{t("Connections: {count}", { count: w.connections })}</span>
    </div>
  );
}

// PassthroughNotice warns on the traffic page that some traffic is missing from it.
export function PassthroughNotice() {
  const windows = useQuery(windowsQuery(""));
  const recent = recentWindows(windows.data ?? []);
  if (recent.length === 0) return null;
  const hosts = [...new Set(recent.map((w) => visibleText(w.host)))];
  return (
    <Alert className="border-amber-500/40 bg-amber-500/5 py-2">
      <EyeOffIcon className="text-amber-700 dark:text-amber-400" />
      <AlertDescription className="wrap-anywhere text-foreground text-xs">
        {t("Some traffic of the last 24 hours was not recorded. Hosts: {hosts}", {
          hosts: hosts.length > 5 ? `${hosts.slice(0, 5).join(", ")} +${hosts.length - 5}` : hosts.join(", "),
        })}
      </AlertDescription>
    </Alert>
  );
}

// PassthroughCard lists what was not recorded for a task and manages the operator's exceptions.
export function PassthroughCard({ taskId }: { taskId: string }) {
  const client = useQueryClient();
  const windows = useQuery(windowsQuery(taskId));
  const exceptions = useQuery({
    queryKey: queryKeys.passthroughExceptions(taskId),
    queryFn: () => api.passthroughExceptions(taskId),
    refetchInterval: REFRESH_MS,
  });
  const [host, setHost] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [expires, setExpires] = React.useState("");

  const refresh = () =>
    Promise.all([
      refreshQueries(client, { queryKey: queryKeys.passthroughExceptions(taskId) }),
      refreshQueries(client, { queryKey: queryKeys.passthroughWindows(taskId) }),
    ]);
  const add = useMutation({
    mutationFn: () =>
      api.addPassthroughException(taskId, {
        host: host.trim(),
        reason: reason.trim(),
        // datetime-local is the operator's timezone; the API gets UTC.
        expires_at: expires ? new Date(expires).toISOString() : undefined,
      }),
    onSuccess: () => {
      setHost("");
      setReason("");
      setExpires("");
    },
    onSettled: refresh,
  });
  const revoke = useMutation({
    mutationFn: (id: number) => api.revokePassthroughException(taskId, id),
    onError: (e) => toast.error(t("Update failed: {error}", { error: e.message })),
    onSettled: refresh,
  });
  const error = windows.error ?? exceptions.error;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <EyeOffIcon className="size-4 text-amber-500" /> {t("Unrecorded traffic")}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? <p className="text-red-500 text-xs">{error.message}</p> : null}
        {windows.data?.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t("No unrecorded traffic.")}</p>
        ) : (
          <div className="flex max-h-64 flex-col gap-1 overflow-y-auto">
            {windows.data?.map((w) => (
              <WindowRow key={w.id} w={w} />
            ))}
          </div>
        )}

        <div className="text-muted-foreground text-xs">{t("Recording exceptions")}</div>
        {exceptions.data?.map((e) => {
          const state = exceptionState(e);
          return (
            <div key={e.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2 py-1 text-xs">
              <Badge variant={state === "active" ? "secondary" : "outline"}>{EXCEPTION_STATES[state]}</Badge>
              <span className="break-all font-mono">{visibleText(e.host)}</span>
              <span className="wrap-anywhere min-w-0 flex-1">{visibleText(e.reason)}</span>
              <span className="text-muted-foreground">
                {visibleText(e.created_by)} · {formatShortDateTime(e.created_at)}
                {e.expires_at ? ` · ${t("Expires: {time}", { time: formatShortDateTime(e.expires_at) })}` : ""}
              </span>
              {state === "active" ? (
                <Button size="sm" variant="ghost" disabled={revoke.isPending} onClick={() => revoke.mutate(e.id)}>
                  {t("Revoke")}
                </Button>
              ) : null}
            </div>
          );
        })}

        <form
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            add.mutate();
          }}
        >
          <p className="font-medium text-amber-600 text-xs dark:text-amber-400">
            {t(
              "HTTPS traffic to this host will not be recorded and cannot prove a finding. It also does not apply to retests.",
            )}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 w-48 text-sm"
              aria-label={t("Host")}
              placeholder={t("Host")}
              value={host}
              onChange={(e) => setHost(e.target.value)}
            />
            <Input
              className="h-7 min-w-48 flex-1 text-sm"
              aria-label={t("Reason (required)")}
              placeholder={t("Reason (required)")}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <label htmlFor="passthrough-expiry" className="flex items-center gap-1 text-muted-foreground text-xs">
              {t("Expiry (optional)")}
              <Input
                id="passthrough-expiry"
                type="datetime-local"
                className="h-7 w-auto text-sm"
                value={expires}
                onChange={(e) => setExpires(e.target.value)}
              />
            </label>
            <Button
              size="sm"
              variant="outline"
              type="submit"
              disabled={add.isPending || !host.trim() || !reason.trim()}
            >
              <PlusIcon className="size-3.5" /> {t("Add exception")}
            </Button>
          </div>
          {add.error ? <p className="text-red-500 text-xs">{add.error.message}</p> : null}
        </form>
      </CardContent>
    </Card>
  );
}
