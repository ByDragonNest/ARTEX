"use client";

import { useQuery } from "@tanstack/react-query";

import { EgressStatus } from "@/components/egress-status";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { closedByLabel, mayStillBeOpen, networkNeedsNotice, policyStatusLabel } from "@/lib/egress";
import { queryKeys } from "@/lib/query/keys";
import { visibleText } from "@/lib/visible-text";

// TaskNetworkNotice says on a task how its traffic leaves, unless it simply goes out directly.
export function TaskNetworkNotice({ taskId }: { taskId: string }) {
  const { data } = useQuery({
    queryKey: queryKeys.taskNetwork(taskId),
    queryFn: () => api.task(taskId),
    refetchInterval: 15000,
  });
  const state = data?.egress_state;
  const policy = data?.egress_policy;
  if (!networkNeedsNotice(state, policy)) return null;
  const closedBy = policy?.closed_by;
  return (
    <div
      role="status"
      className="flex max-h-32 shrink-0 flex-col gap-1 overflow-y-auto border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-xs"
    >
      {state ? <EgressStatus state={state} /> : null}
      {closedBy ? (
        <p className="break-words font-semibold text-red-500">{closedByLabel(visibleText(closedBy))}</p>
      ) : null}
      {policy && (mayStillBeOpen(policy) || policy.status === "stopped") ? (
        <p className="break-words font-semibold text-red-500">
          {policyStatusLabel(policy.status)}
          {mayStillBeOpen(policy) ? ` · ${t("The host may still be reachable.")}` : ""}
          {policy.detail ? ` · ${visibleText(policy.detail)}` : ""}
        </p>
      ) : null}
    </div>
  );
}
