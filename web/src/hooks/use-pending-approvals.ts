import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { POLL } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { READ_OK, type ReadStatus, readFailed } from "@/lib/read-status";

function usePendingQuery() {
  return useQuery({
    queryKey: queryKeys.pendingApprovals(),
    queryFn: api.pendingSnapshot,
    refetchInterval: 5000,
    ...POLL,
  });
}

// The pending approvals, read once for the menu badge and the stalled-queue
// banner. The list carries every tool input, so it is not fetched twice.
export function usePendingApprovals() {
  return usePendingQuery().data;
}

// The same read with its status, for the places that would otherwise show
// "nothing pending" without a current answer.
export function usePendingApprovalsRead() {
  const { data, error, dataUpdatedAt } = usePendingQuery();
  let read: ReadStatus | undefined;
  if (error) read = readFailed(error, dataUpdatedAt || null);
  else if (data) read = READ_OK;
  return { pending: data?.pending ?? [], read };
}
