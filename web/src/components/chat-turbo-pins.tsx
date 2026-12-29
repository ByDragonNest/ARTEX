"use client";

import { useCallback, useEffect, useState } from "react";

import { ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { remainingSummary } from "@/lib/target-access";
import { visibleText } from "@/lib/visible-text";

// The pins an earlier Turbo created in this chat. They stay active, and with the
// sandbox off they still open, until an operator revokes them.
export function ChatTurboPins({ conversationId }: { conversationId: string }) {
  const [pins, setPins] = useState<Awaited<ReturnType<typeof api.conversationTargetPins>>>([]);
  const load = useCallback(
    () =>
      api
        .conversationTargetPins(conversationId)
        .then((all) => setPins(all.filter((p) => p.status === "active" && p.decided_by === "turbo")))
        // A failed read keeps the last list.
        .catch(() => undefined),
    [conversationId],
  );

  useEffect(() => {
    setPins([]);
    void load();
    return setVisibleInterval(load, 15_000);
  }, [load]);

  if (pins.length === 0) return null;

  const revoke = async (pinId: number) => {
    try {
      const { remaining } = await api.revokeConversationTargetPin(conversationId, pinId);
      toast.info(remainingSummary(remaining), { duration: 15_000 });
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
    await load();
  };

  return (
    <div
      role="alert"
      className="flex max-h-24 shrink-0 flex-wrap items-center gap-2 overflow-y-auto border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-amber-900 text-xs dark:text-amber-200"
    >
      <ShieldAlertIcon className="size-3.5 shrink-0" />
      <span className="font-semibold">{t("Network opened by Turbo")}</span>
      {pins.map((pin) => (
        <span key={pin.id} className="inline-flex items-center gap-1 break-all font-mono">
          {visibleText(pin.host)}
          {pin.port ? `:${pin.port}` : ""} ({pin.pinned_ips.join(", ")})
          <Button size="xs" variant="outline" onClick={() => void revoke(pin.id)}>
            {t("Revoke")}
          </Button>
        </span>
      ))}
    </div>
  );
}
