"use client";

import { t } from "@/i18n";
import type { AssetInterceptKind } from "@/lib/types";

const PANEL_ONLY = new Set<AssetInterceptKind>(["exact_url", "fuzzy_url", "fuzzy_ip"]);

// These block rules never reach the sandbox network, so adding one does not cut a running command.
export function NetworkRuleNote({ action, kind }: { action: "block" | "allow"; kind: AssetInterceptKind }) {
  if (action !== "block" || !PANEL_ONLY.has(kind)) return null;
  return (
    <p className="w-full basis-full text-amber-600 text-xs dark:text-amber-400">
      {t("URL and fuzzy IP rules do not close the network of commands already running.")}
    </p>
  );
}
