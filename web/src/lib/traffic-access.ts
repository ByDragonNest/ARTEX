import { t } from "@/i18n";
import { visibleText } from "@/lib/visible-text";

// The agent whose chats read only their task's traffic (db.FindingRetestAgentKey).
export const RETEST_AGENT_KEY = "retester";

// Whose a recorded exchange is: a task id, "retest-<conversation>", or nothing.
export function exchangeOwnerLabel(
  taskId: string | undefined,
  tasks: { id: string; name?: string; description: string }[],
): string {
  if (!taskId) return t("Unassigned");
  if (taskId.startsWith("retest-")) return t("Retest traffic");
  const task = tasks.find((item) => item.id === taskId);
  return visibleText(task?.name?.trim() || task?.description?.trim() || `#${taskId}`);
}

// The recorded hosts whose name contains text, letter case apart. The match is
// literal: "_" and "%" are ordinary characters, not wildcards.
export function hostsContaining(hosts: { host: string }[], text: string): string[] {
  const wanted = text.trim().toLowerCase();
  if (!wanted) return [];
  return hosts.map((h) => h.host).filter((host) => host.toLowerCase().includes(wanted));
}
