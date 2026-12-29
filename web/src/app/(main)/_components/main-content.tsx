"use client";

import { type ReactNode, useEffect, useReducer, useState } from "react";

import { usePathname } from "next/navigation";

import { X } from "lucide-react";

import { IsolationBanner } from "@/components/isolation-banner";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";

import { SearchDialog } from "./sidebar/search-dialog";
import { StalledTriggerBanner } from "./stalled-trigger-banner";
import { TargetGatePostureBanner } from "./target-gate-posture-banner";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const RELEASES_URL = "https://github.com/BaaRai/ARTEX/releases";
const UPDATE_DISMISSED_KEY = "artex-update-dismissed";

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  // Only set when the backend has the opt-in update check on (ARTEX_UPDATE_CHECK) and found a newer release.
  const [latest, setLatest] = useState("");
  // Set when the server started with agent isolation degraded (server/isolation.go): the self-test failure.
  const [degraded, setDegraded] = useState<string | null>(null);
  // Set when the health read failed: the isolation state is then unknown, not fine.
  const [healthUnread, setHealthUnread] = useState(false);
  const [healthAttempt, retryHealth] = useReducer((n: number) => n + 1, 0);
  // Set when the startup permission migration skipped hard-linked files (server/execpriv_unix.go).
  const [skippedLinks, setSkippedLinks] = useState<{ count: number; dirs: string[] } | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: a retry reads the health again.
  useEffect(() => {
    api
      .health()
      .then((h) => {
        setHealthUnread(false);
        const l = h.latest_version ?? "";
        setLatest(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
        setDegraded(h.isolation?.mode === "degraded" ? (h.isolation.reason ?? "") : null);
        setSkippedLinks(h.skipped_hard_links ?? null);
      })
      .catch(() => setHealthUnread(true));
  }, [healthAttempt]);

  const isolationBanner = <IsolationBanner degraded={degraded} unread={healthUnread} onRetry={retryHealth} />;

  // Not dismissible either: the report is from the last start.
  const hardLinkBanner = skippedLinks ? (
    <div
      role="alert"
      className="shrink-0 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1 text-center text-amber-900 text-xs dark:text-amber-200"
    >
      {t(
        "Files with another hard link were not shared with agents at startup ({count}). Remove the extra link, then restart ARTEX; the server log lists the files. Directories: {dirs}",
        { count: skippedLinks.count, dirs: skippedLinks.dirs.join(", ") },
      )}
    </div>
  ) : null;

  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-4 py-1 text-xs">
      <a href={RELEASES_URL} target="_blank" rel="noreferrer" className="underline-offset-2 hover:underline">
        {t("ARTEX {version} is available. See the release notes.", { version: latest })}
      </a>
      <button
        type="button"
        aria-label={t("Dismiss update notice")}
        className="text-muted-foreground hover:text-foreground"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {isolationBanner}
        {hardLinkBanner}
        <TargetGatePostureBanner />
        <StalledTriggerBanner />
        {updateBanner}
        {children}
      </>
    );
  }

  return (
    <>
      {isolationBanner}
      {hardLinkBanner}
      <TargetGatePostureBanner />
      <StalledTriggerBanner />
      {updateBanner}
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
