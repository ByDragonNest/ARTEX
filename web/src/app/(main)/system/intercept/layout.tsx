"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { TargetExemptionsCard } from "@/components/target-exemptions-card";

// The exemptions are listed under the interception page, not under its sub-pages.
export default function InterceptLayout({ children }: { children: ReactNode }) {
  const root = /\/system\/intercept\/?$/.test(usePathname());
  return (
    <>
      {children}
      {root && (
        <div className="px-6 pb-6">
          <TargetExemptionsCard />
        </div>
      )}
    </>
  );
}
