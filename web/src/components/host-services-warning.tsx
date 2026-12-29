"use client";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { t } from "@/i18n";
import { namesDockerHost } from "@/lib/egress";

// A strong warning, not a block, wherever the Docker Desktop host is about to be approved.
export function HostServicesWarning({ value }: { value: unknown }) {
  if (!namesDockerHost(value)) return null;
  return (
    <Alert variant="destructive" className="w-full basis-full">
      <AlertDescription className="break-words">
        {t(
          "This address is this PC (host.docker.internal, 192.168.65.254): on Docker Desktop, approving it opens the services running on it, the ARTEX panel included.",
        )}
      </AlertDescription>
    </Alert>
  );
}
