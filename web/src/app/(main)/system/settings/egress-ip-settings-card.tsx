"use client";

import { useState } from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

// The IP echo service (setting proxy_check_url). Empty by default: ARTEX never
// picks one, and saving contacts nothing.
export function EgressIPSettingsCard() {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings });
  const [draft, setDraft] = useState<string | null>(null); // null = not edited
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const saved = query.data?.proxy_check_url ?? "";

  const save = async (value: string) => {
    setBusy(true);
    setError("");
    try {
      await api.setSettings({ proxy_check_url: value });
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings() });
      setDraft(null);
      toast.success(t("Saved"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("IP check service")}</CardTitle>
        <CardDescription>
          {t(
            'An HTTP(S) address that answers with the caller\'s IP address and nothing else. It is used by the proxy tests and by "Measure exit IP", only when you run them. Empty: no address is measured.',
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {query.isError && <ReadErrorNotice error={query.error} onRetry={() => void query.refetch()} />}
        <Label htmlFor="egress-ip-service">{t("Service address")}</Label>
        <Input
          id="egress-ip-service"
          value={draft ?? saved}
          disabled={busy || !query.data}
          autoComplete="off"
          spellCheck={false}
          // The saved value is shown masked: typing replaces it whole.
          onFocus={(e) => e.target.select()}
          onChange={(e) => setDraft(e.target.value)}
        />
        {error && (
          <p role="alert" className="text-destructive break-words text-sm">
            {error}
          </p>
        )}
        <div className="flex gap-2">
          <Button
            size="sm"
            onClick={() => void save((draft ?? saved).trim())}
            disabled={busy || draft === null || draft === saved}
          >
            {t("Save")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void save("")} disabled={busy || !saved}>
            {t("Clear")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
