import { useMemo } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { AlertTriangle, Info, Loader2 } from "lucide-react";
import { netdiagApi, type NetdiagSettings } from "@/lib/api/netdiag-api";
import { formatApiError } from "@/lib/format-api-error";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

export interface DiagnosticsSettingsDraft {
  echoV4Text: string;
  echoV6Text: string;
  dnsText: string;
  intervalMin: string;
  linkEnabled: boolean;
  linkProxyURL: string;
  linkWindowRounds: string;
  linkNotify: boolean;
}

interface DiagnosticsSettingsTabProps {
  isAdmin: boolean;
  draft: DiagnosticsSettingsDraft | null;
  onDraftChange: (next: DiagnosticsSettingsDraft | null) => void;
}

export function DiagnosticsSettingsTab({
  isAdmin,
  draft,
  onDraftChange,
}: DiagnosticsSettingsTabProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const settingsQuery = useQuery({
    queryKey: ["netdiag", "settings"],
    queryFn: () => netdiagApi.getSettings(),
  });

  const serverDraft = useMemo<DiagnosticsSettingsDraft>(() => {
    const st = settingsQuery.data?.settings;
    if (!st) {
      return {
        echoV4Text: "",
        echoV6Text: "",
        dnsText: "",
        intervalMin: "30",
        linkEnabled: false,
        linkProxyURL: "",
        linkWindowRounds: "6",
        linkNotify: true,
      };
    }
    return {
      echoV4Text: st.echo_sources_v4.join("\n"),
      echoV6Text: st.echo_sources_v6.join("\n"),
      dnsText: st.dns_upstreams.join("\n"),
      intervalMin: String(st.interval_minutes),
      linkEnabled: Boolean(st.link?.enabled),
      linkProxyURL: st.link?.proxy_url ?? "",
      linkWindowRounds: String(st.link?.window_rounds ?? 6),
      linkNotify: st.link?.notify ?? true,
    };
  }, [settingsQuery.data]);

  const current = draft ?? serverDraft;
  const updateDraft = (patch: Partial<DiagnosticsSettingsDraft>) => {
    onDraftChange({ ...current, ...patch });
  };

  const saveSettingsMutation = useMutation({
    mutationFn: (body: NetdiagSettings) => netdiagApi.putSettings(body),
    onSuccess: () => {
      onDraftChange(null);
      toast.success(t("diagnostics.settings.savedToast"));
      void queryClient.invalidateQueries({ queryKey: ["netdiag", "settings"] });
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const handleSaveSettings = () => {
    const splitLines = (text: string) =>
      text
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
    const interval = Number.parseInt(current.intervalMin, 10);
    const rounds = Number.parseInt(current.linkWindowRounds, 10);
    saveSettingsMutation.mutate({
      echo_sources_v4: splitLines(current.echoV4Text),
      echo_sources_v6: splitLines(current.echoV6Text),
      dns_upstreams: splitLines(current.dnsText),
      interval_minutes: Number.isFinite(interval) ? interval : 30,
      link: {
        enabled: current.linkEnabled,
        proxy_url: current.linkProxyURL.trim(),
        window_rounds: Number.isFinite(rounds) ? rounds : 6,
        notify: current.linkNotify,
      },
    });
  };

  const settingsWarnings = settingsQuery.data?.warnings ?? [];
  const hasDraftPlaintextHTTP =
    current.echoV4Text.toLowerCase().includes("http://") ||
    current.echoV6Text.toLowerCase().includes("http://");

  const alertMsgs: string[] = [];
  const hasPlaintext =
    hasDraftPlaintextHTTP ||
    settingsWarnings.some((w) => w.endsWith("_uses_plaintext_http"));
  const hasEchoSanitized = settingsWarnings.some(
    (w) => w.endsWith("_invalid_stripped") || w.endsWith("_defaults_filled"),
  );
  const hasOtherFallback = settingsWarnings.some(
    (w) =>
      !w.endsWith("_uses_plaintext_http") &&
      !w.endsWith("_invalid_stripped") &&
      !w.endsWith("_defaults_filled"),
  );
  if (hasPlaintext) {
    alertMsgs.push(t("diagnostics.settings.plaintextWarning"));
  }
  if (hasEchoSanitized) {
    alertMsgs.push(t("diagnostics.settings.echoSourcesSanitizedWarning"));
  }
  if (hasOtherFallback) {
    alertMsgs.push(t("diagnostics.settings.fallbackWarning"));
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("diagnostics.settings.title")}</CardTitle>
        <CardDescription>
          {t("diagnostics.settings.description")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {/* Required privacy notice about third-party echo services */}
        <div
          role="note"
          className="rounded-xl border border-primary/30 bg-primary/5 p-4 flex items-start gap-3"
        >
          <Info className="w-5 h-5 text-primary shrink-0 mt-0.5" />
          <div className="space-y-1 text-sm">
            <div className="font-semibold">
              {t("diagnostics.settings.privacyNoticeTitle")}
            </div>
            <p className="text-muted-foreground leading-relaxed">
              {t("diagnostics.settings.privacyNoticeBody")}
            </p>
          </div>
        </div>

        {alertMsgs.length > 0 && (
          <div
            role="alert"
            className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 flex items-start gap-3 text-sm text-amber-700 dark:text-amber-300"
          >
            <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
            <div className="space-y-1">
              {alertMsgs.map((msg) => (
                <div key={msg}>{msg}</div>
              ))}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="diag-echo-v4">
              {t("diagnostics.settings.echoV4Label")}
            </Label>
            <textarea
              id="diag-echo-v4"
              rows={5}
              value={current.echoV4Text}
              disabled={!isAdmin}
              onChange={(e) => updateDraft({ echoV4Text: e.target.value })}
              className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="diag-echo-v6">
              {t("diagnostics.settings.echoV6Label")}
            </Label>
            <textarea
              id="diag-echo-v6"
              rows={5}
              value={current.echoV6Text}
              disabled={!isAdmin}
              onChange={(e) => updateDraft({ echoV6Text: e.target.value })}
              className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="diag-dns-upstreams">
              {t("diagnostics.settings.dnsLabel")}
            </Label>
            <textarea
              id="diag-dns-upstreams"
              rows={4}
              value={current.dnsText}
              disabled={!isAdmin}
              onChange={(e) => updateDraft({ dnsText: e.target.value })}
              className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="diag-interval">
              {t("diagnostics.settings.intervalLabel")}
            </Label>
            <Input
              id="diag-interval"
              type="number"
              min={10}
              max={1440}
              value={current.intervalMin}
              disabled={!isAdmin}
              onChange={(e) => updateDraft({ intervalMin: e.target.value })}
            />
          </div>
        </div>

        {/* 链路诊断设置 */}
        <div className="rounded-lg border border-border/70 p-4 space-y-4">
          <div>
            <h3 className="text-sm font-semibold">
              {t("linkDiag.settings.title")}
            </h3>
            <p className="text-xs text-muted-foreground mt-0.5">
              {t("linkDiag.settings.desc")}
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label htmlFor="diag-link-proxy-url">
                {t("linkDiag.settings.proxyUrl")}
              </Label>
              <Input
                id="diag-link-proxy-url"
                type="text"
                placeholder="http://127.0.0.1:7890"
                value={current.linkProxyURL}
                disabled={!isAdmin}
                onChange={(e) => updateDraft({ linkProxyURL: e.target.value })}
                className="font-mono text-xs"
              />
              <p className="text-xs text-muted-foreground">
                {isAdmin
                  ? t("linkDiag.settings.proxyUrlHint")
                  : t("linkDiag.settings.proxyUrlHidden")}
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="diag-link-window-rounds">
                {t("linkDiag.settings.windowRounds")}
              </Label>
              <Input
                id="diag-link-window-rounds"
                type="number"
                min={3}
                max={20}
                value={current.linkWindowRounds}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateDraft({ linkWindowRounds: e.target.value })
                }
              />
              <p className="text-xs text-muted-foreground">
                {t("linkDiag.settings.windowRoundsHint")}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-6">
            <div className="flex items-center gap-2.5">
              <Switch
                id="diag-link-enabled"
                checked={current.linkEnabled}
                disabled={!isAdmin}
                onCheckedChange={(checked) =>
                  updateDraft({ linkEnabled: checked })
                }
              />
              <Label htmlFor="diag-link-enabled" className="text-sm">
                {t("linkDiag.settings.enabled")}
              </Label>
            </div>
            <div className="flex items-center gap-2.5">
              <Switch
                id="diag-link-notify"
                checked={current.linkNotify}
                disabled={!isAdmin}
                onCheckedChange={(checked) =>
                  updateDraft({ linkNotify: checked })
                }
              />
              <Label htmlFor="diag-link-notify" className="text-sm">
                {t("linkDiag.settings.notify")}
              </Label>
            </div>
          </div>
        </div>

        {isAdmin ? (
          <div className="flex justify-end">
            <Button
              onClick={handleSaveSettings}
              disabled={saveSettingsMutation.isPending}
            >
              {saveSettingsMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>
                {saveSettingsMutation.isPending
                  ? t("diagnostics.settings.saving")
                  : t("diagnostics.settings.save")}
              </span>
            </Button>
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            {t("diagnostics.settings.adminOnly")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
