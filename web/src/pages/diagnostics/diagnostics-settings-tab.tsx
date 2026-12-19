import { useEffect, useState } from "react";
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

interface DiagnosticsSettingsTabProps {
  isAdmin: boolean;
}

export function DiagnosticsSettingsTab({
  isAdmin,
}: DiagnosticsSettingsTabProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [echoV4Text, setEchoV4Text] = useState("");
  const [echoV6Text, setEchoV6Text] = useState("");
  const [dnsText, setDnsText] = useState("");
  const [intervalMin, setIntervalMin] = useState("30");
  const [linkEnabled, setLinkEnabled] = useState(false);
  const [linkProxyURL, setLinkProxyURL] = useState("");
  const [linkWindowRounds, setLinkWindowRounds] = useState("6");
  const [linkNotify, setLinkNotify] = useState(true);

  const settingsQuery = useQuery({
    queryKey: ["netdiag", "settings"],
    queryFn: () => netdiagApi.getSettings(),
  });

  useEffect(() => {
    const st = settingsQuery.data?.settings;
    if (!st) return;
    setEchoV4Text(st.echo_sources_v4.join("\n"));
    setEchoV6Text(st.echo_sources_v6.join("\n"));
    setDnsText(st.dns_upstreams.join("\n"));
    setIntervalMin(String(st.interval_minutes));
    setLinkEnabled(Boolean(st.link?.enabled));
    setLinkProxyURL(st.link?.proxy_url ?? "");
    setLinkWindowRounds(String(st.link?.window_rounds ?? 6));
    setLinkNotify(st.link?.notify ?? true);
  }, [settingsQuery.data]);

  const saveSettingsMutation = useMutation({
    mutationFn: (body: NetdiagSettings) => netdiagApi.putSettings(body),
    onSuccess: () => {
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
    const interval = Number.parseInt(intervalMin, 10);
    const rounds = Number.parseInt(linkWindowRounds, 10);
    saveSettingsMutation.mutate({
      echo_sources_v4: splitLines(echoV4Text),
      echo_sources_v6: splitLines(echoV6Text),
      dns_upstreams: splitLines(dnsText),
      interval_minutes: Number.isFinite(interval) ? interval : 30,
      link: {
        enabled: linkEnabled,
        proxy_url: linkProxyURL.trim(),
        window_rounds: Number.isFinite(rounds) ? rounds : 6,
        notify: linkNotify,
      },
    });
  };

  const settingsWarnings = settingsQuery.data?.warnings ?? [];
  const hasDraftPlaintextHTTP =
    echoV4Text.toLowerCase().includes("http://") ||
    echoV6Text.toLowerCase().includes("http://");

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
              value={echoV4Text}
              disabled={!isAdmin}
              onChange={(e) => setEchoV4Text(e.target.value)}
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
              value={echoV6Text}
              disabled={!isAdmin}
              onChange={(e) => setEchoV6Text(e.target.value)}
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
              value={dnsText}
              disabled={!isAdmin}
              onChange={(e) => setDnsText(e.target.value)}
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
              value={intervalMin}
              disabled={!isAdmin}
              onChange={(e) => setIntervalMin(e.target.value)}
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
                value={linkProxyURL}
                disabled={!isAdmin}
                onChange={(e) => setLinkProxyURL(e.target.value)}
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
                value={linkWindowRounds}
                disabled={!isAdmin}
                onChange={(e) => setLinkWindowRounds(e.target.value)}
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
                checked={linkEnabled}
                disabled={!isAdmin}
                onCheckedChange={setLinkEnabled}
              />
              <Label htmlFor="diag-link-enabled" className="text-sm">
                {t("linkDiag.settings.enabled")}
              </Label>
            </div>
            <div className="flex items-center gap-2.5">
              <Switch
                id="diag-link-notify"
                checked={linkNotify}
                disabled={!isAdmin}
                onCheckedChange={setLinkNotify}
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
