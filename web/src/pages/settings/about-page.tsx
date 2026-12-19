import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Info,
  Loader2,
  Package,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { systemApi, type UpdateStatus } from "@/lib/api/system-api";
import { copyToClipboard } from "@/lib/clipboard";
import { formatApiError } from "@/lib/format-api-error";
import { formatTimestamp as formatSharedTimestamp } from "@/lib/utils";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

function formatAboutTimestamp(ts: string | undefined, locale: string): string {
  return formatSharedTimestamp(ts, locale, {
    emptyFallback: "—",
    unknownValues: ["unknown"],
  });
}

function buildUpgradeCommand(status: UpdateStatus): {
  command: string;
  imageRef?: string;
} {
  const targetVer = status.latest_version || "<version>";
  const imageRef = `ghcr.io/derrors/ohmynet:${targetVer}`;
  if (status.deployment === "systemd") {
    return { command: "sudo ohmynet update apply" };
  }
  if (status.deployment === "container") {
    return {
      imageRef,
      command: `OHMYNET_VERSION=${targetVer} docker compose pull && OHMYNET_VERSION=${targetVer} docker compose up -d`,
    };
  }
  return {
    imageRef,
    command: `sudo ohmynet update apply   # systemd\n# Docker: ${imageRef}`,
  };
}

export function AboutPage() {
  const { t, i18n } = useTranslation();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const [copied, setCopied] = useState(false);

  const { data, isLoading, error } = useQuery({
    queryKey: ["system-update-status"],
    queryFn: () => systemApi.getUpdateStatus(),
    staleTime: 30_000,
  });

  const handleCopy = async (text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <Loader2 className="w-5 h-5 animate-spin text-primary" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <Card>
        <CardContent className="py-8 flex items-center gap-3 text-destructive">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span className="text-sm" data-testid="about-load-error">
            {error
              ? formatApiError(t, error, {
                  fallbackMessage: t("settings.about.loadError"),
                })
              : t("settings.about.loadError")}
          </span>
        </CardContent>
      </Card>
    );
  }

  const deploymentLabel = t(`settings.about.deploymentMode.${data.deployment}`, {
    defaultValue: data.deployment,
  });
  const policyLabel = t(`settings.about.policyValue.${data.update_policy}`, {
    defaultValue: data.update_policy || "check",
  });
  const upgradeInfo = buildUpgradeCommand(data);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Version & Deployment Card */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Package className="w-5 h-5 text-primary" />
              {t("settings.about.versionTitle")}
            </CardTitle>
            <CardDescription>{t("settings.about.versionDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.currentVersion")}
              </span>
              <span className="font-mono font-semibold" data-testid="about-current-version">
                {data.current_version}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.commit")}
              </span>
              <span className="font-mono text-xs" data-testid="about-commit">
                {data.commit}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.buildTime")}
              </span>
              <span className="font-mono text-xs" data-testid="about-build-time">
                {formatAboutTimestamp(data.build_time, locale)}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.deployment")}
              </span>
              <Badge variant="secondary" data-testid="about-deployment">
                {deploymentLabel}
              </Badge>
            </div>
            {data.deployment === "systemd" && (
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">
                  {t("settings.about.updatePolicy")}
                </span>
                <span className="font-mono text-xs" data-testid="about-policy">
                  {policyLabel}
                </span>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Update Status Card (Read-only) */}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2">
                <Info className="w-5 h-5 text-primary" />
                {t("settings.about.updateTitle")}
              </CardTitle>
              {data.update_available && data.latest_version ? (
                <Badge
                  className="bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30"
                  data-testid="about-update-badge"
                >
                  {t("settings.about.statusBadge.available", {
                    version: data.latest_version,
                  })}
                </Badge>
              ) : data.checked_at ? (
                <Badge
                  variant="secondary"
                  className="gap-1"
                  data-testid="about-update-badge"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
                  {t("settings.about.statusBadge.upToDate")}
                </Badge>
              ) : (
                <Badge variant="outline" data-testid="about-update-badge">
                  {t("settings.about.statusBadge.unchecked")}
                </Badge>
              )}
            </div>
            <CardDescription>{t("settings.about.updateDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.latestVersion")}
              </span>
              <span className="font-mono font-medium" data-testid="about-latest-version">
                {data.latest_version || "—"}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground">
                {t("settings.about.checkedAt")}
              </span>
              <span className="font-mono text-xs" data-testid="about-checked-at">
                {data.checked_at
                  ? formatAboutTimestamp(data.checked_at, locale)
                  : t("settings.about.neverChecked")}
              </span>
            </div>
            {data.note && (
              <div
                className="rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground"
                data-testid="about-note"
              >
                {data.note}
              </div>
            )}
            {data.check_error && (
              <div
                className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
                data-testid="about-check-error"
              >
                {data.check_error}
              </div>
            )}
            <p className="text-xs text-muted-foreground pt-1">
              {t("settings.about.readOnlyNotice")}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Upgrade Command Card (shown when a newer signed version is available) */}
      {data.update_available && data.latest_version && (
        <Card data-testid="about-upgrade-card">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Terminal className="w-4 h-4 text-primary" />
              {t("settings.about.upgradeCommandTitle")}
            </CardTitle>
            <CardDescription>
              {data.deployment === "systemd"
                ? t("settings.about.upgradeSystemdHint")
                : data.deployment === "container"
                  ? t("settings.about.upgradeContainerHint", {
                      image: upgradeInfo.imageRef,
                    })
                  : t("settings.about.upgradeUnknownHint")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-start justify-between gap-3 rounded-lg bg-muted p-3 font-mono text-xs">
              <pre
                className="overflow-x-auto whitespace-pre-wrap break-all flex-1"
                data-testid="about-upgrade-command"
              >
                {upgradeInfo.command}
              </pre>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => handleCopy(upgradeInfo.command)}
                className="shrink-0 gap-1.5"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5" />
                    {t("settings.about.copied")}
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    {t("settings.about.copyCommand")}
                  </>
                )}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Last Apply Record Card */}
      {data.last_apply_at && (
        <Card data-testid="about-last-apply-card">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              {data.last_apply_result === "ok" ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-500" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-amber-500" />
              )}
              {t("settings.about.lastApplyTitle")}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5 text-sm">
            <div className="flex items-center justify-between border-b border-border/50 pb-2">
              <span className="text-muted-foreground">
                {t("settings.about.lastApplyTime")}
              </span>
              <span className="font-mono text-xs">
                {formatAboutTimestamp(data.last_apply_at, locale)}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2">
              <span className="text-muted-foreground">
                {t("settings.about.lastApplyTransition")}
              </span>
              <span className="font-mono text-xs" data-testid="about-last-apply-transition">
                {data.last_apply_from || "—"} → {data.last_apply_to || "—"}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-border/50 pb-2">
              <span className="text-muted-foreground">
                {t("settings.about.lastApplyResult")}
              </span>
              <Badge
                variant={
                  data.last_apply_result === "ok" ? "secondary" : "destructive"
                }
                data-testid="about-last-apply-result"
              >
                {t(`settings.about.applyResult.${data.last_apply_result}`, {
                  defaultValue: data.last_apply_result || "—",
                })}
              </Badge>
            </div>
            {data.last_snapshot_id && (
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">
                  {t("settings.about.lastSnapshot")}
                </span>
                <span className="font-mono text-xs">{data.last_snapshot_id}</span>
              </div>
            )}
            {data.last_apply_error && (
              <div
                className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
                data-testid="about-last-apply-error"
              >
                {data.last_apply_error}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
