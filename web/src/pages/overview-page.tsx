import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  CheckCircle2,
  Globe,
  HeartPulse,
  Laptop,
  Route,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { getSystemDNSStatus, netdiagApi } from "@/lib/api/netdiag-api";
import { systemApi } from "@/lib/api/system-api";
import { useAuth } from "@/lib/auth";
import { exposureApi } from "@/lib/api/exposure-api";
import { healthQueryOptions } from "@/lib/queries/health-queries";
import { acmeApi } from "@/lib/api/acme-api";
import {
  getSavedTrafficInstanceId,
  mihomoInstancesQueryOptions,
  selectDefaultMihomoInstance,
} from "@/lib/queries/mihomo-queries";
import { trafficApi } from "@/lib/api/traffic-api";
import { tunnelServersQueryOptions } from "@/lib/queries/tunnel-queries";
import { useManagedDevices } from "@/lib/hooks/use-devices";
import { useRollingTimeRange } from "@/lib/hooks/use-stable-time-range";
import { getSummaryQueryKey } from "@/lib/queries/stats-query-keys";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import {
  formatBytes,
  formatNumber,
  formatTimestamp,
  parseApiTimestamp,
} from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

// 15 分钟内观测到活动或路由器适配器上报在线的设备视为在线
const DEVICE_ONLINE_WINDOW_MS = 15 * 60 * 1000;

function isDeviceOnline(device: DeviceDTO, nowMs: number): boolean {
  if (device.adapter_status?.state === "ok") return true;
  if (!device.last_seen) return false;
  const ts = parseApiTimestamp(device.last_seen).getTime();
  return !Number.isNaN(ts) && nowMs - ts <= DEVICE_ONLINE_WINDOW_MS;
}

export function OverviewPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";
  const canQueryAuth = Boolean(user);

  const healthQuery = useQuery(healthQueryOptions({ retry: 1 }));

  const updateStatusQuery = useQuery({
    queryKey: ["system-update-status"],
    queryFn: () => systemApi.getUpdateStatus(),
    enabled: canQueryAuth,
    staleTime: 60_000,
    retry: false,
  });

  const exposuresQuery = useQuery({
    queryKey: ["exposure", "list"],
    queryFn: () => exposureApi.listExposures(),
    enabled: canQueryAuth,
    staleTime: 30_000,
    retry: false,
  });

  const tunnelsQuery = useQuery(
    tunnelServersQueryOptions({
      enabled: canQueryAuth,
      staleTime: 30_000,
      retry: false,
    }),
  );

  const certsQuery = useQuery({
    queryKey: ["acme", "certificates"],
    queryFn: () => acmeApi.listCertificates(),
    enabled: canQueryAuth,
    staleTime: 30_000,
    retry: false,
  });

  const devicesQuery = useManagedDevices({
    enabled: canQueryAuth,
    retry: false,
  });

  const instancesQuery = useQuery(
    mihomoInstancesQueryOptions({
      enabled: canQueryAuth,
      staleTime: 30_000,
    }),
  );

  const instances = useMemo(
    () => instancesQuery.data?.items ?? [],
    [instancesQuery.data?.items],
  );

  const savedInstanceId = useMemo(() => getSavedTrafficInstanceId(), []);
  const primaryInstance = useMemo(
    () => selectDefaultMihomoInstance(instances, savedInstanceId) ?? null,
    [instances, savedInstanceId],
  );

  const { stableRange: stableSummaryRange } = useRollingTimeRange({
    initialPreset: "24h",
    autoRefresh: canQueryAuth,
  });

  const trafficSummaryQuery = useQuery({
    queryKey: getSummaryQueryKey(primaryInstance?.id, stableSummaryRange),
    queryFn: () =>
      trafficApi.getSummary(primaryInstance!.id, stableSummaryRange),
    enabled:
      canQueryAuth &&
      Boolean(primaryInstance?.id) &&
      Boolean(stableSummaryRange),
    staleTime: 30_000,
    retry: false,
  });

  const netdiagQuery = useQuery({
    queryKey: ["netdiag", "latest"],
    queryFn: () => netdiagApi.latest(),
    enabled: canQueryAuth,
    retry: 1,
  });

  const info = healthQuery.data?.data;
  const updateStatus = updateStatusQuery.data;
  const isHealthy = healthQuery.isSuccess;
  const versionText = updateStatus?.current_version || info?.version || "-";
  const commitText = updateStatus?.commit || info?.commit || "";
  const deploymentMode = updateStatus?.deployment ?? "unknown";

  // Reachability summary metrics
  const exposures = useMemo(
    () => exposuresQuery.data?.items ?? [],
    [exposuresQuery.data?.items],
  );
  const activeExposures = exposures.filter((e) => e.status === "active").length;
  const degradedExposures = exposures.filter(
    (e) => e.status === "degraded" || e.status === "error",
  ).length;

  const tunnels = useMemo(
    () => tunnelsQuery.data?.items ?? [],
    [tunnelsQuery.data?.items],
  );
  const runningTunnels = tunnels.filter((s) => s.status === "running").length;

  const certs = useMemo(
    () => certsQuery.data?.items ?? [],
    [certsQuery.data?.items],
  );
  const validCerts = certs.filter((c) => c.status === "valid").length;
  const issueCerts = certs.filter(
    (c) => c.status === "failed" || c.status === "expired",
  ).length;
  const reachabilityAllFailed =
    exposuresQuery.isError && tunnelsQuery.isError && certsQuery.isError;
  const reachabilityEmpty =
    !exposuresQuery.isLoading &&
    !tunnelsQuery.isLoading &&
    !certsQuery.isLoading &&
    !reachabilityAllFailed &&
    exposures.length === 0 &&
    tunnels.length === 0 &&
    certs.length === 0;

  // Devices summary metrics
  const devices = useMemo(
    () => devicesQuery.data?.items ?? [],
    [devicesQuery.data?.items],
  );
  const confirmedDevices = useMemo(
    () => devices.filter((d) => d.confirmed !== false),
    [devices],
  );
  const pendingDevices = devices.length - confirmedDevices.length;
  const onlineDevices = useMemo(() => {
    const nowMs = Date.now();
    return confirmedDevices.filter((d) => isDeviceOnline(d, nowMs)).length;
  }, [confirmedDevices]);
  const unmatchedTrafficIPs = devicesQuery.data?.unmatched_traffic_ips?.length ?? 0;

  // Traffic & Proxy summary metrics
  const enabledInstances = instances.filter((i) => i.enabled).length;
  const summary24h = trafficSummaryQuery.data;

  // Network Environment summary
  const latestReport = netdiagQuery.data?.report ?? null;
  const profile = latestReport?.profile ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            {t("overview.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("overview.description")}
          </p>
        </div>
        {user && !isAdmin && (
          <Badge variant="secondary" className="self-start sm:self-auto">
            {t("overview.viewerBadge")}
          </Badge>
        )}
      </div>

      {/* Top 4 Operational Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* 1. System Health & Version */}
        <Card className="py-5 gap-3 flex flex-col justify-between hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.controlPlaneStatus")}
            </CardDescription>
            {isHealthy ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-500" />
            ) : healthQuery.isPending ? (
              <HeartPulse className="w-4 h-4 text-muted-foreground" />
            ) : (
              <XCircle className="w-4 h-4 text-rose-500" />
            )}
          </CardHeader>
          <CardContent className="space-y-3 flex-1 flex flex-col justify-between">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xl font-bold tracking-tight">
                  {healthQuery.isPending
                    ? t("app.loading")
                    : isHealthy
                      ? t("overview.healthy")
                      : t("overview.unavailable")}
                </span>
                {updateStatus?.update_available && updateStatus.latest_version && (
                  <Badge
                    className="bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40 gap-1 text-[11px]"
                    data-testid="overview-update-badge"
                  >
                    <ArrowUpCircle className="w-3 h-3" />
                    {t("overview.updateAvailable", {
                      version: updateStatus.latest_version,
                    })}
                  </Badge>
                )}
              </div>
              <div className="flex items-center gap-2 text-xs text-muted-foreground flex-wrap">
                <span className="font-mono font-medium text-foreground">
                  {versionText}
                </span>
                {commitText && (
                  <span className="font-mono text-[11px] opacity-80">
                    ({commitText.slice(0, 8)})
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                {updateStatus && (
                  <Badge variant="outline" className="text-[11px]">
                    {t(`overview.deployment.${deploymentMode}`, {
                      defaultValue: deploymentMode,
                    })}
                  </Badge>
                )}
                {updateStatus && !updateStatus.update_available && !updateStatus.check_error && (
                  <Badge
                    variant="secondary"
                    className="text-[11px] bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  >
                    {t("overview.upToDate")}
                  </Badge>
                )}
              </div>
            </div>
            <div className="pt-2 border-t border-border/50">
              <Link
                to="/settings/about"
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                {t("overview.viewAbout")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </CardContent>
        </Card>

        {/* 2. Reachability Card */}
        <Card className="py-5 gap-3 flex flex-col justify-between hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.reachabilityCard.title")}
            </CardDescription>
            <Globe className="w-4 h-4 text-primary" />
          </CardHeader>
          <CardContent className="space-y-3 flex-1 flex flex-col justify-between">
            {reachabilityAllFailed ? (
              <p className="text-xs text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : reachabilityEmpty ? (
              <p className="text-xs text-muted-foreground">
                {t("overview.reachabilityCard.empty")}
              </p>
            ) : (
              <div className="space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">
                    {t("overview.reachabilityCard.exposures")}
                  </span>
                  <div className="flex items-center gap-1.5 font-mono tabular-nums">
                    <span className="font-semibold text-foreground">
                      {exposuresQuery.isError
                        ? "-"
                        : t("overview.reachabilityCard.exposuresActive", {
                            active: activeExposures,
                            total: exposures.length,
                          })}
                    </span>
                    {degradedExposures > 0 && (
                      <Badge variant="destructive" className="text-[10px] px-1.5 py-0">
                        {t("overview.reachabilityCard.exposuresDegraded", {
                          count: degradedExposures,
                        })}
                      </Badge>
                    )}
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">
                    {t("overview.reachabilityCard.tunnels")}
                  </span>
                  <span className="font-mono tabular-nums font-medium text-foreground">
                    {tunnelsQuery.isError
                      ? "-"
                      : t("overview.reachabilityCard.tunnelsRunning", {
                          running: runningTunnels,
                          total: tunnels.length,
                        })}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">
                    {t("overview.reachabilityCard.certificates")}
                  </span>
                  <div className="flex items-center gap-1.5 font-mono tabular-nums">
                    <span className="font-medium text-foreground">
                      {certsQuery.isError
                        ? "-"
                        : t("overview.reachabilityCard.certificatesValid", {
                            valid: validCerts,
                            total: certs.length,
                          })}
                    </span>
                    {issueCerts > 0 && (
                      <Badge
                        variant="outline"
                        className="text-[10px] px-1.5 py-0 border-amber-500/50 text-amber-700 dark:text-amber-300"
                      >
                        {t("overview.reachabilityCard.certificatesIssue", {
                          count: issueCerts,
                        })}
                      </Badge>
                    )}
                  </div>
                </div>
              </div>
            )}
            <div className="pt-2 border-t border-border/50 flex items-center gap-3">
              <Link
                to="/reachability/exposures"
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                {t("overview.reachabilityCard.openExposures")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                to="/reachability/frp"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                {t("overview.reachabilityCard.openFrp")}
              </Link>
            </div>
          </CardContent>
        </Card>

        {/* 3. Devices Card */}
        <Card className="py-5 gap-3 flex flex-col justify-between hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.devicesCard.title")}
            </CardDescription>
            <Laptop className="w-4 h-4 text-[#00c7ff]" />
          </CardHeader>
          <CardContent className="space-y-3 flex-1 flex flex-col justify-between">
            {devicesQuery.isError ? (
              <p className="text-xs text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : devicesQuery.isPending ? (
              <p className="text-xs text-muted-foreground">{t("app.loading")}</p>
            ) : confirmedDevices.length === 0 && pendingDevices === 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("overview.devicesCard.empty")}
              </p>
            ) : (
              <div className="space-y-1.5">
                <div className="text-xl font-bold font-mono tabular-nums">
                  {t("overview.devicesCard.onlineRatio", {
                    online: onlineDevices,
                    total: confirmedDevices.length,
                  })}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {pendingDevices > 0 ? (
                    <Badge
                      variant="outline"
                      className="text-[11px] border-amber-500/40 text-amber-700 dark:text-amber-300"
                    >
                      {t("overview.devicesCard.pendingCount", {
                        count: pendingDevices,
                      })}
                    </Badge>
                  ) : (
                    <span className="text-muted-foreground">
                      {t("overview.devicesCard.allConfirmed")}
                    </span>
                  )}
                  {unmatchedTrafficIPs > 0 && (
                    <Badge variant="secondary" className="text-[11px]">
                      {t("overview.devicesCard.unmatchedCount", {
                        count: unmatchedTrafficIPs,
                      })}
                    </Badge>
                  )}
                </div>
              </div>
            )}
            <div className="pt-2 border-t border-border/50">
              <Link
                to="/devices"
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                {t("overview.devicesCard.openDevices")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </CardContent>
        </Card>

        {/* 4. Traffic & Proxy Card */}
        <Card className="py-5 gap-3 flex flex-col justify-between hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.trafficProxyCard.title")}
            </CardDescription>
            <Activity className="w-4 h-4 text-[#7b61ff]" />
          </CardHeader>
          <CardContent className="space-y-3 flex-1 flex flex-col justify-between">
            {instancesQuery.isError ? (
              <p className="text-xs text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : instancesQuery.isPending ? (
              <p className="text-xs text-muted-foreground">{t("app.loading")}</p>
            ) : instances.length === 0 ? (
              <div className="space-y-2">
                <p className="text-xs text-muted-foreground">
                  {t("overview.trafficProxyCard.noInstances")}
                </p>
                {isAdmin && (
                  <Button asChild variant="outline" size="sm" className="h-7 text-xs">
                    <Link to="/settings/mihomo">
                      <Server className="w-3.5 h-3.5 mr-1" />
                      {t("overview.trafficProxyCard.configureMihomo")}
                    </Link>
                  </Button>
                )}
              </div>
            ) : (
              <div className="space-y-1.5">
                <div className="text-sm font-semibold font-mono tabular-nums">
                  {t("overview.trafficProxyCard.instancesActive", {
                    enabled: enabledInstances,
                    total: instances.length,
                  })}
                </div>
                {summary24h ? (
                  <div className="space-y-0.5 text-xs">
                    <div className="text-muted-foreground">
                      {t("overview.trafficProxyCard.recent24h")}
                    </div>
                    <div className="font-mono tabular-nums font-medium text-foreground">
                      ↓ {formatBytes(summary24h.totalDownload)} · ↑{" "}
                      {formatBytes(summary24h.totalUpload)}
                    </div>
                    <div className="text-[11px] text-muted-foreground tabular-nums">
                      {t("overview.trafficProxyCard.connections", {
                        count: formatNumber(summary24h.totalConnections),
                      })}
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground truncate">
                    {primaryInstance?.name ?? "-"}
                  </p>
                )}
              </div>
            )}
            <div className="pt-2 border-t border-border/50 flex items-center gap-3">
              <Link
                to="/traffic"
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                {t("overview.trafficProxyCard.openTraffic")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                to="/proxy/console"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                {t("overview.trafficProxyCard.openProxy")}
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Network Environment Summary Card */}
      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <HeartPulse className="w-5 h-5 text-primary" />
              {t("overview.networkSummary.title")}
            </CardTitle>
            <CardDescription className="mt-1">
              {latestReport
                ? t("overview.networkSummary.lastChecked", {
                    time: formatTimestamp(latestReport.created, locale),
                  })
                : t("overview.networkSummary.description")}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <Button asChild variant="outline" size="sm">
              <Link to="/diagnostics/link">
                {t("overview.networkSummary.goLinkDiagnostics")}
              </Link>
            </Button>
            <Button asChild size="sm">
              <Link to="/diagnostics">
                {t("overview.networkSummary.goDiagnostics")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {netdiagQuery.isPending ? (
            <p className="text-sm text-muted-foreground">{t("app.loading")}</p>
          ) : netdiagQuery.isError ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground py-2">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
              <span>{t("overview.cardError")}</span>
            </div>
          ) : !profile ? (
            <div className="rounded-xl border border-dashed border-border/70 p-6 text-center space-y-2">
              <p className="text-sm font-medium">
                {t("overview.networkSummary.noReport")}
              </p>
              <p className="text-xs text-muted-foreground max-w-lg mx-auto">
                {t("overview.networkSummary.noReportHint")}
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.egress")}
                  </div>
                  <div className="text-sm font-semibold font-mono truncate">
                    {profile.egress.interface || "-"}
                  </div>
                  <div className="text-xs font-mono text-muted-foreground truncate">
                    {profile.egress.ipv4 || "-"}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.natType")}
                  </div>
                  <div className="text-sm font-semibold">
                    {t(`diagnostics.nat.${profile.nat.type}`, {
                      defaultValue: profile.nat.type,
                    })}
                  </div>
                  <div className="text-xs font-mono text-muted-foreground truncate">
                    {profile.public_ipv4.ip || "-"}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.publicIPv6")}
                  </div>
                  <div className="text-sm font-semibold">
                    {profile.ipv6.available
                      ? t("diagnostics.cards.ipv6Ready")
                      : t("diagnostics.cards.ipv6None")}
                  </div>
                  <div className="text-xs font-mono text-muted-foreground truncate">
                    {profile.ipv6.prefix || "-"}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("diagnostics.cards.tunDns")}
                  </div>
                  <div className="text-sm font-semibold">
                    {profile.recommendations.length > 0
                      ? t("overview.networkSummary.warningsCount", {
                          count: profile.recommendations.length,
                        })
                      : t("overview.networkSummary.allClear")}
                  </div>
                  <div className="text-xs text-muted-foreground truncate">
                    {(() => {
                      const status = getSystemDNSStatus(profile.dns);
                      if (status === "hijacked") {
                        return t("diagnostics.cards.dnsHijacked");
                      }
                      if (status === "failed") {
                        return t("diagnostics.cards.dnsFailed");
                      }
                      return t("diagnostics.cards.dnsClean");
                    })()}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted-foreground mr-1">
                  {t("overview.networkSummary.availablePaths")}:
                </span>
                {profile.exposure_paths.map((ep) => (
                  <Badge
                    key={ep.path}
                    variant={ep.available ? "outline" : "secondary"}
                    className={
                      ep.available
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                        : "opacity-65"
                    }
                  >
                    {t(`diagnostics.paths.names.${ep.path}`, {
                      defaultValue: ep.path,
                    })}{" "}
                    ·{" "}
                    {ep.available
                      ? t("diagnostics.paths.available")
                      : t("diagnostics.paths.unavailable")}
                  </Badge>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 3-Pillar Quick Navigation Shortcuts */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="w-4 h-4 text-primary" />
            {t("overview.quickNav.title")}
          </CardTitle>
          <CardDescription>{t("overview.quickNav.description")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Link
              to="/reachability/exposures"
              className="group rounded-xl border border-border/60 bg-secondary/25 hover:bg-secondary/50 hover:border-primary/40 p-4 space-y-1.5 transition-colors block"
            >
              <div className="flex items-center justify-between gap-2 font-medium text-sm">
                <span className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-primary" />
                  {t("overview.pillars.reachability")}
                </span>
                <ArrowRight className="w-4 h-4 text-muted-foreground group-hover:text-primary group-hover:translate-x-0.5 transition-all" />
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.reachabilityDesc")}
              </p>
            </Link>

            <Link
              to="/traffic"
              className="group rounded-xl border border-border/60 bg-secondary/25 hover:bg-secondary/50 hover:border-primary/40 p-4 space-y-1.5 transition-colors block"
            >
              <div className="flex items-center justify-between gap-2 font-medium text-sm">
                <span className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-[#7b61ff]" />
                  {t("overview.pillars.traffic")}
                </span>
                <ArrowRight className="w-4 h-4 text-muted-foreground group-hover:text-primary group-hover:translate-x-0.5 transition-all" />
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.trafficDesc")}
              </p>
            </Link>

            <Link
              to="/proxy/console"
              className="group rounded-xl border border-border/60 bg-secondary/25 hover:bg-secondary/50 hover:border-primary/40 p-4 space-y-1.5 transition-colors block"
            >
              <div className="flex items-center justify-between gap-2 font-medium text-sm">
                <span className="flex items-center gap-2">
                  <Route className="w-4 h-4 text-[#00d084]" />
                  {t("overview.pillars.proxy")}
                </span>
                <ArrowRight className="w-4 h-4 text-muted-foreground group-hover:text-primary group-hover:translate-x-0.5 transition-all" />
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.proxyDesc")}
              </p>
            </Link>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
