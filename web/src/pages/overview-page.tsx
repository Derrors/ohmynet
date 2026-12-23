import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  Globe,
  HeartPulse,
  Laptop,
  Server,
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
import { isDeviceOnline } from "@/lib/device-status";
import { cn, formatBytes, formatNumber, formatTimestamp } from "@/lib/utils";
import { PageHeader } from "@/components/layout/page-header";
import { EmptyState } from "@/components/common/empty-state";
import {
  MetricStrip,
  type MetricStripItem,
} from "@/components/common/metric-strip";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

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
  const hasUpdate = Boolean(
    updateStatus?.update_available && updateStatus.latest_version,
  );

  // 可达性摘要指标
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

  // 设备摘要指标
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
  const unmatchedTrafficIPs =
    devicesQuery.data?.unmatched_traffic_ips?.length ?? 0;

  // 流量与代理摘要指标
  const enabledInstances = instances.filter((i) => i.enabled).length;
  const summary24h = trafficSummaryQuery.data;

  // 网络环境画像
  const latestReport = netdiagQuery.data?.report ?? null;
  const profile = latestReport?.profile ?? null;

  // 顶部仪器指标条（5 格）：用简洁读数，完整带单位/计数串保留在下方状态面板避免重复
  const metricItems: MetricStripItem[] = [
    {
      key: "control-plane",
      label: t("overview.metrics.controlPlane"),
      value: healthQuery.isPending
        ? t("app.loading")
        : isHealthy
          ? t("overview.healthy")
          : t("overview.unavailable"),
      sub:
        hasUpdate && updateStatus?.latest_version ? (
          <span className="font-medium text-warning">
            {`${versionText} · ${t("overview.updateAvailable", { version: updateStatus.latest_version })}`}
          </span>
        ) : commitText ? (
          `${versionText} (${commitText.slice(0, 7)})`
        ) : (
          `${versionText} · ${t(`overview.deployment.${deploymentMode}`, { defaultValue: deploymentMode })}`
        ),
      tone: healthQuery.isPending
        ? "default"
        : isHealthy
          ? "success"
          : "danger",
      to: "/settings/about",
    },
    {
      key: "devices",
      label: t("overview.metrics.devices"),
      value: devicesQuery.isError
        ? "—"
        : devicesQuery.isPending
          ? "—"
          : `${onlineDevices} / ${confirmedDevices.length}`,
      sub:
        devicesQuery.isError || devicesQuery.isPending ? (
          "—"
        ) : pendingDevices > 0 ? (
          <span className="font-medium text-warning">
            {`${t("devicesPage.statusOnline")} · ${t("overview.devicesCard.pendingCount", { count: pendingDevices })}`}
          </span>
        ) : unmatchedTrafficIPs > 0 ? (
          `${t("devicesPage.statusOnline")} · ${t("overview.devicesCard.unmatchedCount", { count: unmatchedTrafficIPs })}`
        ) : confirmedDevices.length > 0 ? (
          t("devicesPage.statusOnline")
        ) : (
          "—"
        ),
      tone:
        !devicesQuery.isError && !devicesQuery.isPending && onlineDevices > 0
          ? "success"
          : "default",
      to: "/devices",
    },
    {
      key: "reachability",
      label: t("overview.metrics.reachability"),
      value:
        reachabilityAllFailed || exposuresQuery.isError
          ? "—"
          : `${activeExposures} / ${exposures.length}`,
      sub:
        reachabilityAllFailed || reachabilityEmpty
          ? "—"
          : `${t("overview.reachabilityCard.tunnels")} ${runningTunnels}/${tunnels.length} · ${t("overview.reachabilityCard.certificates")} ${validCerts}/${certs.length}`,
      tone:
        reachabilityAllFailed || exposuresQuery.isError
          ? "default"
          : degradedExposures > 0 || issueCerts > 0
            ? "warning"
            : activeExposures > 0
              ? "success"
              : "default",
      to: "/reachability/exposures",
    },
    {
      key: "traffic-24h",
      label: t("overview.metrics.traffic24h"),
      value:
        instancesQuery.isError || trafficSummaryQuery.isError || !summary24h
          ? "—"
          : formatBytes(summary24h.totalDownload + summary24h.totalUpload),
      sub: summary24h
        ? `↓ ${formatBytes(summary24h.totalDownload)} · ↑ ${formatBytes(summary24h.totalUpload)}`
        : primaryInstance?.name || "—",
      tone: "default",
      to: "/traffic",
    },
    {
      key: "connections",
      label: t("overview.metrics.connections"),
      value:
        instancesQuery.isError || trafficSummaryQuery.isError || !summary24h
          ? "—"
          : formatNumber(summary24h.totalConnections),
      sub:
        instancesQuery.isError || instances.length === 0
          ? "—"
          : primaryInstance
            ? `${primaryInstance.name} · ${enabledInstances}/${instances.length}`
            : `${enabledInstances} / ${instances.length}`,
      tone: "default",
      to: "/traffic",
    },
  ];

  const showUpdateRow = Boolean(
    updateStatus &&
      (hasUpdate || (!updateStatus.update_available && !updateStatus.check_error)),
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("overview.title")}
        description={t("overview.description")}
        actions={
          user && !isAdmin ? (
            <Badge variant="secondary">{t("overview.viewerBadge")}</Badge>
          ) : undefined
        }
      />

      {/* 顶部 5 格仪器指标条 */}
      <MetricStrip items={metricItems} />

      {/* 三张紧凑运营状态面板 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* 可达性明细面板 */}
        <Card className="gap-3">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Globe className="size-4 text-muted-foreground shrink-0" />
              {t("overview.reachabilityCard.title")}
            </CardTitle>
            <Link
              to="/reachability/exposures"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline shrink-0"
            >
              {t("overview.reachabilityCard.openExposures")}
              <ArrowRight className="size-3.5" />
            </Link>
          </CardHeader>
          <CardContent>
            {reachabilityAllFailed ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : reachabilityEmpty ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("overview.reachabilityCard.empty")}
              </p>
            ) : (
              <div>
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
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
                      <Badge
                        variant="destructive"
                        className="text-[10px] px-1.5 py-0"
                      >
                        {t("overview.reachabilityCard.exposuresDegraded", {
                          count: degradedExposures,
                        })}
                      </Badge>
                    )}
                  </div>
                </div>
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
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
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50 last:border-0">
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
                        variant="warning"
                        className="text-[10px] px-1.5 py-0"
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
            <div className="mt-2 pt-2 border-t border-border/50 flex items-center gap-3">
              <Link
                to="/reachability/frp"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                {t("overview.reachabilityCard.openFrp")}
                <ArrowRight className="size-3" />
              </Link>
            </div>
          </CardContent>
        </Card>

        {/* 局域网设备明细面板 */}
        <Card className="gap-3">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Laptop className="size-4 text-muted-foreground shrink-0" />
              {t("overview.devicesCard.title")}
            </CardTitle>
            <Link
              to="/devices"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline shrink-0"
            >
              {t("overview.devicesCard.openDevices")}
              <ArrowRight className="size-3.5" />
            </Link>
          </CardHeader>
          <CardContent>
            {devicesQuery.isError ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : devicesQuery.isPending ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("app.loading")}
              </p>
            ) : confirmedDevices.length === 0 && pendingDevices === 0 ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("overview.devicesCard.empty")}
              </p>
            ) : (
              <div>
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
                  <span className="text-muted-foreground">
                    {t("devicesPage.status")}
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-foreground">
                    {t("overview.devicesCard.onlineRatio", {
                      online: onlineDevices,
                      total: confirmedDevices.length,
                    })}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50 last:border-0">
                  <span className="text-muted-foreground">
                    {t("devicesPage.tabs.pending")}
                  </span>
                  {pendingDevices > 0 ? (
                    <Badge variant="warning">
                      {t("overview.devicesCard.pendingCount", {
                        count: pendingDevices,
                      })}
                    </Badge>
                  ) : (
                    <span className="text-xs text-muted-foreground">
                      {t("overview.devicesCard.allConfirmed")}
                    </span>
                  )}
                </div>
                {unmatchedTrafficIPs > 0 && (
                  <div className="pt-2">
                    <Badge variant="secondary">
                      {t("overview.devicesCard.unmatchedCount", {
                        count: unmatchedTrafficIPs,
                      })}
                    </Badge>
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 流量与代理明细面板 */}
        <Card className="gap-3">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Activity className="size-4 text-muted-foreground shrink-0" />
              {t("overview.trafficProxyCard.title")}
            </CardTitle>
            <Link
              to="/traffic"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline shrink-0"
            >
              {t("overview.trafficProxyCard.openTraffic")}
              <ArrowRight className="size-3.5" />
            </Link>
          </CardHeader>
          <CardContent>
            {instancesQuery.isError ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("overview.cardError")}
              </p>
            ) : instancesQuery.isPending ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("app.loading")}
              </p>
            ) : instances.length === 0 ? (
              <div className="space-y-2 py-1">
                <p className="text-[13px] text-muted-foreground">
                  {t("overview.trafficProxyCard.noInstances")}
                </p>
                {isAdmin && (
                  <Button
                    asChild
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                  >
                    <Link to="/settings/mihomo">
                      <Server className="size-3.5 mr-1" />
                      {t("overview.trafficProxyCard.configureMihomo")}
                    </Link>
                  </Button>
                )}
              </div>
            ) : (
              <div>
                <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
                  <span className="text-muted-foreground">
                    {t("settings.tabs.mihomo")}
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-foreground">
                    {t("overview.trafficProxyCard.instancesActive", {
                      enabled: enabledInstances,
                      total: instances.length,
                    })}
                  </span>
                </div>
                {summary24h ? (
                  <>
                    <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
                      <span className="text-muted-foreground">
                        {t("overview.trafficProxyCard.recent24h")}
                      </span>
                      <span className="font-mono tabular-nums font-medium text-foreground">
                        ↓ {formatBytes(summary24h.totalDownload)} · ↑{" "}
                        {formatBytes(summary24h.totalUpload)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50 last:border-0">
                      <span className="text-muted-foreground">
                        {t("overview.metrics.connections")}
                      </span>
                      <span className="font-mono tabular-nums text-foreground">
                        {t("overview.trafficProxyCard.connections", {
                          count: formatNumber(summary24h.totalConnections),
                        })}
                      </span>
                    </div>
                  </>
                ) : (
                  <div className="flex items-center justify-between gap-2 py-1.5 text-[13px]">
                    <span className="text-muted-foreground">
                      {t("overview.trafficProxyCard.recent24h")}
                    </span>
                    <span className="text-xs text-muted-foreground truncate">
                      {primaryInstance?.name ?? "-"}
                    </span>
                  </div>
                )}
              </div>
            )}
            <div className="mt-2 pt-2 border-t border-border/50 flex items-center gap-3">
              <Link
                to="/proxy/console"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                {t("overview.trafficProxyCard.openProxy")}
                <ArrowRight className="size-3" />
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 下排：网络环境画像（2 列） + 系统与版本（1 列） */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
                <HeartPulse className="size-4 text-muted-foreground shrink-0" />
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
                  <ArrowRight className="size-3.5" />
                </Link>
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {netdiagQuery.isPending ? (
              <p className="text-sm text-muted-foreground">
                {t("app.loading")}
              </p>
            ) : netdiagQuery.isError ? (
              <div className="flex items-center gap-2 text-sm text-muted-foreground py-2">
                <AlertTriangle className="size-4 text-warning shrink-0" />
                <span>{t("overview.cardError")}</span>
              </div>
            ) : !profile ? (
              <EmptyState
                className="py-6"
                icon={<HeartPulse strokeWidth={1.6} />}
                title={t("overview.networkSummary.noReport")}
                description={t("overview.networkSummary.noReportHint")}
              />
            ) : (
              <div className="space-y-4">
                <dl className="grid grid-cols-2 xl:grid-cols-4 gap-x-4 gap-y-3 pb-3 border-b border-border/50">
                  <div className="min-w-0">
                    <dt className="text-[11px] leading-4 text-muted-foreground">
                      {t("overview.networkSummary.egress")}
                    </dt>
                    <dd className="mt-0.5 text-[13px] font-semibold font-mono truncate">
                      {profile.egress.interface || "-"}
                    </dd>
                    <dd className="font-mono text-[11px] text-muted-foreground truncate tabular-nums">
                      {profile.egress.ipv4 || "-"}
                    </dd>
                  </div>

                  <div className="min-w-0">
                    <dt className="text-[11px] leading-4 text-muted-foreground">
                      {t("overview.networkSummary.natType")}
                    </dt>
                    <dd className="mt-0.5 text-[13px] font-semibold truncate">
                      {t(`diagnostics.nat.${profile.nat.type}`, {
                        defaultValue: profile.nat.type,
                      })}
                    </dd>
                    <dd className="font-mono text-[11px] text-muted-foreground truncate tabular-nums">
                      {profile.public_ipv4.ip || "-"}
                    </dd>
                  </div>

                  <div className="min-w-0">
                    <dt className="text-[11px] leading-4 text-muted-foreground">
                      {t("overview.networkSummary.publicIPv6")}
                    </dt>
                    <dd className="mt-0.5 text-[13px] font-semibold truncate">
                      {profile.ipv6.available
                        ? t("diagnostics.cards.ipv6Ready")
                        : t("diagnostics.cards.ipv6None")}
                    </dd>
                    <dd className="font-mono text-[11px] text-muted-foreground truncate tabular-nums">
                      {profile.ipv6.prefix || "-"}
                    </dd>
                  </div>

                  <div className="min-w-0">
                    <dt className="text-[11px] leading-4 text-muted-foreground">
                      {t("diagnostics.cards.tunDns")}
                    </dt>
                    <dd className="mt-0.5 text-[13px] font-semibold truncate">
                      {profile.recommendations.length > 0
                        ? t("overview.networkSummary.warningsCount", {
                            count: profile.recommendations.length,
                          })
                        : t("overview.networkSummary.allClear")}
                    </dd>
                    <dd className="text-[11px] text-muted-foreground truncate">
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
                    </dd>
                  </div>
                </dl>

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
                          ? "border-success/30 bg-success-soft text-success-strong"
                          : "text-muted-foreground"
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

        {/* 系统与版本面板 */}
        <Card className="gap-3">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Server className="size-4 text-muted-foreground shrink-0" />
              {t("overview.controlPlaneStatus")}
            </CardTitle>
            <Link
              to="/settings/about"
              className="inline-flex items-center gap-1 text-xs font-medium text-brand-700 hover:underline shrink-0"
            >
              {t("overview.viewAbout")}
              <ArrowRight className="size-3.5" />
            </Link>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50">
              <span className="text-muted-foreground">
                {t("devicesPage.status")}
              </span>
              <span className="inline-flex items-center gap-1.5 font-medium">
                <span
                  className={cn(
                    "size-2 rounded-full shrink-0",
                    healthQuery.isPending
                      ? "bg-faint"
                      : isHealthy
                        ? "bg-success"
                        : "bg-destructive",
                  )}
                  aria-hidden="true"
                />
                <span
                  className={
                    healthQuery.isPending
                      ? "text-muted-foreground"
                      : isHealthy
                        ? "text-success-strong"
                        : "text-destructive"
                  }
                >
                  {healthQuery.isPending
                    ? t("app.loading")
                    : isHealthy
                      ? t("overview.healthy")
                      : t("overview.unavailable")}
                </span>
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 py-1.5 text-[13px] border-b border-border/50 last:border-0">
              <span className="text-muted-foreground">
                {t("settings.about.currentVersion")}
              </span>
              <div className="flex items-center gap-1.5 font-mono tabular-nums">
                <span className="font-semibold text-foreground">
                  {versionText}
                </span>
                {commitText && (
                  <span className="text-[11px] text-muted-foreground">
                    ({commitText.slice(0, 8)})
                  </span>
                )}
              </div>
            </div>

            {updateStatus && (
              <div
                className={cn(
                  "flex items-center justify-between gap-2 py-1.5 text-[13px]",
                  showUpdateRow && "border-b border-border/50",
                )}
              >
                <span className="text-muted-foreground">
                  {t("settings.about.deployment")}
                </span>
                <Badge variant="outline">
                  {t(`overview.deployment.${deploymentMode}`, {
                    defaultValue: deploymentMode,
                  })}
                </Badge>
              </div>
            )}

            {showUpdateRow && updateStatus && (
              <div className="flex items-center justify-between gap-2 py-1.5 text-[13px]">
                <span className="text-muted-foreground">
                  {t("settings.about.updateTitle")}
                </span>
                {hasUpdate && updateStatus.latest_version ? (
                  <Badge variant="warning" data-testid="overview-update-badge">
                    <ArrowUpCircle className="size-3" />
                    {t("overview.updateAvailable", {
                      version: updateStatus.latest_version,
                    })}
                  </Badge>
                ) : (
                  <Badge variant="success">{t("overview.upToDate")}</Badge>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
