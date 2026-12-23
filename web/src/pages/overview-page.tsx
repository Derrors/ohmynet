import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  HeartPulse,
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

interface AttentionItem {
  key: string;
  label: string;
  tone: "danger" | "warning" | "neutral";
  to?: string;
  actionLabel?: string;
  testId?: string;
}

const ATTENTION_DOT_CLASS: Record<AttentionItem["tone"], string> = {
  danger: "bg-destructive",
  warning: "bg-warning",
  neutral: "bg-muted-foreground/60",
};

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

  // 顶部仪器指标条（5 格）：全页唯一汇总读数，不再在下方卡片重复打印
  const metricItems: MetricStripItem[] = [
    {
      key: "control-plane",
      label: t("overview.metrics.controlPlane"),
      value: healthQuery.isPending
        ? t("app.loading")
        : isHealthy
          ? t("overview.healthy")
          : t("overview.unavailable"),
      sub: updateStatus
        ? `${versionText} · ${t(`overview.deployment.${deploymentMode}`, { defaultValue: deploymentMode })}`
        : commitText
          ? `${versionText} (${commitText.slice(0, 7)})`
          : versionText,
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
      value:
        devicesQuery.isError || devicesQuery.isPending
          ? "—"
          : `${onlineDevices} / ${confirmedDevices.length}`,
      sub:
        devicesQuery.isError || devicesQuery.isPending
          ? "—"
          : confirmedDevices.length > 0
            ? t("devicesPage.statusOnline")
            : t("overview.metrics.noDevices"),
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
      sub: reachabilityAllFailed
        ? "—"
        : reachabilityEmpty
          ? t("overview.metrics.notConfigured")
          : `${t("overview.metrics.tunnels")} ${runningTunnels}/${tunnels.length} · ${t("overview.metrics.certificates")} ${validCerts}/${certs.length}`,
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
        : !instancesQuery.isPending &&
            !instancesQuery.isError &&
            instances.length === 0
          ? t("overview.metrics.notConfigured")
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

  // 待关注事项：仅聚合需要介入或留意的异常与初始化动作，不重复常规计数
  const attentionItems: AttentionItem[] = [];
  if (hasUpdate && updateStatus?.latest_version) {
    attentionItems.push({
      key: "update",
      label: t("overview.updateAvailable", {
        version: updateStatus.latest_version,
      }),
      tone: "warning",
      to: "/settings/about",
      testId: "overview-update-badge",
    });
  }
  if (degradedExposures > 0) {
    attentionItems.push({
      key: "degraded-exposures",
      label: t("overview.attention.exposuresDegraded", {
        count: degradedExposures,
      }),
      tone: "danger",
      to: "/reachability/exposures",
    });
  }
  if (issueCerts > 0) {
    attentionItems.push({
      key: "issue-certs",
      label: t("overview.attention.certificatesIssue", { count: issueCerts }),
      tone: "warning",
      to: "/reachability/certificates",
    });
  }
  if (pendingDevices > 0) {
    attentionItems.push({
      key: "pending-devices",
      label: t("overview.attention.pendingDevices", { count: pendingDevices }),
      tone: "warning",
      to: "/devices",
    });
  }
  if (unmatchedTrafficIPs > 0) {
    attentionItems.push({
      key: "unmatched-ips",
      label: t("overview.attention.unmatchedIPs", {
        count: unmatchedTrafficIPs,
      }),
      tone: "neutral",
      to: "/devices",
    });
  }
  if (
    !instancesQuery.isPending &&
    !instancesQuery.isError &&
    instances.length === 0
  ) {
    attentionItems.push({
      key: "no-mihomo",
      label: t("overview.attention.noMihomo"),
      tone: "neutral",
      to: isAdmin ? "/settings/mihomo" : undefined,
      actionLabel: isAdmin ? t("overview.attention.configureMihomo") : undefined,
    });
  }

  const failedSubsystems: string[] = [];
  if (reachabilityAllFailed) {
    failedSubsystems.push(t("overview.metrics.reachability"));
  }
  if (devicesQuery.isError) {
    failedSubsystems.push(t("overview.metrics.devices"));
  }
  if (instancesQuery.isError || trafficSummaryQuery.isError) {
    failedSubsystems.push(t("overview.metrics.traffic24h"));
  }
  if (failedSubsystems.length > 0) {
    attentionItems.push({
      key: "subsystem-errors",
      label: `${failedSubsystems.join(" / ")} · ${t("overview.cardError")}`,
      tone: "danger",
    });
  }

  const attentionPending =
    attentionItems.length === 0 &&
    (updateStatusQuery.isPending ||
      exposuresQuery.isPending ||
      devicesQuery.isPending ||
      instancesQuery.isPending);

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

      {/* 主区域：网络环境画像（2 列） + 待关注事项（1 列） */}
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

        {/* 待关注事项面板 */}
        <Card className="flex flex-col gap-3">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Bell className="size-4 text-muted-foreground shrink-0" />
              {t("overview.attention.title")}
            </CardTitle>
            {attentionItems.length > 0 && (
              <Badge variant="secondary" className="rounded-full tabular-nums">
                {attentionItems.length}
              </Badge>
            )}
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-3">
            {attentionPending ? (
              <p className="py-1.5 text-[13px] text-muted-foreground">
                {t("app.loading")}
              </p>
            ) : attentionItems.length === 0 ? (
              <div className="flex items-center gap-2 py-2 text-[13px] text-muted-foreground">
                <CheckCircle2 className="size-4 text-success shrink-0" />
                <span>{t("overview.attention.allClear")}</span>
              </div>
            ) : (
              <ul className="divide-y divide-border/50">
                {attentionItems.map((item) => {
                  const rowInner = (
                    <>
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className={cn(
                            "size-1.5 rounded-full shrink-0",
                            ATTENTION_DOT_CLASS[item.tone],
                          )}
                          aria-hidden="true"
                        />
                        <span
                          data-testid={item.testId}
                          className={cn(
                            "truncate text-[13px]",
                            item.tone === "danger"
                              ? "font-medium text-destructive"
                              : item.tone === "warning"
                                ? "font-medium text-foreground"
                                : "text-foreground",
                          )}
                        >
                          {item.label}
                        </span>
                      </span>
                      {item.to && (
                        <span className="inline-flex items-center gap-1 shrink-0 text-xs text-muted-foreground group-hover:text-foreground">
                          {item.actionLabel}
                          <ArrowRight className="size-3.5" />
                        </span>
                      )}
                    </>
                  );

                  return (
                    <li key={item.key}>
                      {item.to ? (
                        <Link
                          to={item.to}
                          className="group -mx-2 flex items-center justify-between gap-2 rounded-md px-2 py-2 transition-colors hover:bg-muted/60"
                        >
                          {rowInner}
                        </Link>
                      ) : (
                        <div className="flex items-center justify-between gap-2 py-2">
                          {rowInner}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}

            <div className="pt-2.5 border-t border-border/50 flex flex-wrap items-center gap-x-4 gap-y-1.5">
              <Link
                to="/proxy/console"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                {t("overview.attention.openProxyConsole")}
                <ArrowRight className="size-3" />
              </Link>
              <Link
                to="/reachability/frp"
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
              >
                {t("overview.attention.openFrp")}
                <ArrowRight className="size-3" />
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
