/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/proxies/interactive-proxy-stats.tsx
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BarChart3, Link2, Waypoints } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  Cell,
  LabelList,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Favicon } from "@/components/common/favicon";
import { CountryFlag } from "@/components/common/country-flag";
import { extractCountryCodeFromText } from "@/lib/country-code";
import {
  InsightChartSkeleton,
  InsightThreePanelSkeleton,
} from "@/components/ui/insight-skeleton";
import { DomainStatsTable } from "./domain-stats-table";
import { IPStatsTable } from "./ip-stats-table";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  isMatchingTrafficWsFrame,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { useSharedTrafficWsSubscription } from "@/lib/traffic-context";
import {
  getProxiesQueryKey,
  getProxyDomainsQueryKey,
  getProxyIPsQueryKey,
} from "@/lib/queries/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import {
  applyWsQueryData,
  fetchWithWsPrecedence,
} from "@/lib/queries/ws-cache-guard";
import {
  normalizeProxyName,
  simplifyProxyName as simplifyProxyNameBase,
  type PageSize,
} from "@/lib/stats-utils";
import { useOptionalResolvedTheme } from "@/components/providers/theme-provider";
import { resolveChartPalette } from "@/lib/chart-palette";
import { renderTrafficBarLabel } from "./traffic-bar-label";
import type {
  DeviceDTO,
  ProxyStats,
  StatsSummary,
  TimeRange,
} from "@/lib/api/traffic-types";

interface InteractiveProxyStatsProps {
  data?: ProxyStats[];
  activeInstanceId?: string;
  timeRange?: TimeRange;
  backendStatus?: "healthy" | "unhealthy" | "unknown";
  autoRefresh?: boolean;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
}

const PROXY_BAR_MARGIN = { left: 0, right: 70, top: 5, bottom: 5 };
const PROXY_Y_TICK = { fontSize: 11 };
const PROXY_TOOLTIP_CURSOR = { fill: "rgba(128, 128, 128, 0.1)" };
const PROXY_BAR_RADIUS: [number, number, number, number] = [0, 4, 4, 0];

function simplifyProxyName(name: string): string {
  return simplifyProxyNameBase(name, {
    unwrapBrackets: true,
    stripLeadingFlag: true,
    emptyFallback: "DIRECT",
  });
}

function getProxyCountryCode(name: string): string {
  const cleaned = normalizeProxyName(name);
  if (cleaned === "DIRECT" || cleaned === "Direct") return "DIRECT";
  return extractCountryCodeFromText(cleaned) ?? "UNKNOWN";
}

export function InteractiveProxyStats({
  data,
  activeInstanceId,
  timeRange,
  backendStatus,
  autoRefresh = true,
  deviceIPMap,
}: InteractiveProxyStatsProps) {
  const { t } = useTranslation();
  const palette = resolveChartPalette(useOptionalResolvedTheme());
  const queryClient = useQueryClient();
  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const listQuery = useQuery({
    queryKey: getProxiesQueryKey(activeInstanceId, 50, stableTimeRange),
    queryFn: () => trafficApi.getProxies(activeInstanceId, 50, stableTimeRange),
    enabled: !data && !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
  });

  const proxyData = useMemo(
    () => data ?? listQuery.data ?? [],
    [data, listQuery.data],
  );
  const listLoading = !data && listQuery.isLoading && !listQuery.data;

  const [selectedProxy, setSelectedProxy] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState("domains");
  const [detailPageSize, setDetailPageSize] = useState<PageSize>(10);

  const chartData = useMemo(
    () =>
      proxyData.map((proxy, index) => {
        const cleanRaw = normalizeProxyName(proxy.chain);
        return {
          name: simplifyProxyName(proxy.chain),
          rawName: proxy.chain,
          cleanName: cleanRaw,
          value: proxy.totalDownload + proxy.totalUpload,
          download: proxy.totalDownload,
          upload: proxy.totalUpload,
          connections: proxy.totalConnections,
          color: palette.series[index % palette.series.length],
          countryCode: getProxyCountryCode(proxy.chain),
          rank: index,
        };
      }),
    [proxyData, palette.series],
  );

  const totalTraffic = useMemo(
    () => Math.max(1, chartData.reduce((sum, item) => sum + item.value, 0)),
    [chartData],
  );
  const maxTotal = useMemo(
    () => (chartData.length ? Math.max(1, ...chartData.map((p) => p.value)) : 1),
    [chartData],
  );

  useEffect(() => {
    if (chartData.length === 0) {
      setSelectedProxy(null);
      return;
    }
    const exists =
      !!selectedProxy && chartData.some((item) => item.rawName === selectedProxy);
    if (!exists) {
      setSelectedProxy(chartData[0].rawName);
    }
  }, [chartData, selectedProxy]);

  const domainsQueryKey = useMemo(
    () =>
      getProxyDomainsQueryKey(selectedProxy, activeInstanceId, stableTimeRange),
    [selectedProxy, activeInstanceId, stableTimeRange],
  );
  const ipsQueryKey = useMemo(
    () => getProxyIPsQueryKey(selectedProxy, activeInstanceId, stableTimeRange),
    [selectedProxy, activeInstanceId, stableTimeRange],
  );
  const domainsKeyStr = useMemo(
    () => JSON.stringify(domainsQueryKey),
    [domainsQueryKey],
  );
  const ipsKeyStr = useMemo(() => JSON.stringify(ipsQueryKey), [ipsQueryKey]);
  const domainsKeyStrRef = useRef(domainsKeyStr);
  domainsKeyStrRef.current = domainsKeyStr;
  const ipsKeyStrRef = useRef(ipsKeyStr);
  ipsKeyStrRef.current = ipsKeyStr;
  const [wsSyncedDomainsKey, setWsSyncedDomainsKey] = useState<string | null>(
    null,
  );
  const [wsSyncedIPsKey, setWsSyncedIPsKey] = useState<string | null>(null);

  const wsDetailEnabled =
    autoRefresh && !!activeInstanceId && !!selectedProxy;
  const handleProxyDetailMessage = useCallback(
    (stats: StatsSummary, meta: TrafficWsFrameMeta) => {
      if (!selectedProxy || stats.proxyDetailChain !== selectedProxy) return;
      if (
        !isMatchingTrafficWsFrame(
          meta,
          activeInstanceId,
          stableTimeRange,
          stats.instance?.id,
        )
      ) {
        return;
      }
      if (stats.proxyDomains) {
        const key = getProxyDomainsQueryKey(
          selectedProxy,
          activeInstanceId,
          stableTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.proxyDomains);
        const keyStr = JSON.stringify(key);
        if (keyStr === domainsKeyStrRef.current) {
          setWsSyncedDomainsKey(keyStr);
        }
      }
      if (stats.proxyIPs) {
        const key = getProxyIPsQueryKey(
          selectedProxy,
          activeInstanceId,
          stableTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.proxyIPs);
        const keyStr = JSON.stringify(key);
        if (keyStr === ipsKeyStrRef.current) {
          setWsSyncedIPsKey(keyStr);
        }
      }
    },
    [selectedProxy, activeInstanceId, stableTimeRange, queryClient],
  );
  const wsDetailStatus = useSharedTrafficWsSubscription(
    "proxyDetails",
    wsDetailEnabled,
    {
      includeProxyDetails: wsDetailEnabled,
      proxyChain: selectedProxy ?? undefined,
      proxyDetailLimit: 5000,
    },
    handleProxyDetailMessage,
    {
      expectedInstance: activeInstanceId,
      expectedRange: stableTimeRange,
    },
  );

  const wsDetailActive = wsDetailEnabled && wsDetailStatus === "connected";
  const domainsWsSynced =
    wsDetailActive && wsSyncedDomainsKey === domainsKeyStr;
  const ipsWsSynced = wsDetailActive && wsSyncedIPsKey === ipsKeyStr;

  const domainsQuery = useQuery({
    queryKey: domainsQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, domainsQueryKey, () =>
        trafficApi.getProxyDomains(
          selectedProxy!,
          activeInstanceId,
          stableTimeRange,
        ),
      ),
    enabled: !!selectedProxy && !!activeInstanceId && !domainsWsSynced,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ipsQuery = useQuery({
    queryKey: ipsQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, ipsQueryKey, () =>
        trafficApi.getProxyIPs(
          selectedProxy!,
          activeInstanceId,
          stableTimeRange,
        ),
      ),
    enabled: !!selectedProxy && !!activeInstanceId && !ipsWsSynced,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const proxyDomains = useMemo(
    () => domainsQuery.data ?? [],
    [domainsQuery.data],
  );
  const proxyIPs = useMemo(() => ipsQuery.data ?? [], [ipsQuery.data]);
  const detailLoading =
    !!selectedProxy &&
    (domainsQuery.isLoading || ipsQuery.isLoading) &&
    proxyDomains.length === 0 &&
    proxyIPs.length === 0;

  const selectedProxyData = useMemo(
    () => chartData.find((d) => d.rawName === selectedProxy),
    [chartData, selectedProxy],
  );

  const domainChartData = useMemo(
    () =>
      [...proxyDomains]
        .sort(
          (a, b) =>
            b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
        )
        .slice(0, 10)
        .map((d, i) => ({
          name:
            d.domain.length > 25 ? `${d.domain.slice(0, 22)}...` : d.domain,
          fullName: d.domain,
          total: d.totalDownload + d.totalUpload,
          download: d.totalDownload,
          upload: d.totalUpload,
          connections: d.totalConnections,
          color: palette.series[i % palette.series.length],
        })),
    [proxyDomains, palette.series],
  );

  const topProxies = useMemo(
    () => [...chartData].sort((a, b) => b.value - a.value).slice(0, 4),
    [chartData],
  );

  if (listLoading) {
    return <InsightThreePanelSkeleton />;
  }

  if (chartData.length === 0) {
    return (
      <Card className="border-dashed border-border/60">
        <CardContent className="py-16 text-center">
          <Waypoints className="w-10 h-10 text-muted-foreground/40 mx-auto mb-3" />
          <p className="text-sm font-medium text-muted-foreground">
            {t("traffic.proxies.noData")}
          </p>
          <p className="text-xs text-muted-foreground/80 mt-1">
            {backendStatus === "unhealthy"
              ? t("traffic.toolbar.backendUnavailableHint")
              : t("traffic.proxies.noDataHint")}
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-6">
        {/* Left: Donut distribution (matches neko-master interactive-proxy-stats.tsx) */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-3">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.proxies.title")}
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-2 pb-4">
            <div className="h-[165px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={2}
                    isAnimationActive={false}
                    onClick={(_entry, index) => {
                      const item = chartData[index];
                      if (item?.rawName) setSelectedProxy(item.rawName);
                    }}
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.rawName}
                        fill={entry.color}
                        className="cursor-pointer"
                      />
                    ))}
                  </Pie>
                  <RechartsTooltip
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const item = payload[0].payload as (typeof chartData)[number];
                      return (
                        <div className="bg-background border border-border p-3 rounded-lg shadow-lg">
                          <div className="mb-1 inline-flex items-center gap-1.5">
                            <CountryFlag
                              country={item.countryCode}
                              className="h-3.5 w-5"
                            />
                            <p className="font-medium text-sm">{item.name}</p>
                          </div>
                          <p className="text-xs text-muted-foreground">
                            {formatBytes(item.value)}
                          </p>
                        </div>
                      );
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            {topProxies.length > 0 && (
              <div className="mt-2">
                <p className="text-[10px] text-muted-foreground uppercase tracking-wider text-center">
                  Top 4
                </p>
                <div className="mt-1 space-y-1.5">
                  {topProxies.map((item, idx) => {
                    const rankBadgeClass =
                      idx === 0
                        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300"
                        : idx === 1
                          ? "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                          : idx === 2
                            ? "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300"
                            : "bg-muted text-muted-foreground";
                    return (
                      <div
                        key={item.rawName}
                        title={item.name}
                        className="flex items-center gap-1.5 min-w-0 cursor-pointer"
                        onClick={() => setSelectedProxy(item.rawName)}
                      >
                        <span
                          className={cn(
                            "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                            rankBadgeClass,
                          )}
                        >
                          {idx + 1}
                        </span>
                        <span
                          className="px-1.5 py-0.5 rounded-md text-[10px] font-medium text-white/90 truncate min-w-0 inline-flex items-center gap-1"
                          style={{ backgroundColor: item.color }}
                        >
                          <CountryFlag
                            country={item.countryCode}
                            className="h-3 w-4 shrink-0"
                          />
                          <span className="truncate">{item.name}</span>
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Middle: Interactive proxy node list (matches neko-master interactive-proxy-stats.tsx) */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-4">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.proxies.title")}
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3">
            <ScrollArea className="h-[280px] pr-3">
              <div className="space-y-2">
                {chartData.map((item) => {
                  const percentage =
                    totalTraffic > 0 ? (item.value / totalTraffic) * 100 : 0;
                  const barPercent = (item.value / maxTotal) * 100;
                  const isSelected = selectedProxy === item.rawName;
                  const badgeColor =
                    item.rank === 0
                      ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400"
                      : item.rank === 1
                        ? "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                        : item.rank === 2
                          ? "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400"
                          : "bg-muted text-muted-foreground";
                  return (
                    <button
                      key={item.rawName}
                      type="button"
                      onClick={() => setSelectedProxy(item.rawName)}
                      className={cn(
                        "w-full p-2.5 rounded-xl border text-left transition-all duration-200 overflow-hidden cursor-pointer",
                        isSelected
                          ? "border-primary bg-primary/5 ring-1 ring-primary/20"
                          : "border-border/50 bg-card/50 hover:bg-card hover:border-primary/30",
                      )}
                    >
                      <div className="flex items-center gap-2 mb-1.5 min-w-0">
                        <span
                          className={cn(
                            "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                            badgeColor,
                          )}
                        >
                          {item.rank + 1}
                        </span>
                        <CountryFlag
                          country={item.countryCode}
                          className="h-3.5 w-5 shrink-0"
                        />
                        <span
                          className="flex-1 text-sm font-medium truncate min-w-0"
                          title={item.rawName}
                        >
                          {item.name}
                        </span>
                        <span className="text-sm font-bold tabular-nums shrink-0 whitespace-nowrap ml-auto">
                          {formatBytes(item.value)}
                        </span>
                      </div>

                      <div className="pl-7 space-y-1">
                        <div className="h-1.5 rounded-full bg-muted overflow-hidden flex">
                          <div
                            className="h-full bg-chart-1"
                            style={{
                              width: `${item.value > 0 ? (item.download / item.value) * barPercent : 0}%`,
                            }}
                          />
                          <div
                            className="h-full bg-chart-3"
                            style={{
                              width: `${item.value > 0 ? (item.upload / item.value) * barPercent : 0}%`,
                            }}
                          />
                        </div>
                        <div className="grid grid-cols-1 min-[300px]:grid-cols-[1fr_auto] gap-x-2 gap-y-0.5 text-xs text-muted-foreground">
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <span className="text-chart-1 whitespace-nowrap tabular-nums">
                              ↓ {formatBytes(item.download)}
                            </span>
                            <span className="text-chart-3 whitespace-nowrap tabular-nums">
                              ↑ {formatBytes(item.upload)}
                            </span>
                            <span className="flex items-center gap-1 tabular-nums">
                              <Link2 className="w-3 h-3" />
                              {formatNumber(item.connections)}
                            </span>
                          </div>
                          <span className="tabular-nums text-right">
                            {percentage.toFixed(1)}%
                          </span>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Right: Top domains for selected proxy */}
        <Card className="min-w-0 md:col-span-2 xl:col-span-5">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
                <BarChart3 className="h-4 w-4" />
                {t("traffic.domains.title")}
              </CardTitle>
              {selectedProxyData && (
                <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground truncate max-w-[180px]">
                  <CountryFlag
                    country={selectedProxyData.countryCode}
                    className="h-3.5 w-5 shrink-0"
                  />
                  <span className="truncate">{selectedProxyData.name}</span>
                </span>
              )}
            </div>
          </CardHeader>
          <CardContent className="pt-0">
            {detailLoading ? (
              <InsightChartSkeleton />
            ) : domainChartData.length === 0 ? (
              <div className="h-[280px] rounded-xl border border-dashed border-border/60 bg-card/30 px-4 py-5 flex flex-col items-center justify-center text-center">
                <BarChart3 className="h-5 w-5 text-muted-foreground/70 mb-2" />
                <p className="text-sm font-medium text-muted-foreground">
                  {t("traffic.domains.noData")}
                </p>
              </div>
            ) : (
              <div className="h-[280px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={domainChartData}
                    layout="vertical"
                    margin={PROXY_BAR_MARGIN}
                  >
                    <XAxis type="number" hide />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={120}
                      tick={PROXY_Y_TICK}
                      tickLine={false}
                      axisLine={false}
                    />
                    <RechartsTooltip
                      cursor={PROXY_TOOLTIP_CURSOR}
                      content={({ active, payload }) => {
                        if (!active || !payload?.length) return null;
                        const item = payload[0].payload as (typeof domainChartData)[number];
                        return (
                          <div className="bg-background border border-border p-3 rounded-lg shadow-lg min-w-[160px]">
                            <div className="flex items-center gap-2 mb-2 pb-2 border-b border-border/50">
                              <Favicon domain={item.fullName} size="sm" />
                              <span
                                className="font-medium text-sm truncate max-w-[180px]"
                                title={item.fullName}
                              >
                                {item.fullName}
                              </span>
                            </div>
                            <div className="space-y-1.5 text-xs tabular-nums">
                              <div className="flex justify-between items-center">
                                <span className="text-muted-foreground">
                                  {t("traffic.proxies.total")}
                                </span>
                                <span className="font-semibold">
                                  {formatBytes(item.total)}
                                </span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-1">
                                  {t("traffic.proxies.download")}
                                </span>
                                <span>{formatBytes(item.download)}</span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-3">
                                  {t("traffic.proxies.upload")}
                                </span>
                                <span>{formatBytes(item.upload)}</span>
                              </div>
                              <div className="flex justify-between items-center pt-1 border-t border-border/50">
                                <span className="text-muted-foreground">
                                  {t("traffic.proxies.connections")}
                                </span>
                                <span>{formatNumber(item.connections)}</span>
                              </div>
                            </div>
                          </div>
                        );
                      }}
                    />
                    <Bar
                      dataKey="total"
                      radius={PROXY_BAR_RADIUS}
                      maxBarSize={24}
                      isAnimationActive={false}
                    >
                      {domainChartData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} />
                      ))}
                      <LabelList
                        dataKey="total"
                        position="right"
                        content={renderTrafficBarLabel}
                      />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom drill-down tabs (simplified TabsList matching neko-master) */}
      {selectedProxy && (
        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList className="glass">
            <TabsTrigger value="domains">
              {t("traffic.domains.domainList")}
            </TabsTrigger>
            <TabsTrigger value="ips">
              {t("traffic.domains.ipList")}
            </TabsTrigger>
          </TabsList>
          <TabsContent value="domains" className="mt-4">
            <DomainStatsTable
              domains={proxyDomains}
              loading={detailLoading}
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              sourceChain={selectedProxy}
              richExpand
              showProxyColumn={false}
              showProxyTrafficInExpand={false}
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedProxy}
              exportName={selectedProxyData?.name || "proxy"}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
          <TabsContent value="ips" className="mt-4">
            <IPStatsTable
              ips={proxyIPs}
              loading={detailLoading}
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              sourceChain={selectedProxy}
              richExpand
              showProxyColumn={false}
              showProxyTrafficInExpand={false}
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedProxy}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}
