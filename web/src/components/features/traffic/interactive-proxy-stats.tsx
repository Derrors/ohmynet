/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/proxies/interactive-proxy-stats.tsx
 * Adapted: enriches proxy cards with read-only mihomo gateway proxy/provider info (M2b §6).
 */

import { useCallback, useEffect, useMemo, useState } from "react";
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
import { Badge } from "@/components/ui/badge";
import { CountryFlag } from "@/components/common/country-flag";
import {
  extractCountryCodeFromText,
  stripLeadingFlagEmoji,
} from "@/lib/country-code";
import {
  InsightChartSkeleton,
  InsightThreePanelSkeleton,
} from "@/components/ui/insight-skeleton";
import { DomainStatsTable } from "./domain-stats-table";
import { IPStatsTable } from "./ip-stats-table";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useTrafficWebSocket } from "@/lib/use-traffic-ws";
import {
  getProxiesQueryKey,
  getProxyDomainsQueryKey,
  getProxyIPsQueryKey,
} from "@/lib/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/query-config";
import { COLORS, type PageSize } from "@/lib/stats-utils";
import type {
  DeviceDTO,
  ProxyStats,
  StatsSummary,
  TimeRange,
} from "@/lib/traffic-types";

interface InteractiveProxyStatsProps {
  data?: ProxyStats[];
  activeInstanceId?: string;
  gatewayEnabled?: boolean;
  timeRange?: TimeRange;
  backendStatus?: "healthy" | "unhealthy" | "unknown";
  autoRefresh?: boolean;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
}

const PROXY_DETAIL_WS_MIN_PUSH_MS = 3_000;

function normalizeProxyName(name: string): string {
  const normalized = name
    .trim()
    .replace(/^\["?/, "")
    .replace(/"?\]$/, "");
  const parts = normalized
    .split(">")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts[0] || normalized;
}

function simplifyProxyName(name: string): string {
  if (!name) return "DIRECT";
  return stripLeadingFlagEmoji(normalizeProxyName(name));
}

function getProxyCountryCode(name: string): string {
  const cleaned = normalizeProxyName(name);
  if (cleaned === "DIRECT" || cleaned === "Direct") return "DIRECT";
  return extractCountryCodeFromText(cleaned) ?? "UNKNOWN";
}

function renderBarLabel(props: {
  x?: number | string;
  y?: number | string;
  width?: number | string;
  height?: number | string;
  value?: number | string | boolean | null;
}) {
  const x = Number(props.x ?? 0);
  const y = Number(props.y ?? 0);
  const width = Number(props.width ?? 0);
  const height = Number(props.height ?? 0);
  const value = Number(props.value ?? 0);
  return (
    <text
      x={x + width + 6}
      y={y + height / 2}
      fill="currentColor"
      fontSize={11}
      dominantBaseline="central"
      textAnchor="start"
      style={{ fontVariantNumeric: "tabular-nums" }}
    >
      {formatBytes(value, 0)}
    </text>
  );
}

export function InteractiveProxyStats({
  data,
  activeInstanceId,
  gatewayEnabled = true,
  timeRange,
  backendStatus,
  autoRefresh = true,
  deviceIPMap,
}: InteractiveProxyStatsProps) {
  const { t } = useTranslation();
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

  // 只读 gateway /proxies + /providers/proxies（10s 后端缓存），仅对启用中的实例查询
  const gatewayProxiesQuery = useQuery({
    queryKey: ["gateway", "proxies", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayProxies(activeInstanceId!),
    enabled: !!activeInstanceId && gatewayEnabled,
    staleTime: 60_000,
    retry: false,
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
        const gwNode = gatewayProxiesQuery.data?.proxies?.[cleanRaw];
        const latestDelay = gwNode?.history?.length
          ? gwNode.history[gwNode.history.length - 1]?.delay
          : undefined;
        return {
          name: simplifyProxyName(proxy.chain),
          rawName: proxy.chain,
          cleanName: cleanRaw,
          value: proxy.totalDownload + proxy.totalUpload,
          download: proxy.totalDownload,
          upload: proxy.totalUpload,
          connections: proxy.totalConnections,
          color: COLORS[index % COLORS.length],
          countryCode: getProxyCountryCode(proxy.chain),
          gwType: gwNode?.type,
          gwNow: gwNode?.now,
          gwDelay: latestDelay,
          rank: index,
        };
      }),
    [proxyData, gatewayProxiesQuery.data],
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

  const wsDetailEnabled =
    autoRefresh && !!activeInstanceId && !!selectedProxy;
  const { status: wsDetailStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: stableTimeRange,
    minPushIntervalMs: PROXY_DETAIL_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeProxyDetails: wsDetailEnabled,
    proxyChain: selectedProxy ?? undefined,
    proxyDetailLimit: 5000,
    enabled: wsDetailEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (!selectedProxy || stats.proxyDetailChain !== selectedProxy) return;
        if (stats.proxyDomains) {
          queryClient.setQueryData(
            getProxyDomainsQueryKey(
              selectedProxy,
              activeInstanceId,
              stableTimeRange,
            ),
            stats.proxyDomains,
          );
        }
        if (stats.proxyIPs) {
          queryClient.setQueryData(
            getProxyIPsQueryKey(
              selectedProxy,
              activeInstanceId,
              stableTimeRange,
            ),
            stats.proxyIPs,
          );
        }
      },
      [selectedProxy, activeInstanceId, stableTimeRange, queryClient],
    ),
  });

  const domainsQuery = useQuery({
    queryKey: getProxyDomainsQueryKey(
      selectedProxy,
      activeInstanceId,
      stableTimeRange,
    ),
    queryFn: () =>
      trafficApi.getProxyDomains(
        selectedProxy!,
        activeInstanceId,
        stableTimeRange,
      ),
    enabled:
      !!selectedProxy &&
      !!activeInstanceId &&
      (!wsDetailEnabled || wsDetailStatus !== "connected"),
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ipsQuery = useQuery({
    queryKey: getProxyIPsQueryKey(
      selectedProxy,
      activeInstanceId,
      stableTimeRange,
    ),
    queryFn: () =>
      trafficApi.getProxyIPs(selectedProxy!, activeInstanceId, stableTimeRange),
    enabled:
      !!selectedProxy &&
      !!activeInstanceId &&
      (!wsDetailEnabled || wsDetailStatus !== "connected"),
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
            d.domain.length > 26 ? `${d.domain.slice(0, 23)}...` : d.domain,
          fullName: d.domain,
          total: d.totalDownload + d.totalUpload,
          color: COLORS[i % COLORS.length],
        })),
    [proxyDomains],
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
        {/* Left: Donut distribution */}
        <Card className="md:col-span-1 xl:col-span-3 border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.proxies.distribution")}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="h-[190px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={78}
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
                        opacity={
                          !selectedProxy || selectedProxy === entry.rawName
                            ? 1
                            : 0.45
                        }
                        className="cursor-pointer"
                      />
                    ))}
                  </Pie>
                  <RechartsTooltip
                    formatter={(value) => formatBytes(Number(value))}
                    contentStyle={{
                      backgroundColor: "var(--popover)",
                      border: "1px solid var(--border)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="space-y-1.5">
              {chartData.slice(0, 4).map((item) => (
                <button
                  key={item.rawName}
                  type="button"
                  onClick={() => setSelectedProxy(item.rawName)}
                  className={cn(
                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg text-xs transition-colors cursor-pointer",
                    selectedProxy === item.rawName
                      ? "bg-primary/10 text-primary font-medium"
                      : "hover:bg-muted/60 text-muted-foreground",
                  )}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: item.color }}
                    />
                    <span className="truncate">{item.name}</span>
                  </span>
                  <span className="tabular-nums shrink-0">
                    {((item.value / totalTraffic) * 100).toFixed(1)}%
                  </span>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Middle: Interactive proxy node list */}
        <Card className="md:col-span-1 xl:col-span-4 border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
              <Waypoints className="w-4 h-4" />
              {t("traffic.proxies.proxyNodes")} ({chartData.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[340px] px-4 pb-4">
              <div className="space-y-2">
                {chartData.map((item) => {
                  const active = selectedProxy === item.rawName;
                  const pct = (item.value / maxTotal) * 100;
                  return (
                    <button
                      key={item.rawName}
                      type="button"
                      onClick={() => setSelectedProxy(item.rawName)}
                      className={cn(
                        "w-full text-left p-2.5 rounded-xl border transition-all cursor-pointer",
                        active
                          ? "border-primary/50 bg-primary/8 shadow-xs"
                          : "border-border/50 bg-card/50 hover:bg-card",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <div className="flex items-center gap-2 min-w-0">
                          <CountryFlag
                            country={item.countryCode}
                            className="h-3.5 w-5"
                          />
                          <span
                            className="text-sm font-medium truncate"
                            title={item.rawName}
                          >
                            {item.name}
                          </span>
                        </div>
                        <span className="text-sm font-bold tabular-nums shrink-0">
                          {formatBytes(item.value)}
                        </span>
                      </div>

                      {(item.gwType || item.gwNow || item.gwDelay) && (
                        <div className="flex items-center gap-1.5 flex-wrap mb-1.5">
                          {item.gwType && (
                            <Badge
                              variant="secondary"
                              className="text-[10px] px-1.5 py-0 h-4"
                            >
                              {item.gwType}
                            </Badge>
                          )}
                          {item.gwNow && (
                            <Badge
                              variant="outline"
                              className="text-[10px] px-1.5 py-0 h-4 max-w-[140px] truncate"
                            >
                              → {item.gwNow}
                            </Badge>
                          )}
                          {typeof item.gwDelay === "number" &&
                            item.gwDelay > 0 && (
                              <span className="text-[10px] font-mono text-emerald-600 dark:text-emerald-400">
                                {item.gwDelay}ms
                              </span>
                            )}
                        </div>
                      )}

                      <div className="h-1.5 rounded-full bg-muted overflow-hidden mb-1">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${pct}%`,
                            backgroundColor: item.color,
                          }}
                        />
                      </div>
                      <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                        <div className="flex items-center gap-2">
                          <span className="text-blue-500">
                            ↓ {formatBytes(item.download)}
                          </span>
                          <span className="text-purple-500">
                            ↑ {formatBytes(item.upload)}
                          </span>
                        </div>
                        <span className="inline-flex items-center gap-1">
                          <Link2 className="w-3 h-3" />
                          {formatNumber(item.connections)}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Right: Top domains for selected proxy */}
        <Card className="md:col-span-2 xl:col-span-5 border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
              <BarChart3 className="w-4 h-4" />
              <span className="truncate">
                {t("traffic.proxies.topDomains")}
                {selectedProxyData ? ` · ${selectedProxyData.name}` : ""}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            {detailLoading ? (
              <InsightChartSkeleton />
            ) : domainChartData.length === 0 ? (
              <div className="h-[300px] flex items-center justify-center text-sm text-muted-foreground">
                {t("traffic.domains.noData")}
              </div>
            ) : (
              <div className="h-[310px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={domainChartData}
                    layout="vertical"
                    margin={{ top: 4, right: 64, left: 4, bottom: 4 }}
                  >
                    <XAxis type="number" hide />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={130}
                      tick={{ fontSize: 11, fill: "var(--muted-foreground)" }}
                      tickLine={false}
                      axisLine={false}
                    />
                    <RechartsTooltip
                      formatter={(val) => formatBytes(Number(val))}
                      contentStyle={{
                        backgroundColor: "var(--popover)",
                        border: "1px solid var(--border)",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="total" radius={[0, 4, 4, 0]} isAnimationActive={false}>
                      {domainChartData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} />
                      ))}
                      <LabelList content={renderBarLabel} />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom drill-down tabs: Domains & IPs */}
      {selectedProxy && (
        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList>
            <TabsTrigger value="domains">
              {t("traffic.domains.domainList")} ({proxyDomains.length})
            </TabsTrigger>
            <TabsTrigger value="ips">
              {t("traffic.domains.ipList")} ({proxyIPs.length})
            </TabsTrigger>
          </TabsList>
          <TabsContent value="domains" className="mt-4">
            <DomainStatsTable
              domains={proxyDomains}
              loading={detailLoading}
              title={selectedProxyData?.name}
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
              title={selectedProxyData?.name}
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
