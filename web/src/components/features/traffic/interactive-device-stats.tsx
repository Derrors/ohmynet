/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/devices/interactive-device-stats.tsx
 * Enhanced (M2b §4.3): merges /api/devices on the frontend using canonical netip
 * IP matching (IPv4 & compressed IPv6), displays device names alongside IPs,
 * searches by both device name and IP, supports admin inline "Name this device",
 * and links directly to /devices.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  BarChart3,
  ExternalLink,
  Link2,
  Search,
  Smartphone,
  Tag,
} from "lucide-react";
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
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { InsightChartSkeleton } from "@/components/ui/insight-skeleton";
import { DomainStatsTable } from "./domain-stats-table";
import { IPStatsTable } from "./ip-stats-table";
import { DeviceAssignDialog } from "./device-assign-dialog";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { useAuth } from "@/lib/auth";
import {
  matchesDeviceSearch,
  normalizeIP,
  resolveDeviceByIP,
} from "@/lib/device-ip";
import { trafficApi } from "@/lib/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useTrafficWebSocket } from "@/lib/use-traffic-ws";
import {
  getDeviceDomainsQueryKey,
  getDeviceIPsQueryKey,
} from "@/lib/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/query-config";
import { COLORS, type PageSize } from "@/lib/stats-utils";
import type {
  DeviceDTO,
  DeviceKind,
  DeviceStats,
  StatsSummary,
  TimeRange,
} from "@/lib/traffic-types";

interface InteractiveDeviceStatsProps {
  data: DeviceStats[];
  managedDevices: DeviceDTO[];
  allowedKinds: DeviceKind[];
  deviceIPMap: ReadonlyMap<string, DeviceDTO>;
  initialSelectedIP?: string | null;
  activeInstanceId?: string;
  timeRange?: TimeRange;
  backendStatus?: "healthy" | "unhealthy" | "unknown";
  autoRefresh?: boolean;
}

const DEVICE_DETAIL_WS_MIN_PUSH_MS = 3_000;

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

export function InteractiveDeviceStats({
  data,
  managedDevices,
  allowedKinds,
  deviceIPMap,
  initialSelectedIP,
  activeInstanceId,
  timeRange,
  backendStatus,
  autoRefresh = true,
}: InteractiveDeviceStatsProps) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const queryClient = useQueryClient();
  const detailTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const [search, setSearch] = useState("");
  const [selectedDeviceIP, setSelectedDeviceIP] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState("domains");
  const [detailPageSize, setDetailPageSize] = useState<PageSize>(10);
  const [assignIP, setAssignIP] = useState<string | null>(null);

  const chartData = useMemo(() => {
    if (!data) return [];
    return data.map((row, index) => {
      const matched = resolveDeviceByIP(row.sourceIP, deviceIPMap);
      return {
        name: matched ? matched.name : row.sourceIP,
        rawIP: row.sourceIP,
        device: matched,
        value: row.totalDownload + row.totalUpload,
        download: row.totalDownload,
        upload: row.totalUpload,
        connections: row.totalConnections,
        color: COLORS[index % COLORS.length],
        rank: index,
      };
    });
  }, [data, deviceIPMap]);

  const filteredData = useMemo(() => {
    if (!search.trim()) return chartData;
    return chartData.filter((item) =>
      matchesDeviceSearch(item.rawIP, search, deviceIPMap),
    );
  }, [chartData, search, deviceIPMap]);

  const totalTraffic = useMemo(
    () => Math.max(1, chartData.reduce((sum, item) => sum + item.value, 0)),
    [chartData],
  );
  const maxTotal = useMemo(
    () =>
      filteredData.length
        ? Math.max(1, ...filteredData.map((d) => d.value))
        : 1,
    [filteredData],
  );

  // 支持从 /devices 页面携带 ?ip=... 跳转并默认选中该设备
  useEffect(() => {
    if (chartData.length === 0) {
      setSelectedDeviceIP(null);
      return;
    }
    if (initialSelectedIP) {
      const wantNorm = normalizeIP(initialSelectedIP);
      const found = chartData.find(
        (item) => normalizeIP(item.rawIP) === wantNorm,
      );
      if (found) {
        setSelectedDeviceIP(found.rawIP);
        return;
      }
    }
    const exists =
      !!selectedDeviceIP &&
      chartData.some((item) => item.rawIP === selectedDeviceIP);
    if (!exists) {
      setSelectedDeviceIP(chartData[0].rawIP);
    }
  }, [chartData, selectedDeviceIP, initialSelectedIP]);

  const wsDetailEnabled =
    autoRefresh && !!activeInstanceId && !!selectedDeviceIP;
  const { status: wsDetailStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: detailTimeRange,
    minPushIntervalMs: DEVICE_DETAIL_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeDeviceDetails: wsDetailEnabled,
    deviceSourceIP: selectedDeviceIP ?? undefined,
    deviceDetailLimit: 5000,
    enabled: wsDetailEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (
          !selectedDeviceIP ||
          stats.deviceDetailSourceIP !== selectedDeviceIP
        ) {
          return;
        }
        if (stats.deviceDomains) {
          queryClient.setQueryData(
            getDeviceDomainsQueryKey(
              selectedDeviceIP,
              activeInstanceId,
              detailTimeRange,
            ),
            stats.deviceDomains,
          );
        }
        if (stats.deviceIPs) {
          queryClient.setQueryData(
            getDeviceIPsQueryKey(
              selectedDeviceIP,
              activeInstanceId,
              detailTimeRange,
            ),
            stats.deviceIPs,
          );
        }
      },
      [selectedDeviceIP, activeInstanceId, detailTimeRange, queryClient],
    ),
  });

  const domainsQuery = useQuery({
    queryKey: getDeviceDomainsQueryKey(
      selectedDeviceIP,
      activeInstanceId,
      detailTimeRange,
    ),
    queryFn: () =>
      trafficApi.getDeviceDomains(
        selectedDeviceIP!,
        activeInstanceId,
        detailTimeRange,
      ),
    enabled:
      !!selectedDeviceIP &&
      !!activeInstanceId &&
      (!wsDetailEnabled || wsDetailStatus !== "connected"),
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ipsQuery = useQuery({
    queryKey: getDeviceIPsQueryKey(
      selectedDeviceIP,
      activeInstanceId,
      detailTimeRange,
    ),
    queryFn: () =>
      trafficApi.getDeviceIPs(
        selectedDeviceIP!,
        activeInstanceId,
        detailTimeRange,
      ),
    enabled:
      !!selectedDeviceIP &&
      !!activeInstanceId &&
      (!wsDetailEnabled || wsDetailStatus !== "connected"),
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const deviceDomains = useMemo(
    () => domainsQuery.data ?? [],
    [domainsQuery.data],
  );
  const deviceIPs = useMemo(() => ipsQuery.data ?? [], [ipsQuery.data]);
  const detailLoading =
    !!selectedDeviceIP &&
    (domainsQuery.isLoading || ipsQuery.isLoading) &&
    deviceDomains.length === 0 &&
    deviceIPs.length === 0;

  const selectedData = useMemo(
    () => chartData.find((d) => d.rawIP === selectedDeviceIP),
    [chartData, selectedDeviceIP],
  );

  const domainChartData = useMemo(
    () =>
      [...deviceDomains]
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
    [deviceDomains],
  );

  if (chartData.length === 0) {
    return (
      <Card className="border-dashed border-border/60">
        <CardContent className="py-16 text-center space-y-3">
          <Smartphone className="w-10 h-10 text-muted-foreground/40 mx-auto" />
          <div>
            <p className="text-sm font-medium text-muted-foreground">
              {t("traffic.devices.noData")}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {backendStatus === "unhealthy"
                ? t("traffic.toolbar.backendUnavailableHint")
                : t("traffic.devices.noDataHint")}
            </p>
          </div>
          <Button asChild variant="outline" size="sm" className="gap-1.5">
            <Link to="/devices">
              <ExternalLink className="h-3.5 w-3.5" />
              {t("traffic.devices.manageDevices")}
            </Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-6">
        {/* Left: Donut Distribution */}
        <Card className="md:col-span-1 xl:col-span-3 border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.devices.distribution")}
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
                      if (item?.rawIP) setSelectedDeviceIP(item.rawIP);
                    }}
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.rawIP}
                        fill={entry.color}
                        opacity={
                          !selectedDeviceIP || selectedDeviceIP === entry.rawIP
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
                  key={item.rawIP}
                  type="button"
                  onClick={() => setSelectedDeviceIP(item.rawIP)}
                  title={
                    item.device ? `${item.device.name} (${item.rawIP})` : item.rawIP
                  }
                  className={cn(
                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg text-xs transition-colors cursor-pointer",
                    selectedDeviceIP === item.rawIP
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

        {/* Middle: Device List with Search + Inline Naming + Manage Link */}
        <Card className="md:col-span-1 xl:col-span-4 border-border/50">
          <CardHeader className="pb-2 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
                <Smartphone className="w-4 h-4" />
                {t("traffic.devices.deviceList")} ({filteredData.length})
              </CardTitle>
              <Button
                asChild
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-xs gap-1"
              >
                <Link to="/devices">
                  {t("traffic.devices.manageDevices")}
                  <ExternalLink className="h-3 w-3" />
                </Link>
              </Button>
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("traffic.devices.searchPlaceholder")}
                className="h-8 pl-8 text-xs bg-secondary/40"
              />
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[310px] px-4 pb-4">
              {filteredData.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  {t("traffic.devices.noSearchMatch")}
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredData.map((item) => {
                    const active = selectedDeviceIP === item.rawIP;
                    const pct = (item.value / maxTotal) * 100;
                    return (
                      <div
                        key={item.rawIP}
                        role="button"
                        tabIndex={0}
                        onClick={() => setSelectedDeviceIP(item.rawIP)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedDeviceIP(item.rawIP);
                          }
                        }}
                        title={
                          item.device
                            ? `${item.device.name} (${item.rawIP})`
                            : item.rawIP
                        }
                        className={cn(
                          "w-full text-left p-2.5 rounded-xl border transition-all cursor-pointer",
                          active
                            ? "border-primary/50 bg-primary/8 shadow-xs"
                            : "border-border/50 bg-card/50 hover:bg-card",
                        )}
                      >
                        <div className="flex items-start justify-between gap-2 mb-1">
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="text-sm font-medium truncate">
                                {item.name}
                              </span>
                              {item.device && (
                                <Badge
                                  variant="secondary"
                                  className="text-[10px] px-1.5 py-0 h-4 shrink-0"
                                >
                                  {t(`devicesPage.kinds.${item.device.kind}`)}
                                </Badge>
                              )}
                            </div>
                            {item.device && (
                              <p className="text-[11px] font-mono text-muted-foreground truncate">
                                {item.rawIP}
                              </p>
                            )}
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <span className="text-sm font-bold tabular-nums">
                              {formatBytes(item.value)}
                            </span>
                            {isAdmin && !item.device && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="h-6 px-2 text-[11px] gap-1"
                                title={t("traffic.devices.nameDevice")}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setAssignIP(item.rawIP);
                                }}
                              >
                                <Tag className="h-3 w-3" />
                                <span className="hidden sm:inline">
                                  {t("traffic.devices.nameDevice")}
                                </span>
                              </Button>
                            )}
                          </div>
                        </div>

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
                      </div>
                    );
                  })}
                </div>
              )}
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Right: Top domains for selected device */}
        <Card className="md:col-span-2 xl:col-span-5 border-border/50">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
              <BarChart3 className="w-4 h-4" />
              <span className="truncate">
                {t("traffic.devices.topDomains")}
                {selectedData
                  ? ` · ${selectedData.device ? `${selectedData.device.name} (${selectedData.rawIP})` : selectedData.rawIP}`
                  : ""}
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

      {/* Bottom drill-down tables */}
      {selectedDeviceIP && (
        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList>
            <TabsTrigger value="domains">
              {t("traffic.domains.domainList")} ({deviceDomains.length})
            </TabsTrigger>
            <TabsTrigger value="ips">
              {t("traffic.domains.ipList")} ({deviceIPs.length})
            </TabsTrigger>
          </TabsList>
          <TabsContent value="domains" className="mt-4">
            <DomainStatsTable
              domains={deviceDomains}
              loading={detailLoading}
              title={
                selectedData?.device
                  ? `${selectedData.device.name} (${selectedDeviceIP})`
                  : selectedDeviceIP
              }
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              sourceIP={selectedDeviceIP}
              richExpand
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedDeviceIP}
              exportName={selectedData?.name || selectedDeviceIP}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
          <TabsContent value="ips" className="mt-4">
            <IPStatsTable
              ips={deviceIPs}
              loading={detailLoading}
              title={
                selectedData?.device
                  ? `${selectedData.device.name} (${selectedDeviceIP})`
                  : selectedDeviceIP
              }
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              sourceIP={selectedDeviceIP}
              richExpand
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedDeviceIP}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
        </Tabs>
      )}

      <DeviceAssignDialog
        open={assignIP !== null}
        onOpenChange={(open) => {
          if (!open) setAssignIP(null);
        }}
        sourceIP={assignIP}
        devices={managedDevices}
        allowedKinds={allowedKinds}
      />
    </div>
  );
}
