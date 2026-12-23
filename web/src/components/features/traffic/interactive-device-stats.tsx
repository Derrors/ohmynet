/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/devices/interactive-device-stats.tsx
 * Enhanced: merges /api/devices on the frontend using canonical netip
 * IP matching (IPv4 & compressed IPv6), displays device names alongside IPs,
 * searches by both device name and IP, supports admin inline "Name this device",
 * and links directly to /devices.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import { Favicon } from "@/components/common/favicon";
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
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  isMatchingTrafficWsFrame,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { useSharedTrafficWsSubscription } from "@/lib/traffic-context";
import {
  getDeviceDomainsQueryKey,
  getDeviceIPsQueryKey,
} from "@/lib/queries/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import {
  applyWsQueryData,
  fetchWithWsPrecedence,
} from "@/lib/queries/ws-cache-guard";
import { type PageSize } from "@/lib/stats-utils";
import { useOptionalResolvedTheme } from "@/components/providers/theme-provider";
import { resolveChartPalette } from "@/lib/chart-palette";
import type {
  DeviceDTO,
  DeviceKind,
  DeviceStats,
  StatsSummary,
  TimeRange,
} from "@/lib/api/traffic-types";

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

const DEVICE_BAR_MARGIN = { left: 0, right: 60, top: 5, bottom: 5 };
const DEVICE_Y_TICK = { fontSize: 11 };
const DEVICE_TOOLTIP_CURSOR = { fill: "rgba(128, 128, 128, 0.1)" };
const DEVICE_BAR_RADIUS: [number, number, number, number] = [0, 4, 4, 0];

import { renderTrafficBarLabel } from "./traffic-bar-label";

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
  const palette = resolveChartPalette(useOptionalResolvedTheme());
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
        color: palette.series[index % palette.series.length],
        rank: index,
      };
    });
  }, [data, deviceIPMap, palette.series]);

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

  const domainsQueryKey = useMemo(
    () =>
      getDeviceDomainsQueryKey(
        selectedDeviceIP,
        activeInstanceId,
        detailTimeRange,
      ),
    [selectedDeviceIP, activeInstanceId, detailTimeRange],
  );
  const ipsQueryKey = useMemo(
    () =>
      getDeviceIPsQueryKey(
        selectedDeviceIP,
        activeInstanceId,
        detailTimeRange,
      ),
    [selectedDeviceIP, activeInstanceId, detailTimeRange],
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
    autoRefresh && !!activeInstanceId && !!selectedDeviceIP;
  const handleDeviceDetailMessage = useCallback(
    (stats: StatsSummary, meta: TrafficWsFrameMeta) => {
      if (
        !selectedDeviceIP ||
        stats.deviceDetailSourceIP !== selectedDeviceIP
      ) {
        return;
      }
      if (
        !isMatchingTrafficWsFrame(
          meta,
          activeInstanceId,
          detailTimeRange,
          stats.instance?.id,
        )
      ) {
        return;
      }
      if (stats.deviceDomains) {
        const key = getDeviceDomainsQueryKey(
          selectedDeviceIP,
          activeInstanceId,
          detailTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.deviceDomains);
        const keyStr = JSON.stringify(key);
        if (keyStr === domainsKeyStrRef.current) {
          setWsSyncedDomainsKey(keyStr);
        }
      }
      if (stats.deviceIPs) {
        const key = getDeviceIPsQueryKey(
          selectedDeviceIP,
          activeInstanceId,
          detailTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.deviceIPs);
        const keyStr = JSON.stringify(key);
        if (keyStr === ipsKeyStrRef.current) {
          setWsSyncedIPsKey(keyStr);
        }
      }
    },
    [selectedDeviceIP, activeInstanceId, detailTimeRange, queryClient],
  );
  const wsDetailStatus = useSharedTrafficWsSubscription(
    "deviceDetails",
    wsDetailEnabled,
    {
      includeDeviceDetails: wsDetailEnabled,
      deviceSourceIP: selectedDeviceIP ?? undefined,
      deviceDetailLimit: 5000,
    },
    handleDeviceDetailMessage,
    {
      expectedInstance: activeInstanceId,
      expectedRange: detailTimeRange,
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
        trafficApi.getDeviceDomains(
          selectedDeviceIP!,
          activeInstanceId,
          detailTimeRange,
        ),
      ),
    enabled: !!selectedDeviceIP && !!activeInstanceId && !domainsWsSynced,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ipsQuery = useQuery({
    queryKey: ipsQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, ipsQueryKey, () =>
        trafficApi.getDeviceIPs(
          selectedDeviceIP!,
          activeInstanceId,
          detailTimeRange,
        ),
      ),
    enabled: !!selectedDeviceIP && !!activeInstanceId && !ipsWsSynced,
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
            d.domain.length > 25 ? `${d.domain.slice(0, 22)}...` : d.domain,
          fullName: d.domain,
          total: d.totalDownload + d.totalUpload,
          download: d.totalDownload,
          upload: d.totalUpload,
          connections: d.totalConnections,
          color: palette.series[i % palette.series.length],
        })),
    [deviceDomains, palette.series],
  );

  const topDevices = useMemo(
    () => [...chartData].sort((a, b) => b.value - a.value).slice(0, 4),
    [chartData],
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
        {/* Left: Donut Distribution (matches neko-master interactive-device-stats.tsx) */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-3">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.devices.title")}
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
                      if (item?.rawIP) setSelectedDeviceIP(item.rawIP);
                    }}
                  >
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.rawIP}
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
                          <p className="font-medium text-sm mb-1">{item.name}</p>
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

            {topDevices.length > 0 && (
              <div className="mt-2">
                <p className="text-[10px] text-muted-foreground uppercase tracking-wider text-center">
                  Top 4
                </p>
                <div className="mt-1 space-y-1.5">
                  {topDevices.map((item, idx) => {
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
                        key={item.rawIP}
                        title={
                          item.device
                            ? `${item.device.name} (${item.rawIP})`
                            : item.rawIP
                        }
                        className="flex items-center gap-1.5 min-w-0 cursor-pointer"
                        onClick={() => setSelectedDeviceIP(item.rawIP)}
                      >
                        <span
                          className={cn(
                            "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                            rankBadgeClass,
                          )}
                        >
                          {idx + 1}
                        </span>
                        <div
                          className="px-1.5 py-0.5 rounded-md text-[10px] font-medium text-white/90 truncate min-w-0 max-w-[140px] flex items-center gap-1"
                          style={{ backgroundColor: item.color }}
                        >
                          <span className="truncate">{item.name}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Middle: Device List with Search + Inline Naming + Manage Link */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-4">
          <CardHeader className="pb-2 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
                {t("traffic.devices.title")}
              </CardTitle>
              <Button
                asChild
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-xs gap-1 text-muted-foreground hover:text-foreground"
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
                className="h-8 pl-8 text-xs bg-secondary/40 border-0"
              />
            </div>
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <ScrollArea className="h-[252px] pr-3">
              {filteredData.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  {t("traffic.devices.noSearchMatch")}
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredData.map((item) => {
                    const percentage =
                      totalTraffic > 0 ? (item.value / totalTraffic) * 100 : 0;
                    const barPercent = (item.value / maxTotal) * 100;
                    const isSelected = selectedDeviceIP === item.rawIP;
                    const badgeColor =
                      item.rank === 0
                        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400"
                        : item.rank === 1
                          ? "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                          : item.rank === 2
                            ? "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400"
                            : "bg-muted text-muted-foreground";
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
                          <div className="flex items-center gap-1.5 shrink-0 ml-auto">
                            <span className="text-sm font-bold tabular-nums whitespace-nowrap">
                              {formatBytes(item.value)}
                            </span>
                            {isAdmin && !item.device && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="h-6 w-6 text-muted-foreground hover:text-primary"
                                aria-label={t("traffic.devices.nameDevice")}
                                title={t("traffic.devices.nameDevice")}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setAssignIP(item.rawIP);
                                }}
                              >
                                <Tag className="h-3.5 w-3.5" />
                              </Button>
                            )}
                          </div>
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
                          <div className="flex flex-wrap items-center justify-between gap-1 text-xs text-muted-foreground">
                            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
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
                            <span className="tabular-nums">
                              {percentage.toFixed(1)}%
                            </span>
                          </div>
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
        <Card className="min-w-0 md:col-span-2 xl:col-span-5">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
                <BarChart3 className="h-4 w-4" />
                {t("traffic.domains.title")}
              </CardTitle>
              {selectedData && (
                <span className="text-xs text-muted-foreground truncate max-w-[180px]">
                  {selectedData.device
                    ? `${selectedData.device.name} (${selectedData.rawIP})`
                    : selectedData.rawIP}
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
                    margin={DEVICE_BAR_MARGIN}
                  >
                    <XAxis type="number" hide />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={100}
                      tick={DEVICE_Y_TICK}
                      tickLine={false}
                      axisLine={false}
                    />
                    <RechartsTooltip
                      cursor={DEVICE_TOOLTIP_CURSOR}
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
                                  {t("traffic.devices.total")}
                                </span>
                                <span className="font-semibold">
                                  {formatBytes(item.total)}
                                </span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-1">
                                  {t("traffic.devices.download")}
                                </span>
                                <span>{formatBytes(item.download)}</span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-3">
                                  {t("traffic.devices.upload")}
                                </span>
                                <span>{formatBytes(item.upload)}</span>
                              </div>
                              <div className="flex justify-between items-center pt-1 border-t border-border/50">
                                <span className="text-muted-foreground">
                                  {t("traffic.devices.connections")}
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
                      radius={DEVICE_BAR_RADIUS}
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

      {/* Bottom drill-down tables (simplified TabsList matching neko-master) */}
      {selectedDeviceIP && (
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
              domains={deviceDomains}
              loading={detailLoading}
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
