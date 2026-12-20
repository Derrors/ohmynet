/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/rules/interactive-rule-stats.tsx
 */

import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BarChart3, Link2, Waypoints } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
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
import {
  InsightChartSkeleton,
  InsightThreePanelSkeleton,
} from "@/components/ui/insight-skeleton";
import { DomainStatsTable } from "./domain-stats-table";
import { IPStatsTable } from "./ip-stats-table";

// 规则链路流向图依赖 @xyflow/react，按需懒加载使 Recharts 与流程图各自独立加载
const UnifiedRuleChainFlow = lazy(() =>
  import("./rule-chain-flow").then((m) => ({
    default: m.UnifiedRuleChainFlow,
  })),
);
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  isMatchingTrafficWsFrame,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { useSharedTrafficWsSubscription } from "@/lib/traffic-context";
import {
  getRuleDomainsQueryKey,
  getRuleIPsQueryKey,
  getRulesQueryKey,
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
  RuleStats,
  StatsSummary,
  TimeRange,
} from "@/lib/api/traffic-types";

interface InteractiveRuleStatsProps {
  data?: RuleStats[];
  activeInstanceId?: string;
  gatewayEnabled?: boolean;
  timeRange?: TimeRange;
  backendStatus?: "healthy" | "unhealthy" | "unknown";
  autoRefresh?: boolean;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
}


const RULE_BAR_MARGIN = { top: 5, right: 60, left: 0, bottom: 5 };
const RULE_Y_TICK = { fontSize: 10, fill: "currentColor" };
const RULE_TOOLTIP_CURSOR = { fill: "rgba(128, 128, 128, 0.1)" };
const RULE_BAR_RADIUS: [number, number, number, number] = [0, 4, 4, 0];

interface RuleChartItem {
  name: string;
  rawName: string;
  value: number;
  download: number;
  upload: number;
  connections: number;
  finalProxy?: string;
  color: string;
  rank: number;
  hasTraffic: boolean;
}

import { renderTrafficBarLabel } from "./traffic-bar-label";

export function InteractiveRuleStats({
  data,
  activeInstanceId,
  gatewayEnabled = true,
  timeRange,
  backendStatus,
  autoRefresh = true,
  deviceIPMap,
}: InteractiveRuleStatsProps) {
  const { t } = useTranslation();
  const palette = resolveChartPalette(useOptionalResolvedTheme());
  const ruleXAxisTick = useMemo(
    () => ({ fill: palette.axis, fontSize: 10 }),
    [palette.axis],
  );
  const queryClient = useQueryClient();
  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const listQuery = useQuery({
    queryKey: getRulesQueryKey(activeInstanceId, 50, stableTimeRange),
    queryFn: () => trafficApi.getRules(activeInstanceId, 50, stableTimeRange),
    enabled: !data && !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
  });

  const gatewayRulesQuery = useQuery({
    queryKey: ["gateway", "rules", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayRules(activeInstanceId!),
    enabled: !!activeInstanceId && gatewayEnabled,
    staleTime: 60_000,
    retry: false,
  });

  const rulesData = useMemo(
    () => data ?? listQuery.data ?? [],
    [data, listQuery.data],
  );
  const listLoading = !data && listQuery.isLoading && !listQuery.data;

  const [selectedRule, setSelectedRule] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState("domains");
  const [detailPageSize, setDetailPageSize] = useState<PageSize>(10);

  const chartData = useMemo<RuleChartItem[]>(() => {
    const normalize = (name: string) => (name || "").trim();
    const seen = new Set<string>();
    const items: RuleChartItem[] = [];

    rulesData.forEach((rule, index) => {
      const name = normalize(rule.rule);
      if (!name) return;
      seen.add(name);
      items.push({
        name,
        rawName: name,
        value: rule.totalDownload + rule.totalUpload,
        download: rule.totalDownload,
        upload: rule.totalUpload,
        connections: rule.totalConnections,
        finalProxy: rule.finalProxy,
        color: palette.series[index % palette.series.length],
        rank: index,
        hasTraffic: true,
      });
    });

    // 补充只读 gateway /rules 中的零流量策略分组（与 neko-master 一致）
    if (gatewayRulesQuery.data?.rules) {
      for (const gwRule of gatewayRulesQuery.data.rules) {
        const proxyTarget = normalize(gwRule.proxy);
        if (!proxyTarget || seen.has(proxyTarget)) continue;
        seen.add(proxyTarget);
        items.push({
          name: proxyTarget,
          rawName: proxyTarget,
          value: 0,
          download: 0,
          upload: 0,
          connections: 0,
          finalProxy: proxyTarget,
          color: palette.axis,
          rank: items.length,
          hasTraffic: false,
        });
      }
    }

    return items;
  }, [rulesData, gatewayRulesQuery.data, palette.series, palette.axis]);

  const visibleRuleNames = useMemo(
    () => new Set(chartData.map((item) => item.rawName)),
    [chartData],
  );

  const trafficChartItems = useMemo(
    () => chartData.filter((item) => item.hasTraffic && item.value > 0),
    [chartData],
  );
  const totalTraffic = useMemo(
    () => Math.max(1, trafficChartItems.reduce((sum, i) => sum + i.value, 0)),
    [trafficChartItems],
  );
  const maxTotal = useMemo(
    () =>
      trafficChartItems.length
        ? Math.max(1, ...trafficChartItems.map((r) => r.value))
        : 1,
    [trafficChartItems],
  );

  useEffect(() => {
    if (chartData.length === 0) {
      setSelectedRule(null);
      return;
    }
    const exists =
      !!selectedRule && chartData.some((item) => item.rawName === selectedRule);
    if (!exists) {
      setSelectedRule(chartData[0].rawName);
    }
  }, [chartData, selectedRule]);

  const selectedRuleItem = useMemo(
    () => chartData.find((item) => item.rawName === selectedRule),
    [chartData, selectedRule],
  );

  const domainsQueryKey = useMemo(
    () => getRuleDomainsQueryKey(selectedRule, activeInstanceId, stableTimeRange),
    [selectedRule, activeInstanceId, stableTimeRange],
  );
  const ipsQueryKey = useMemo(
    () => getRuleIPsQueryKey(selectedRule, activeInstanceId, stableTimeRange),
    [selectedRule, activeInstanceId, stableTimeRange],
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
    autoRefresh &&
    !!activeInstanceId &&
    !!selectedRule &&
    !!selectedRuleItem?.hasTraffic;
  const handleRuleDetailMessage = useCallback(
    (stats: StatsSummary, meta: TrafficWsFrameMeta) => {
      if (!selectedRule || stats.ruleDetailName !== selectedRule) return;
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
      if (stats.ruleDomains) {
        const key = getRuleDomainsQueryKey(
          selectedRule,
          activeInstanceId,
          stableTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.ruleDomains);
        const keyStr = JSON.stringify(key);
        if (keyStr === domainsKeyStrRef.current) {
          setWsSyncedDomainsKey(keyStr);
        }
      }
      if (stats.ruleIPs) {
        const key = getRuleIPsQueryKey(
          selectedRule,
          activeInstanceId,
          stableTimeRange,
        );
        applyWsQueryData(queryClient, key, stats.ruleIPs);
        const keyStr = JSON.stringify(key);
        if (keyStr === ipsKeyStrRef.current) {
          setWsSyncedIPsKey(keyStr);
        }
      }
    },
    [selectedRule, activeInstanceId, stableTimeRange, queryClient],
  );
  const wsDetailStatus = useSharedTrafficWsSubscription(
    "ruleDetails",
    wsDetailEnabled,
    {
      includeRuleDetails: wsDetailEnabled,
      ruleName: selectedRule ?? undefined,
      ruleDetailLimit: 5000,
    },
    handleRuleDetailMessage,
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
        trafficApi.getRuleDomains(
          selectedRule!,
          activeInstanceId,
          stableTimeRange,
        ),
      ),
    enabled:
      !!selectedRule &&
      !!selectedRuleItem?.hasTraffic &&
      !!activeInstanceId &&
      !domainsWsSynced,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ipsQuery = useQuery({
    queryKey: ipsQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, ipsQueryKey, () =>
        trafficApi.getRuleIPs(
          selectedRule!,
          activeInstanceId,
          stableTimeRange,
        ),
      ),
    enabled:
      !!selectedRule &&
      !!selectedRuleItem?.hasTraffic &&
      !!activeInstanceId &&
      !ipsWsSynced,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  const ruleDomains = useMemo(
    () => (selectedRuleItem?.hasTraffic ? (domainsQuery.data ?? []) : []),
    [selectedRuleItem?.hasTraffic, domainsQuery.data],
  );
  const ruleIPs = useMemo(
    () => (selectedRuleItem?.hasTraffic ? (ipsQuery.data ?? []) : []),
    [selectedRuleItem?.hasTraffic, ipsQuery.data],
  );
  const detailLoading =
    !!selectedRule &&
    !!selectedRuleItem?.hasTraffic &&
    (domainsQuery.isLoading || ipsQuery.isLoading) &&
    ruleDomains.length === 0 &&
    ruleIPs.length === 0;

  const domainChartData = useMemo(
    () =>
      [...ruleDomains]
        .sort(
          (a, b) =>
            b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
        )
        .slice(0, 10)
        .map((d, i) => ({
          name:
            d.domain.length > 18 ? `${d.domain.slice(0, 15)}...` : d.domain,
          fullName: d.domain,
          total: d.totalDownload + d.totalUpload,
          download: d.totalDownload,
          upload: d.totalUpload,
          connections: d.totalConnections,
          color: palette.series[i % palette.series.length],
        })),
    [ruleDomains, palette.series],
  );

  const topRules = useMemo(
    () => [...trafficChartItems].sort((a, b) => b.value - a.value).slice(0, 4),
    [trafficChartItems],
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
            {t("traffic.rules.noData")}
          </p>
          <p className="text-xs text-muted-foreground/80 mt-1">
            {backendStatus === "unhealthy"
              ? t("traffic.toolbar.backendUnavailableHint")
              : t("traffic.rules.noDataHint")}
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-6">
        {/* Left: Rule Traffic Donut (matches neko-master interactive-rule-stats.tsx) */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-3">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.rules.distribution")}
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-2 pb-4">
            <div className="h-[165px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={trafficChartItems}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={2}
                    isAnimationActive={false}
                    onClick={(_entry, index) => {
                      const item = trafficChartItems[index];
                      if (item?.rawName) setSelectedRule(item.rawName);
                    }}
                  >
                    {trafficChartItems.map((entry) => (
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
                      const item = payload[0].payload as RuleChartItem;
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

            {topRules.length > 0 && (
              <div className="mt-2">
                <p className="text-[10px] text-muted-foreground uppercase tracking-wider text-center">
                  Top 4
                </p>
                <div className="mt-1 space-y-1.5">
                  {topRules.map((item, idx) => {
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
                        onClick={() => setSelectedRule(item.rawName)}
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
                          className="px-1.5 py-0.5 rounded-md text-[10px] font-medium text-white/90 truncate min-w-0"
                          style={{ backgroundColor: item.color }}
                        >
                          {item.name}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Middle: Rule List (matches neko-master interactive-rule-stats.tsx) */}
        <Card className="min-w-0 md:col-span-1 xl:col-span-4">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">
              {t("traffic.rules.ruleList")}
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3">
            <ScrollArea className="h-[280px] pr-3">
              <div className="space-y-2">
                {chartData.map((item) => {
                  const percentage =
                    totalTraffic > 0 ? (item.value / totalTraffic) * 100 : 0;
                  const barPercent =
                    maxTotal > 0 ? (item.value / maxTotal) * 100 : 0;
                  const isSelected = selectedRule === item.rawName;
                  const noTraffic = !item.hasTraffic;
                  const badgeColor = noTraffic
                    ? "bg-muted text-muted-foreground"
                    : item.rank === 0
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
                      onClick={() => !noTraffic && setSelectedRule(item.rawName)}
                      className={cn(
                        "w-full p-2.5 rounded-xl border text-left transition-all duration-200 overflow-hidden",
                        noTraffic
                          ? "border-border/30 bg-card/30 opacity-50 cursor-default"
                          : isSelected
                            ? "border-primary bg-primary/5 ring-1 ring-primary/20 cursor-pointer"
                            : "border-border/50 bg-card/50 hover:bg-card hover:border-primary/30 cursor-pointer",
                      )}
                    >
                      <div className="flex items-center gap-2 mb-1.5 min-w-0">
                        <span
                          className={cn(
                            "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                            badgeColor,
                          )}
                        >
                          {noTraffic ? "–" : item.rank + 1}
                        </span>
                        <span
                          className="flex-1 text-sm font-medium truncate min-w-0"
                          title={item.name}
                        >
                          {item.name}
                        </span>
                        <span className="text-sm font-bold tabular-nums shrink-0 whitespace-nowrap ml-auto">
                          {noTraffic ? (
                            <span className="text-xs font-normal text-muted-foreground">
                              {t("traffic.rules.noTrafficRecord")}
                            </span>
                          ) : (
                            formatBytes(item.value)
                          )}
                        </span>
                      </div>

                      {!noTraffic && (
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
                          <div className="flex items-center justify-between text-xs text-muted-foreground">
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
                            <span className="tabular-nums">
                              {percentage.toFixed(1)}%
                            </span>
                          </div>
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Right: Top domains under selected rule (matches neko-master interactive-rule-stats.tsx) */}
        <Card className="min-w-0 md:col-span-2 xl:col-span-5 h-full">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
                <BarChart3 className="h-4 w-4" />
                {t("traffic.rules.topDomains")}
              </CardTitle>
              {selectedRuleItem && (
                <span className="text-xs text-muted-foreground truncate max-w-[160px]">
                  {selectedRuleItem.name}
                </span>
              )}
            </div>
          </CardHeader>
          <CardContent>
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
              <div className="h-[280px] w-full min-w-0 overflow-hidden sm:overflow-visible">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={domainChartData}
                    layout="vertical"
                    margin={RULE_BAR_MARGIN}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke={palette.grid}
                      horizontal={false}
                    />
                    <XAxis
                      type="number"
                      tickFormatter={(value) => formatBytes(Number(value), 0)}
                      tick={ruleXAxisTick}
                      tickLine={false}
                      axisLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={120}
                      tick={RULE_Y_TICK}
                      tickLine={false}
                      axisLine={false}
                    />
                    <RechartsTooltip
                      cursor={RULE_TOOLTIP_CURSOR}
                      content={({ active, payload }) => {
                        if (!active || !payload?.length) return null;
                        const item = payload[0].payload as (typeof domainChartData)[number];
                        return (
                          <div className="bg-background border border-border p-3 rounded-lg shadow-lg min-w-[200px]">
                            <div className="flex items-center gap-2 mb-2 pb-2 border-b border-border/50">
                              <Favicon domain={item.fullName} size="sm" />
                              <span className="font-medium text-sm truncate max-w-[200px]">
                                {item.fullName}
                              </span>
                            </div>
                            <div className="space-y-1.5 text-xs tabular-nums">
                              <div className="flex justify-between items-center">
                                <span className="text-muted-foreground">
                                  {t("traffic.rules.total")}
                                </span>
                                <span className="font-semibold">
                                  {formatBytes(item.total)}
                                </span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-1">
                                  {t("traffic.rules.download")}
                                </span>
                                <span>{formatBytes(item.download)}</span>
                              </div>
                              <div className="flex justify-between items-center">
                                <span className="text-chart-3">
                                  {t("traffic.rules.upload")}
                                </span>
                                <span>{formatBytes(item.upload)}</span>
                              </div>
                              <div className="flex justify-between items-center pt-1 border-t border-border/50">
                                <span className="text-muted-foreground">
                                  {t("traffic.rules.connections")}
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
                      radius={RULE_BAR_RADIUS}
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

      {/* Interactive Rule Chain Flow Graph (@xyflow/react, matching neko-master placement) */}
      <Suspense fallback={<InsightChartSkeleton className="h-[360px]" />}>
        <UnifiedRuleChainFlow
          selectedRule={selectedRule}
          activeInstanceId={activeInstanceId}
          gatewayEnabled={gatewayEnabled}
          timeRange={timeRange}
          autoRefresh={autoRefresh}
          visibleRuleNames={visibleRuleNames}
        />
      </Suspense>

      {/* Bottom drill-down tabs (simplified TabsList matching neko-master) */}
      {selectedRule && selectedRuleItem?.hasTraffic && (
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
              domains={ruleDomains}
              loading={detailLoading}
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              ruleName={selectedRule}
              richExpand
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedRule}
              exportName={selectedRuleItem.name}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
          <TabsContent value="ips" className="mt-4">
            <IPStatsTable
              ips={ruleIPs}
              loading={detailLoading}
              activeInstanceId={activeInstanceId}
              timeRange={timeRange}
              ruleName={selectedRule}
              richExpand
              pageSize={detailPageSize}
              onPageSizeChange={setDetailPageSize}
              contextKey={selectedRule}
              deviceIPMap={deviceIPMap}
            />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}
