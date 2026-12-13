/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Sources:
 *   - apps/web/app/[locale]/dashboard/components/content/index.tsx (DomainsContent)
 *   - apps/web/components/features/stats/table/domain-table.tsx
 *   - apps/web/components/features/stats/table/ip-table.tsx
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { BarChart3 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Favicon } from "@/components/common/favicon";
import { DomainStatsTable } from "@/components/features/traffic/domain-stats-table";
import { IPStatsTable } from "@/components/features/traffic/ip-stats-table";
import { trafficApi } from "@/lib/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useTrafficWebSocket } from "@/lib/use-traffic-ws";
import { getDomainsQueryKey, getIPsQueryKey } from "@/lib/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/query-config";
import {
  COLORS,
  type DomainSortKey,
  type IPSortKey,
  type PageSize,
  type SortOrder,
} from "@/lib/stats-utils";
import { formatBytes } from "@/lib/utils";
import type {
  DeviceDTO,
  DomainStats,
  IPStats,
  StatsSummary,
  TimeRange,
} from "@/lib/traffic-types";
import { useTrafficContext } from "./traffic-context";

const PAGE_WS_MIN_PUSH_MS = 3_000;
const DOMAINS_BAR_MARGIN = { top: 10, right: 20, left: 0, bottom: 10 };
const DOMAINS_X_TICK = { fill: "#888888", fontSize: 11 };
const DOMAINS_Y_TICK = { fontSize: 11, fill: "currentColor" };
const DOMAINS_TOOLTIP_CURSOR = { fill: "rgba(128, 128, 128, 0.1)" };

const CHART_CONFIG = {
  10: { height: 350, barSize: 32 },
  20: { height: 450, barSize: 24 },
  50: { height: 700, barSize: 18 },
  100: { height: 1200, barSize: 14 },
} as const;

function withAlpha(hex: string, alpha: number): string {
  const clean = hex.replace("#", "");
  const full =
    clean.length === 3
      ? clean
          .split("")
          .map((c) => c + c)
          .join("")
      : clean;
  const int = parseInt(full, 16);
  const r = (int >> 16) & 255;
  const g = (int >> 8) & 255;
  const b = int & 255;
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function RemoteDomainsTable({
  activeInstanceId,
  timeRange,
  autoRefresh,
  pageSize,
  onPageSizeChange,
  deviceIPMap,
}: {
  activeInstanceId?: string;
  timeRange?: TimeRange;
  autoRefresh: boolean;
  pageSize: PageSize;
  onPageSizeChange: (s: PageSize) => void;
  deviceIPMap: ReadonlyMap<string, DeviceDTO>;
}) {
  const { t } = useTranslation();
  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [ownServiceOnly, setOwnServiceOnly] = useState(false);
  const [sortKey, setSortKey] = useState<DomainSortKey>("totalDownload");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [currentPage, setCurrentPage] = useState(1);
  const [wsPage, setWsPage] = useState<{
    data: DomainStats[];
    total: number;
    key: string;
  } | null>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    debounceRef.current = setTimeout(() => setDebouncedSearch(search), 300);
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [search]);

  const offset = (currentPage - 1) * pageSize;
  const searchParam = debouncedSearch.trim() || undefined;
  const currentQueryKey = `${activeInstanceId ?? ""}|${offset}|${pageSize}|${sortKey}|${sortOrder}|${searchParam ?? ""}`;

  const wsEnabled = autoRefresh && !!activeInstanceId && !ownServiceOnly;
  const { status: wsStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: stableTimeRange,
    minPushIntervalMs: PAGE_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeDomainsPage: wsEnabled,
    domainsPageOffset: offset,
    domainsPageLimit: pageSize,
    domainsPageSortBy: sortKey,
    domainsPageSortOrder: sortOrder,
    domainsPageSearch: searchParam,
    enabled: wsEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (!stats.domainsPage || !stats.domainsPageQuery) return;
        const q = stats.domainsPageQuery;
        const key = `${activeInstanceId ?? ""}|${q.offset}|${q.limit}|${q.sortBy || "totalDownload"}|${q.sortOrder === "asc" ? "asc" : "desc"}|${q.search || ""}`;
        setWsPage({
          data: stats.domainsPage.data,
          total: stats.domainsPage.total,
          key,
        });
      },
      [activeInstanceId],
    ),
  });

  const wsMatches =
    wsEnabled && wsStatus === "connected" && wsPage?.key === currentQueryKey;

  const query = useQuery({
    queryKey: getDomainsQueryKey(
      activeInstanceId,
      {
        offset,
        limit: pageSize,
        sortBy: sortKey,
        sortOrder,
        search: searchParam,
        ownServiceOnly,
      },
      stableTimeRange,
    ),
    queryFn: () =>
      trafficApi.getDomains(activeInstanceId, {
        offset,
        limit: pageSize,
        sortBy: sortKey,
        sortOrder,
        search: searchParam,
        own_service: ownServiceOnly ? true : undefined,
        start: stableTimeRange?.start,
        end: stableTimeRange?.end,
      }),
    enabled: !!activeInstanceId && !wsMatches,
    placeholderData: keepPreviousData,
  });

  const rows = wsMatches ? wsPage.data : (query.data?.data ?? []);
  const total = wsMatches ? wsPage.total : (query.data?.total ?? 0);
  const loading = !wsMatches && query.isLoading && !query.data;

  return (
    <DomainStatsTable
      domains={rows}
      loading={loading}
      title={t("traffic.domains.title")}
      showHeader
      showLastSeenColumn
      pageSize={pageSize}
      onPageSizeChange={onPageSizeChange}
      activeInstanceId={activeInstanceId}
      timeRange={timeRange}
      richExpand
      mode="remote"
      searchValue={search}
      onSearchChange={setSearch}
      ownServiceOnly={ownServiceOnly}
      onOwnServiceOnlyChange={(next) => {
        setOwnServiceOnly(next);
        setCurrentPage(1);
      }}
      sortKeyValue={sortKey}
      sortOrderValue={sortOrder}
      onSortChange={(key) => {
        if (sortKey === key) {
          setSortOrder((o) => (o === "asc" ? "desc" : "asc"));
        } else {
          setSortKey(key);
          setSortOrder("desc");
        }
        setCurrentPage(1);
      }}
      pageValue={currentPage}
      totalValue={total}
      onPageChange={setCurrentPage}
      deviceIPMap={deviceIPMap}
    />
  );
}

function RemoteIPsTable({
  activeInstanceId,
  timeRange,
  autoRefresh,
  pageSize,
  onPageSizeChange,
  deviceIPMap,
}: {
  activeInstanceId?: string;
  timeRange?: TimeRange;
  autoRefresh: boolean;
  pageSize: PageSize;
  onPageSizeChange: (s: PageSize) => void;
  deviceIPMap: ReadonlyMap<string, DeviceDTO>;
}) {
  const { t } = useTranslation();
  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [sortKey, setSortKey] = useState<IPSortKey>("totalDownload");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");
  const [currentPage, setCurrentPage] = useState(1);
  const [wsPage, setWsPage] = useState<{
    data: IPStats[];
    total: number;
    key: string;
  } | null>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    debounceRef.current = setTimeout(() => setDebouncedSearch(search), 300);
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [search]);

  const offset = (currentPage - 1) * pageSize;
  const searchParam = debouncedSearch.trim() || undefined;
  const currentQueryKey = `${activeInstanceId ?? ""}|${offset}|${pageSize}|${sortKey}|${sortOrder}|${searchParam ?? ""}`;

  const wsEnabled = autoRefresh && !!activeInstanceId;
  const { status: wsStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: stableTimeRange,
    minPushIntervalMs: PAGE_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeIPsPage: wsEnabled,
    ipsPageOffset: offset,
    ipsPageLimit: pageSize,
    ipsPageSortBy: sortKey,
    ipsPageSortOrder: sortOrder,
    ipsPageSearch: searchParam,
    enabled: wsEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (!stats.ipsPage || !stats.ipsPageQuery) return;
        const q = stats.ipsPageQuery;
        const key = `${activeInstanceId ?? ""}|${q.offset}|${q.limit}|${q.sortBy || "totalDownload"}|${q.sortOrder === "asc" ? "asc" : "desc"}|${q.search || ""}`;
        setWsPage({
          data: stats.ipsPage.data,
          total: stats.ipsPage.total,
          key,
        });
      },
      [activeInstanceId],
    ),
  });

  const wsMatches =
    wsEnabled && wsStatus === "connected" && wsPage?.key === currentQueryKey;

  const query = useQuery({
    queryKey: getIPsQueryKey(
      activeInstanceId,
      { offset, limit: pageSize, sortBy: sortKey, sortOrder, search: searchParam },
      stableTimeRange,
    ),
    queryFn: () =>
      trafficApi.getIPs(activeInstanceId, {
        offset,
        limit: pageSize,
        sortBy: sortKey,
        sortOrder,
        search: searchParam,
        start: stableTimeRange?.start,
        end: stableTimeRange?.end,
      }),
    enabled: !!activeInstanceId && !wsMatches,
    placeholderData: keepPreviousData,
  });

  const rows = wsMatches ? wsPage.data : (query.data?.data ?? []);
  const total = wsMatches ? wsPage.total : (query.data?.total ?? 0);
  const loading = !wsMatches && query.isLoading && !query.data;

  return (
    <IPStatsTable
      ips={rows}
      loading={loading}
      title={t("traffic.ips.title")}
      showHeader
      pageSize={pageSize}
      onPageSizeChange={onPageSizeChange}
      activeInstanceId={activeInstanceId}
      timeRange={timeRange}
      richExpand
      mode="remote"
      searchValue={search}
      onSearchChange={setSearch}
      sortKeyValue={sortKey}
      sortOrderValue={sortOrder}
      onSortChange={(key) => {
        if (sortKey === key) {
          setSortOrder((o) => (o === "asc" ? "desc" : "asc"));
        } else {
          setSortKey(key);
          setSortOrder("desc");
        }
        setCurrentPage(1);
      }}
      pageValue={currentPage}
      totalValue={total}
      onPageChange={setCurrentPage}
      deviceIPMap={deviceIPMap}
    />
  );
}

export default function TrafficDomainsPage() {
  const { t } = useTranslation();
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    activeInstanceId,
    timeRange,
    autoRefresh,
    summary,
    deviceIPMap,
  } = useTrafficContext();

  const initialTab = searchParams.get("tab") === "ips" ? "ips" : "domains";
  const [tab, setTab] = useState<string>(initialTab);
  const [sharedPageSize, setSharedPageSize] = useState<PageSize>(10);
  const [chartLimit, setChartLimit] = useState<10 | 20 | 50 | 100>(10);
  const stableRange = useStableTimeRange(timeRange, { roundToMinute: true });

  useEffect(() => {
    const paramTab = searchParams.get("tab");
    if (paramTab === "ips" || paramTab === "domains") {
      setTab(paramTab);
    }
  }, [searchParams]);

  const topChartQuery = useQuery({
    queryKey: [
      "traffic",
      "domains-top-chart",
      activeInstanceId ?? null,
      chartLimit,
      stableRange?.start ?? null,
      stableRange?.end ?? null,
    ],
    queryFn: () =>
      trafficApi.getDomains(activeInstanceId, {
        offset: 0,
        limit: chartLimit,
        sortBy: "totalDownload",
        sortOrder: "desc",
        start: stableRange?.start,
        end: stableRange?.end,
      }),
    enabled: !!activeInstanceId && chartLimit > 10,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
    placeholderData: keepPreviousData,
  });

  const topChartData = useMemo(() => {
    const list =
      chartLimit > 10
        ? (topChartQuery.data?.data ?? summary?.topDomains ?? [])
        : (summary?.topDomains ?? []);
    return [...list]
      .sort(
        (a, b) =>
          b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
      )
      .slice(0, chartLimit)
      .map((d, idx) => ({
        name: d.domain.length > 28 ? `${d.domain.slice(0, 25)}...` : d.domain,
        fullDomain: d.domain,
        download: d.totalDownload,
        upload: d.totalUpload,
        total: d.totalDownload + d.totalUpload,
        baseColor: COLORS[idx % COLORS.length],
      }));
  }, [chartLimit, topChartQuery.data?.data, summary?.topDomains]);

  const chartConfig = CHART_CONFIG[chartLimit];

  return (
    <div className="space-y-6">
      {topChartData.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div>
                <CardTitle className="text-lg font-semibold flex items-center gap-2">
                  <BarChart3 className="h-5 w-5 text-primary" />
                  {t("traffic.domains.topDomainsByTraffic")}
                </CardTitle>
                <p className="text-sm text-muted-foreground mt-1">
                  {t("traffic.domains.mostBandwidthConsuming")}
                </p>
              </div>
              <Tabs
                value={String(chartLimit)}
                onValueChange={(v) =>
                  setChartLimit(Number(v) as 10 | 20 | 50 | 100)
                }
              >
                <TabsList className="h-8">
                  {([10, 20, 50, 100] as const).map((limit) => (
                    <TabsTrigger
                      key={limit}
                      value={String(limit)}
                      className="text-xs px-3"
                    >
                      Top {limit}
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
            </div>
          </CardHeader>
          <CardContent>
            <div
              className="w-full min-w-0 overflow-hidden sm:overflow-visible transition-all duration-500 ease-in-out"
              style={{ height: `${chartConfig.height}px` }}
            >
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topChartData}
                  layout="vertical"
                  margin={DOMAINS_BAR_MARGIN}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="#888888"
                    opacity={0.2}
                    horizontal={false}
                  />
                  <XAxis
                    type="number"
                    tickFormatter={(value) => formatBytes(Number(value), 0)}
                    tick={DOMAINS_X_TICK}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={180}
                    tick={DOMAINS_Y_TICK}
                    tickLine={false}
                    axisLine={false}
                    interval={0}
                  />
                  <RechartsTooltip
                    cursor={DOMAINS_TOOLTIP_CURSOR}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const item = payload[0].payload as (typeof topChartData)[number];
                      return (
                        <div className="bg-background border border-border p-3 rounded-lg shadow-lg min-w-[200px]">
                          <div className="flex items-center gap-2 mb-2 pb-2 border-b border-border/50">
                            <Favicon domain={item.fullDomain} size="sm" />
                            <span className="font-medium text-sm truncate max-w-[200px]">
                              {item.fullDomain}
                            </span>
                          </div>
                          <div className="space-y-1 text-xs tabular-nums">
                            <div className="flex justify-between gap-4">
                              <span className="text-muted-foreground">
                                {t("traffic.domains.total")}:
                              </span>
                              <span className="font-semibold">
                                {formatBytes(item.total)}
                              </span>
                            </div>
                            <div className="flex justify-between gap-4">
                              <span className="text-blue-500">
                                {t("traffic.domains.download")}:
                              </span>
                              <span>{formatBytes(item.download)}</span>
                            </div>
                            <div className="flex justify-between gap-4">
                              <span className="text-purple-500">
                                {t("traffic.domains.upload")}:
                              </span>
                              <span>{formatBytes(item.upload)}</span>
                            </div>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Bar
                    dataKey="download"
                    stackId="traffic"
                    radius={[0, 0, 0, 0]}
                    maxBarSize={chartConfig.barSize}
                    isAnimationActive={false}
                  >
                    {topChartData.map((entry, idx) => (
                      <Cell
                        key={`dl-${entry.fullDomain}-${idx}`}
                        fill={withAlpha(entry.baseColor, 0.75)}
                      />
                    ))}
                  </Bar>
                  <Bar
                    dataKey="upload"
                    stackId="traffic"
                    radius={[0, 4, 4, 0]}
                    maxBarSize={chartConfig.barSize}
                    isAnimationActive={false}
                  >
                    {topChartData.map((entry, idx) => (
                      <Cell
                        key={`ul-${entry.fullDomain}-${idx}`}
                        fill={entry.baseColor}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>
      )}

      <Tabs
        value={tab}
        onValueChange={(next) => {
          setTab(next);
          setSearchParams(next === "ips" ? { tab: "ips" } : {}, {
            replace: true,
          });
        }}
        className="w-full"
      >
        <TabsList className="glass">
          <TabsTrigger value="domains">
            {t("traffic.domains.domainList")}
          </TabsTrigger>
          <TabsTrigger value="ips">{t("traffic.domains.ipList")}</TabsTrigger>
        </TabsList>
        <TabsContent value="domains" className="mt-4">
          <RemoteDomainsTable
            activeInstanceId={activeInstanceId}
            timeRange={timeRange}
            autoRefresh={autoRefresh}
            pageSize={sharedPageSize}
            onPageSizeChange={setSharedPageSize}
            deviceIPMap={deviceIPMap}
          />
        </TabsContent>
        <TabsContent value="ips" className="mt-4">
          <RemoteIPsTable
            activeInstanceId={activeInstanceId}
            timeRange={timeRange}
            autoRefresh={autoRefresh}
            pageSize={sharedPageSize}
            onPageSizeChange={setSharedPageSize}
            deviceIPMap={deviceIPMap}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
