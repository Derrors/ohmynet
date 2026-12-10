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
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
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

  const wsEnabled = autoRefresh && !!activeInstanceId;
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
      { offset, limit: pageSize, sortBy: sortKey, sortOrder, search: searchParam },
      stableTimeRange,
    ),
    queryFn: () =>
      trafficApi.getDomains(activeInstanceId, {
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
        total: d.totalDownload + d.totalUpload,
        color: COLORS[idx % COLORS.length],
      }));
  }, [chartLimit, topChartQuery.data?.data, summary?.topDomains]);

  const chartHeight = Math.min(560, Math.max(240, topChartData.length * 24));

  return (
    <div className="space-y-6">
      {topChartData.length > 0 && (
        <Card className="border-border/50">
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-primary" />
                {t("traffic.domains.topDomainsByTraffic")}
              </CardTitle>
              <div className="inline-flex items-center gap-0.5 rounded-lg bg-muted/60 p-0.5 text-xs">
                {([10, 20, 50, 100] as const).map((limit) => (
                  <button
                    key={limit}
                    type="button"
                    onClick={() => setChartLimit(limit)}
                    className={`px-2 py-1 rounded-md font-medium transition-colors cursor-pointer ${
                      chartLimit === limit
                        ? "bg-background text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    Top {limit}
                  </button>
                ))}
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <div style={{ height: `${chartHeight}px` }} className="w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 64, left: 4, bottom: 4 }}
                >
                  <XAxis type="number" hide />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={160}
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
                  <Bar
                    dataKey="total"
                    radius={[0, 4, 4, 0]}
                    isAnimationActive={false}
                  >
                    {topChartData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                    <LabelList content={renderBarLabel} />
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
        <TabsList>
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
