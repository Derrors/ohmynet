import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AlertTriangle,
  ArrowDownToLine,
  Info,
  Loader2,
  Network,
  RefreshCw,
  Share2,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { trafficApi } from "@/lib/traffic-api";
import type {
  InboundGranularity,
  InboundRouteMetrics,
  InboundWindowPreset,
} from "@/lib/traffic-types";
import { cn, formatBytes, formatNumber, parseApiTimestamp } from "@/lib/utils";

const WINDOW_OPTIONS: InboundWindowPreset[] = ["24h", "7d", "30d"];

function totalBytesIn(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_in || 0) + (m.ws_bytes_in || 0);
}

function totalBytesOut(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_out || 0) + (m.ws_bytes_out || 0);
}

function formatAxisTime(raw: string, granularity: InboundGranularity): string {
  const date = parseApiTimestamp(raw);
  if (Number.isNaN(date.getTime())) return raw;
  if (granularity === "hourly") {
    return date.toLocaleString(undefined, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      hour12: false,
    });
  }
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function StatusBadges({ metrics }: { metrics?: InboundRouteMetrics }) {
  if (!metrics) return <span className="text-muted-foreground">—</span>;
  return (
    <div className="flex flex-wrap items-center gap-1 font-mono text-[11px]">
      <span className="rounded px-1.5 py-0.5 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
        2xx:{formatNumber(metrics.status_2xx)}
      </span>
      {metrics.status_3xx > 0 && (
        <span className="rounded px-1.5 py-0.5 bg-sky-500/15 text-sky-700 dark:text-sky-300">
          3xx:{formatNumber(metrics.status_3xx)}
        </span>
      )}
      {metrics.status_4xx > 0 && (
        <span className="rounded px-1.5 py-0.5 bg-amber-500/15 text-amber-800 dark:text-amber-300">
          4xx:{formatNumber(metrics.status_4xx)}
        </span>
      )}
      {metrics.status_5xx > 0 && (
        <span className="rounded px-1.5 py-0.5 bg-rose-500/15 text-rose-700 dark:text-rose-300">
          5xx:{formatNumber(metrics.status_5xx)}
        </span>
      )}
    </div>
  );
}

function ListenerCell({ metrics }: { metrics?: InboundRouteMetrics }) {
  if (
    !metrics ||
    (metrics.requests === 0 &&
      totalBytesIn(metrics) === 0 &&
      totalBytesOut(metrics) === 0)
  ) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  return (
    <div className="space-y-0.5 text-xs font-mono tabular-nums">
      <div>{formatNumber(metrics.requests)} req</div>
      <div className="text-[11px] text-muted-foreground">
        ↓ {formatBytes(totalBytesIn(metrics))} / ↑{" "}
        {formatBytes(totalBytesOut(metrics))}
      </div>
    </div>
  );
}

interface InboundChartTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload: {
      time: string;
      bytesIn: number;
      bytesOut: number;
      count: number;
    };
  }>;
  granularity: InboundGranularity;
  labels: {
    bytesIn: string;
    bytesOut: string;
    count: string;
  };
}

function InboundChartTooltip({
  active,
  payload,
  granularity,
  labels,
}: InboundChartTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0].payload;
  const date = parseApiTimestamp(point.time);
  const title = Number.isNaN(date.getTime())
    ? point.time
    : granularity === "hourly"
      ? date.toLocaleString(undefined, {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        })
      : date.toLocaleString(undefined, {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        });

  return (
    <div className="bg-popover border border-border rounded-lg p-3 shadow-lg text-xs space-y-1">
      <p className="text-muted-foreground mb-1">{title}</p>
      <p className="flex items-center gap-2">
        <span className="w-2 h-2 rounded-full bg-blue-500" />
        <span className="text-muted-foreground">{labels.bytesIn}:</span>
        <span className="font-mono font-medium tabular-nums">
          {formatBytes(point.bytesIn)}
        </span>
      </p>
      <p className="flex items-center gap-2">
        <span className="w-2 h-2 rounded-full bg-emerald-500" />
        <span className="text-muted-foreground">{labels.bytesOut}:</span>
        <span className="font-mono font-medium tabular-nums">
          {formatBytes(point.bytesOut)}
        </span>
      </p>
      <p className="flex items-center gap-2 pt-1 border-t border-border/50">
        <span className="text-muted-foreground">{labels.count}:</span>
        <span className="font-mono font-medium tabular-nums">
          {formatNumber(point.count)}
        </span>
      </p>
    </div>
  );
}

export function TrafficInboundPage() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [windowPreset, setWindowPreset] = useState<InboundWindowPreset>("24h");
  const [activeTab, setActiveTab] = useState<"exposures" | "tunnels">(
    "exposures",
  );

  const summaryQuery = useQuery({
    queryKey: ["traffic", "inbound", "summary", windowPreset],
    queryFn: () => trafficApi.getInboundSummary({ window: windowPreset }),
    staleTime: 15_000,
  });

  const trendQuery = useQuery({
    queryKey: ["traffic", "inbound", "trend", "all", windowPreset],
    queryFn: () =>
      trafficApi.getInboundTrend({ scope: "all", window: windowPreset }),
    staleTime: 15_000,
  });

  const exposuresQuery = useQuery({
    queryKey: ["traffic", "inbound", "exposures", windowPreset],
    queryFn: () =>
      trafficApi.getInboundExposures({ window: windowPreset, limit: 200 }),
    staleTime: 15_000,
  });

  const routesQuery = useQuery({
    queryKey: ["traffic", "inbound", "routes", windowPreset],
    queryFn: () =>
      trafficApi.getInboundRoutes({
        window: windowPreset,
        include_unmatched: true,
        limit: 200,
      }),
    staleTime: 15_000,
  });

  const tunnelsQuery = useQuery({
    queryKey: ["traffic", "inbound", "tunnels", windowPreset],
    queryFn: () =>
      trafficApi.getInboundTunnels({ window: windowPreset, limit: 200 }),
    staleTime: 15_000,
  });

  const isRefreshing =
    summaryQuery.isFetching ||
    trendQuery.isFetching ||
    exposuresQuery.isFetching ||
    routesQuery.isFetching ||
    tunnelsQuery.isFetching;

  const handleRefresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["traffic", "inbound"] });
  };

  const summary = summaryQuery.data;
  const granularity: InboundGranularity =
    trendQuery.data?.granularity ?? summary?.granularity ?? "minute";

  const routeChartData = useMemo(
    () =>
      (trendQuery.data?.route_points ?? []).map((p) => ({
        time: p.time,
        bytesIn: totalBytesIn(p),
        bytesOut: totalBytesOut(p),
        count: p.requests,
      })),
    [trendQuery.data?.route_points],
  );

  const tunnelChartData = useMemo(
    () =>
      (trendQuery.data?.tunnel_points ?? []).map((p) => ({
        time: p.time,
        bytesIn: p.bytes_in,
        bytesOut: p.bytes_out,
        count: p.conns,
      })),
    [trendQuery.data?.tunnel_points],
  );

  const directSummary = summary?.routes.by_listener?.direct;
  const frpSummary = summary?.routes.by_listener?.frp;
  const unmatchedSummary = summary?.routes.unmatched;

  const exposures = exposuresQuery.data?.items ?? [];
  const routes = routesQuery.data?.items ?? [];
  const tunnels = tunnelsQuery.data?.items ?? [];

  return (
    <div className="space-y-5" data-testid="traffic-inbound-page">
      {/* Header & Window Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <ArrowDownToLine className="w-5 h-5 text-primary" />
            {t("traffic.inbound.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("traffic.inbound.subtitle")}
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div
            className="inline-flex items-center rounded-xl bg-muted/70 p-1 border border-border/50"
            role="group"
            aria-label={t("traffic.inbound.windowLabel")}
          >
            {WINDOW_OPTIONS.map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => setWindowPreset(w)}
                data-testid={`inbound-window-${w}`}
                className={cn(
                  "px-3 py-1 text-xs font-medium rounded-lg transition-all",
                  windowPreset === w
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {t(`traffic.inbound.windows.${w}`)}
              </button>
            ))}
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="gap-1.5"
          >
            <RefreshCw
              className={cn("w-3.5 h-3.5", isRefreshing && "animate-spin")}
            />
            {t("common.refresh")}
          </Button>
        </div>
      </div>

      {/* Independent Semantics & Non-Summing Notices (M7 D6 §7 #4) */}
      <div
        className="rounded-xl border border-sky-500/35 bg-sky-500/10 px-4 py-3 text-xs text-sky-950 dark:text-sky-200 space-y-1.5"
        data-testid="inbound-semantics-notice"
      >
        <div className="flex items-start gap-2">
          <Info className="w-4 h-4 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
          <div className="space-y-1">
            <p className="font-medium">
              {t("traffic.inbound.independentNotice")}
            </p>
            <p>{t("traffic.inbound.overlapNotice")}</p>
            <p className="flex items-center gap-1.5 text-sky-900/80 dark:text-sky-300/90">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>{t("traffic.inbound.privacyNotice")}</span>
            </p>
          </div>
        </div>
      </div>

      {/* Two Independent Overview Cards (never summed together) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Card A: Ingress Route Layer */}
        <Card data-testid="inbound-summary-routes">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Share2 className="w-4 h-4 text-primary" />
              {t("traffic.inbound.summaryRoutesTitle")}
            </CardTitle>
            <CardDescription className="text-xs">
              {t("traffic.inbound.summaryRoutesDesc")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {summaryQuery.isLoading ? (
              <div className="flex items-center justify-center py-6">
                <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
              </div>
            ) : (
              <>
                <div className="grid grid-cols-3 gap-2">
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.requests")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatNumber(summary?.routes.requests ?? 0)}
                    </div>
                  </div>
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.bytesIn")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatBytes(totalBytesIn(summary?.routes))}
                    </div>
                  </div>
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.bytesOut")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatBytes(totalBytesOut(summary?.routes))}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <StatusBadges metrics={summary?.routes} />
                  {(summary?.routes.ws_upgrades ?? 0) > 0 && (
                    <Badge variant="outline" className="font-mono text-[11px]">
                      WS: {formatNumber(summary?.routes.ws_upgrades ?? 0)} (↓{" "}
                      {formatBytes(summary?.routes.ws_bytes_in ?? 0)} / ↑{" "}
                      {formatBytes(summary?.routes.ws_bytes_out ?? 0)})
                    </Badge>
                  )}
                </div>

                <div className="grid grid-cols-3 gap-2 pt-2 border-t border-border/50 text-xs">
                  <div>
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.listenerDirect")}
                    </div>
                    <div className="font-mono font-medium mt-0.5">
                      {formatNumber(directSummary?.requests ?? 0)} req
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {formatBytes(
                        totalBytesIn(directSummary) +
                          totalBytesOut(directSummary),
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.listenerFrp")}
                    </div>
                    <div className="font-mono font-medium mt-0.5">
                      {formatNumber(frpSummary?.requests ?? 0)} req
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {formatBytes(
                        totalBytesIn(frpSummary) + totalBytesOut(frpSummary),
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.unmatchedBucket")}
                    </div>
                    <div className="font-mono font-medium mt-0.5">
                      {formatNumber(unmatchedSummary?.requests ?? 0)} req
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {formatBytes(
                        totalBytesIn(unmatchedSummary) +
                          totalBytesOut(unmatchedSummary),
                      )}
                    </div>
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        {/* Card B: Embedded frpc Tunnel Layer */}
        <Card data-testid="inbound-summary-tunnels">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Network className="w-4 h-4 text-primary" />
              {t("traffic.inbound.summaryTunnelsTitle")}
            </CardTitle>
            <CardDescription className="text-xs">
              {t("traffic.inbound.summaryTunnelsDesc")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {summaryQuery.isLoading ? (
              <div className="flex items-center justify-center py-6">
                <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
              </div>
            ) : (
              <>
                <div className="grid grid-cols-3 gap-2">
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.conns")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatNumber(summary?.tunnels.conns ?? 0)}
                    </div>
                  </div>
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.wireBytesIn")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatBytes(summary?.tunnels.bytes_in ?? 0)}
                    </div>
                  </div>
                  <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div className="text-[11px] text-muted-foreground">
                      {t("traffic.inbound.wireBytesOut")}
                    </div>
                    <div className="text-base font-bold font-mono tabular-nums mt-0.5">
                      {formatBytes(summary?.tunnels.bytes_out ?? 0)}
                    </div>
                  </div>
                </div>
                <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-900 dark:text-amber-200 flex items-start gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>{t("traffic.inbound.tunnelCaveat")}</span>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Perspective Tabs: Exposure View vs Tunnel View */}
      <Tabs
        value={activeTab}
        onValueChange={(v) => setActiveTab(v as "exposures" | "tunnels")}
        className="space-y-4"
      >
        <TabsList>
          <TabsTrigger value="exposures" data-testid="inbound-tab-exposures">
            <Share2 className="w-3.5 h-3.5 mr-1.5" />
            {t("traffic.inbound.tabs.exposures")} ({exposures.length})
          </TabsTrigger>
          <TabsTrigger value="tunnels" data-testid="inbound-tab-tunnels">
            <Network className="w-3.5 h-3.5 mr-1.5" />
            {t("traffic.inbound.tabs.tunnels")} ({tunnels.length})
          </TabsTrigger>
        </TabsList>

        {/* Exposure & Route Perspective */}
        <TabsContent value="exposures" className="space-y-4">
          {/* Route Trend Chart */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">
                {t("traffic.inbound.routeTrendTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("traffic.inbound.granularityNote", {
                  granularity: t(`traffic.inbound.granularity.${granularity}`),
                })}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {routeChartData.length === 0 ? (
                <div className="text-center py-10 text-xs text-muted-foreground">
                  {t("traffic.inbound.noTrendData")}
                </div>
              ) : (
                <div className="h-[220px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={routeChartData}
                      margin={{ top: 8, right: 12, left: 0, bottom: 0 }}
                    >
                      <CartesianGrid
                        strokeDasharray="3 3"
                        className="stroke-border/40"
                      />
                      <XAxis
                        dataKey="time"
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v: string) =>
                          formatAxisTime(v, granularity)
                        }
                        minTickGap={24}
                      />
                      <YAxis
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v: number) => formatBytes(v, 0)}
                        width={64}
                      />
                      <Tooltip
                        content={
                          <InboundChartTooltip
                            granularity={granularity}
                            labels={{
                              bytesIn: t("traffic.inbound.bytesIn"),
                              bytesOut: t("traffic.inbound.bytesOut"),
                              count: t("traffic.inbound.requests"),
                            }}
                          />
                        }
                      />
                      <Area
                        type="monotone"
                        dataKey="bytesIn"
                        stroke="#3b82f6"
                        fill="#3b82f6"
                        fillOpacity={0.18}
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                      <Area
                        type="monotone"
                        dataKey="bytesOut"
                        stroke="#10b981"
                        fill="#10b981"
                        fillOpacity={0.18}
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Exposures Table */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">
                {t("traffic.inbound.exposuresTableTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("traffic.inbound.exposuresTableDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {exposuresQuery.isLoading ? (
                <div className="flex items-center justify-center py-8">
                  <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
                </div>
              ) : exposures.length === 0 ? (
                <div className="text-center py-8 text-sm text-muted-foreground">
                  {t("traffic.inbound.emptyExposures")}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>
                          {t("traffic.inbound.columns.exposure")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.requests")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.bytes")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.statusDist")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.directSplit")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.frpSplit")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {exposures.map((item) => (
                        <TableRow key={item.exposure_id}>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-xs font-medium">
                                {item.hostname ||
                                  item.exposure_name ||
                                  item.exposure_id}
                              </span>
                              {item.deleted && (
                                <Badge
                                  variant="secondary"
                                  className="text-[10px]"
                                >
                                  {t("traffic.inbound.deleted")}
                                </Badge>
                              )}
                              {item.strategy && (
                                <Badge
                                  variant="outline"
                                  className="text-[10px]"
                                >
                                  {t(`exposure.strategies.${item.strategy}`, {
                                    defaultValue: item.strategy,
                                  })}
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            <div>{formatNumber(item.total.requests)}</div>
                            {item.total.ws_upgrades > 0 && (
                              <div className="text-[11px] text-muted-foreground">
                                WS: {formatNumber(item.total.ws_upgrades)}
                              </div>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            <div>↓ {formatBytes(totalBytesIn(item.total))}</div>
                            <div className="text-muted-foreground">
                              ↑ {formatBytes(totalBytesOut(item.total))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <StatusBadges metrics={item.total} />
                          </TableCell>
                          <TableCell>
                            <ListenerCell metrics={item.direct} />
                          </TableCell>
                          <TableCell>
                            <ListenerCell metrics={item.frp} />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Routes & Unmatched Scan Bucket Table */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">
                {t("traffic.inbound.routesTableTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("traffic.inbound.routesTableDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {routesQuery.isLoading ? (
                <div className="flex items-center justify-center py-8">
                  <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
                </div>
              ) : routes.length === 0 ? (
                <div className="text-center py-8 text-sm text-muted-foreground">
                  {t("traffic.inbound.emptyRoutes")}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>
                          {t("traffic.inbound.columns.route")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.listener")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.requests")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.bytes")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.statusDist")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {routes.map((item) => (
                        <TableRow
                          key={`${item.route_id}:${item.exposure_id ?? ""}:${item.listener_type}`}
                        >
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1.5">
                              {item.unmatched ? (
                                <Badge
                                  variant="outline"
                                  className="text-[11px] bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/40"
                                >
                                  {t("traffic.inbound.unmatchedLabel")}
                                </Badge>
                              ) : (
                                <span className="font-mono text-xs font-medium">
                                  {item.route_label ||
                                    item.exposure_name ||
                                    item.route_id}
                                </span>
                              )}
                              {item.deleted && (
                                <Badge
                                  variant="secondary"
                                  className="text-[10px]"
                                >
                                  {t("traffic.inbound.deleted")}
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="font-mono text-xs">
                              {item.listener_type}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            <div>{formatNumber(item.requests)}</div>
                            {item.ws_upgrades > 0 && (
                              <div className="text-[11px] text-muted-foreground">
                                WS: {formatNumber(item.ws_upgrades)}
                              </div>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            <div>↓ {formatBytes(totalBytesIn(item))}</div>
                            <div className="text-muted-foreground">
                              ↑ {formatBytes(totalBytesOut(item))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <StatusBadges metrics={item} />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Embedded frpc Tunnel Perspective */}
        <TabsContent value="tunnels" className="space-y-4">
          {/* Tunnel Trend Chart */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">
                {t("traffic.inbound.tunnelTrendTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("traffic.inbound.granularityNote", {
                  granularity: t(`traffic.inbound.granularity.${granularity}`),
                })}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {tunnelChartData.length === 0 ? (
                <div className="text-center py-10 text-xs text-muted-foreground">
                  {t("traffic.inbound.noTrendData")}
                </div>
              ) : (
                <div className="h-[220px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={tunnelChartData}
                      margin={{ top: 8, right: 12, left: 0, bottom: 0 }}
                    >
                      <CartesianGrid
                        strokeDasharray="3 3"
                        className="stroke-border/40"
                      />
                      <XAxis
                        dataKey="time"
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v: string) =>
                          formatAxisTime(v, granularity)
                        }
                        minTickGap={24}
                      />
                      <YAxis
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v: number) => formatBytes(v, 0)}
                        width={64}
                      />
                      <Tooltip
                        content={
                          <InboundChartTooltip
                            granularity={granularity}
                            labels={{
                              bytesIn: t("traffic.inbound.wireBytesIn"),
                              bytesOut: t("traffic.inbound.wireBytesOut"),
                              count: t("traffic.inbound.conns"),
                            }}
                          />
                        }
                      />
                      <Area
                        type="monotone"
                        dataKey="bytesIn"
                        stroke="#3b82f6"
                        fill="#3b82f6"
                        fillOpacity={0.18}
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                      <Area
                        type="monotone"
                        dataKey="bytesOut"
                        stroke="#10b981"
                        fill="#10b981"
                        fillOpacity={0.18}
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Tunnels Table */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">
                {t("traffic.inbound.tunnelsTableTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("traffic.inbound.tunnelsTableDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {tunnelsQuery.isLoading ? (
                <div className="flex items-center justify-center py-8">
                  <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
                </div>
              ) : tunnels.length === 0 ? (
                <div className="text-center py-8 text-sm text-muted-foreground">
                  {t("traffic.inbound.emptyTunnels")}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>
                          {t("traffic.inbound.columns.server")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.proxy")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.proxyType")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.conns")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.wireBytes")}
                        </TableHead>
                        <TableHead>
                          {t("traffic.inbound.columns.notes")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {tunnels.map((item) => {
                        const isXTCP =
                          item.p2p_not_counted ||
                          item.proxy_type.toLowerCase() === "xtcp";
                        return (
                          <TableRow
                            key={`${item.server_id}:${item.proxy_name}:${item.proxy_type}`}
                          >
                            <TableCell className="text-xs">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-medium">
                                  {item.server_name || item.server_id}
                                </span>
                                {item.server_deleted && (
                                  <Badge
                                    variant="secondary"
                                    className="text-[10px]"
                                  >
                                    {t("traffic.inbound.deleted")}
                                  </Badge>
                                )}
                              </div>
                            </TableCell>
                            <TableCell className="font-mono text-xs font-medium">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span>{item.proxy_name}</span>
                                {item.deleted && (
                                  <Badge
                                    variant="secondary"
                                    className="text-[10px]"
                                  >
                                    {t("traffic.inbound.deleted")}
                                  </Badge>
                                )}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant="outline"
                                className="font-mono text-xs"
                              >
                                {item.proxy_type}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs tabular-nums">
                              {isXTCP ? "—" : formatNumber(item.conns)}
                            </TableCell>
                            <TableCell className="font-mono text-xs tabular-nums">
                              {isXTCP ? (
                                <span className="text-muted-foreground">—</span>
                              ) : (
                                <>
                                  <div>↓ {formatBytes(item.bytes_in)}</div>
                                  <div className="text-muted-foreground">
                                    ↑ {formatBytes(item.bytes_out)}
                                  </div>
                                </>
                              )}
                            </TableCell>
                            <TableCell className="text-xs">
                              <div className="flex flex-wrap items-center gap-1">
                                {isXTCP && (
                                  <Badge
                                    variant="outline"
                                    className="text-[10px] bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"
                                    data-testid="xtcp-p2p-badge"
                                  >
                                    {t("traffic.inbound.xtcpNotCounted")}
                                  </Badge>
                                )}
                                {item.wire_bytes_note && (
                                  <Badge
                                    variant="secondary"
                                    className="text-[10px]"
                                  >
                                    {t("traffic.inbound.wireBytesBadge")}
                                  </Badge>
                                )}
                                {!isXTCP && !item.wire_bytes_note && (
                                  <span className="text-muted-foreground">
                                    —
                                  </span>
                                )}
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default TrafficInboundPage;
