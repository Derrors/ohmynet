/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/charts/trend-chart.tsx
 */

import React, { useEffect, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, BarChart3, Clock, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useOptionalResolvedTheme } from "@/components/providers/theme-provider";
import { resolveChartPalette } from "@/lib/chart-palette";
import { cn, formatBytes, formatBytesPerSecond } from "@/lib/utils";
import type { TrafficTrendPoint } from "@/lib/api/traffic-types";

export type TrendTimeRange = "30m" | "1h" | "24h" | "today";
export type TrendGranularity = "minute" | "day";
type TrendMode = "traffic" | "speed";

interface TrafficTrendChartProps {
  data: TrafficTrendPoint[];
  granularity: TrendGranularity;
  bucketMinutes?: number;
  rangeEnd?: string;
  timeRange?: TrendTimeRange;
  timeRangeOptions?: TrendTimeRange[];
  onTimeRangeChange?: (range: TrendTimeRange) => void;
  showTotalsSummary?: boolean;
  isLoading?: boolean;
  emptyHint?: string;
}

interface TrendTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload: { time: string; download: number; upload: number };
  }>;
  granularity: TrendGranularity;
  formatValue: (value: number) => string;
  labels: { download: string; upload: string; total: string };
}

const TREND_CHART_MARGIN = { top: 8, right: 8, left: 0, bottom: 0 };

function TrendTooltip({
  active,
  payload,
  granularity,
  formatValue,
  labels,
}: TrendTooltipProps) {
  if (active && payload && payload.length) {
    const dataPoint = payload[0].payload;
    const timeStr = dataPoint.time.endsWith("Z")
      ? dataPoint.time
      : `${dataPoint.time}Z`;
    const date = new Date(timeStr);
    const title =
      granularity === "day"
        ? date.toLocaleDateString(undefined, {
            year: "numeric",
            month: "short",
            day: "numeric",
          })
        : date.toLocaleString(undefined, {
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
          });
    return (
      <div className="bg-popover border border-border rounded-lg p-3 shadow-lg">
        <p className="text-xs text-muted-foreground mb-2">{title}</p>
        <div className="space-y-1">
          <p className="text-sm flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-chart-1" />
            <span className="text-muted-foreground">{labels.download}:</span>
            <span className="font-medium tabular-nums">
              {formatValue(dataPoint.download)}
            </span>
          </p>
          <p className="text-sm flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-chart-3" />
            <span className="text-muted-foreground">{labels.upload}:</span>
            <span className="font-medium tabular-nums">
              {formatValue(dataPoint.upload)}
            </span>
          </p>
          <p className="text-sm flex items-center gap-2 pt-1 border-t border-border/50 mt-1">
            <span className="w-2 h-2 rounded-full bg-transparent" />
            <span className="text-muted-foreground">{labels.total}:</span>
            <span className="font-semibold tabular-nums">
              {formatValue(dataPoint.download + dataPoint.upload)}
            </span>
          </p>
        </div>
      </div>
    );
  }
  return null;
}

function useNow(enabled: boolean, intervalMs = 5_000): number {
  const [now, setNow] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const tick = () => setNow(Date.now());
    const first = setTimeout(tick, 0);
    const timer = setInterval(tick, intervalMs);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [enabled, intervalMs]);
  return now;
}

export const TrafficTrendChart = React.memo(function TrafficTrendChart({
  data,
  granularity,
  bucketMinutes = 1,
  rangeEnd,
  timeRange,
  timeRangeOptions = [],
  onTimeRangeChange,
  showTotalsSummary = false,
  isLoading = false,
  emptyHint,
}: TrafficTrendChartProps) {
  const { t } = useTranslation();
  const palette = resolveChartPalette(useOptionalResolvedTheme());
  const [mode, setMode] = useState<TrendMode>("traffic");

  const effectiveBucketMinutes = useMemo(
    () =>
      data.reduce(
        (size, point) => Math.max(size, point.bucketMinutes ?? 0),
        bucketMinutes,
      ),
    [data, bucketMinutes],
  );
  const bucketSeconds = Math.max(60, Math.round(effectiveBucketMinutes * 60));
  const formatValue = mode === "speed" ? formatBytesPerSecond : formatBytes;
  const nowMs = useNow(mode === "speed");
  const rangeEndMs = Math.max(
    rangeEnd ? new Date(rangeEnd).getTime() || 0 : 0,
    nowMs,
  );

  const selectorOptions = useMemo(() => {
    const allOptions: { value: TrendTimeRange; label: string }[] = [
      { value: "30m", label: t("traffic.trend.30m") },
      { value: "1h", label: t("traffic.trend.1h") },
      { value: "24h", label: t("traffic.trend.24h") },
      { value: "today", label: t("traffic.trend.today") },
    ];
    return allOptions.filter((item) => timeRangeOptions.includes(item.value));
  }, [t, timeRangeOptions]);

  const showTimeRangeSelector =
    !!onTimeRangeChange && selectorOptions.length > 1 && !!timeRange;

  const stats = useMemo(() => {
    let totalDownload = 0;
    let totalUpload = 0;
    for (const point of data || []) {
      totalDownload += point.download;
      totalUpload += point.upload;
    }
    return { totalDownload, totalUpload };
  }, [data]);

  const chartData = useMemo(() => {
    const bucketMs = bucketSeconds * 1000;
    const points =
      mode === "speed" && rangeEndMs
        ? data.filter((point) => {
            const start = new Date(
              point.time.endsWith("Z") ? point.time : `${point.time}Z`,
            ).getTime();
            return !Number.isFinite(start) || start + bucketMs <= rangeEndMs;
          })
        : data;

    return points.map((point) => {
      const timeStr = point.time.endsWith("Z") ? point.time : `${point.time}Z`;
      const date = new Date(timeStr);
      const timeLabel =
        granularity === "day"
          ? date.toLocaleDateString(undefined, {
              month: "short",
              day: "numeric",
            })
          : date.toLocaleTimeString(undefined, {
              hour: "2-digit",
              minute: "2-digit",
              hour12: false,
            });
      const scale = mode === "speed" ? bucketSeconds : 1;
      return {
        time: point.time,
        timeLabel,
        download: point.download / scale,
        upload: point.upload / scale,
      };
    });
  }, [data, granularity, mode, bucketSeconds, rangeEndMs]);

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
            <Activity className="w-4 h-4 text-primary" />
            {t("traffic.trend.title")}
          </CardTitle>

          <div className="flex items-center gap-2 flex-wrap">
            {/* Traffic / Speed mode toggle */}
            <div
              className="inline-flex items-center rounded-lg bg-muted/60 p-0.5 border border-border/40"
              role="group"
              aria-label={t("traffic.trend.modeLabel")}
            >
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className={cn(
                  "h-6 px-2.5 text-xs rounded-md gap-1",
                  mode === "traffic"
                    ? "bg-background shadow-xs text-primary"
                    : "text-muted-foreground",
                )}
                onClick={() => setMode("traffic")}
              >
                <BarChart3 className="w-3 h-3" />
                {t("traffic.trend.modeTraffic")}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className={cn(
                  "h-6 px-2.5 text-xs rounded-md gap-1",
                  mode === "speed"
                    ? "bg-background shadow-xs text-primary"
                    : "text-muted-foreground",
                )}
                onClick={() => setMode("speed")}
              >
                <Clock className="w-3 h-3" />
                {t("traffic.trend.modeSpeed")}
              </Button>
            </div>

            {showTimeRangeSelector && (
              <div className="inline-flex items-center rounded-lg bg-muted/60 p-0.5 border border-border/40">
                {selectorOptions.map((opt) => (
                  <Button
                    key={opt.value}
                    type="button"
                    variant="ghost"
                    size="sm"
                    className={cn(
                      "h-6 px-2 text-xs rounded-md",
                      timeRange === opt.value
                        ? "bg-background shadow-xs text-primary"
                        : "text-muted-foreground",
                    )}
                    onClick={() => onTimeRangeChange?.(opt.value)}
                  >
                    {opt.label}
                  </Button>
                ))}
              </div>
            )}
          </div>
        </div>
        {showTotalsSummary && mode === "traffic" && (
          <div className="flex items-center justify-between gap-3 pt-1 text-xs tabular-nums flex-wrap">
            <div className="flex items-center gap-4">
              <span className="text-muted-foreground">
                {t("traffic.trend.totalDownload")}:{" "}
                <span className="font-semibold text-chart-1">
                  {formatBytes(stats.totalDownload)}
                </span>
              </span>
              <span className="text-muted-foreground">
                {t("traffic.trend.totalUpload")}:{" "}
                <span className="font-semibold text-chart-3">
                  {formatBytes(stats.totalUpload)}
                </span>
              </span>
            </div>
            <span className="text-muted-foreground">
              {t("traffic.trend.total")}:{" "}
              <span className="font-semibold text-foreground">
                {formatBytes(stats.totalDownload + stats.totalUpload)}
              </span>
            </span>
          </div>
        )}
      </CardHeader>

      <CardContent>
        {isLoading && chartData.length === 0 ? (
          <div className="h-[260px] flex items-center justify-center text-sm text-muted-foreground gap-2">
            <Loader2 className="h-4 w-4 animate-spin" />
            {t("traffic.trend.loading")}
          </div>
        ) : chartData.length === 0 ? (
          <div className="h-[260px] flex flex-col items-center justify-center text-center rounded-lg border border-dashed border-border/60 bg-card/30 px-4">
            <p className="text-sm font-medium text-muted-foreground">
              {t("traffic.trend.noData")}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {emptyHint || t("traffic.trend.noDataHint")}
            </p>
          </div>
        ) : (
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={chartData}
                margin={TREND_CHART_MARGIN}
              >
                <defs>
                  <linearGradient id="trendDl" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={palette.chart1} stopOpacity={0.32} />
                    <stop offset="95%" stopColor={palette.chart1} stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="trendUl" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={palette.chart3} stopOpacity={0.32} />
                    <stop offset="95%" stopColor={palette.chart3} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke={palette.grid}
                />
                <XAxis
                  dataKey="timeLabel"
                  stroke={palette.axis}
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={28}
                />
                <YAxis
                  stroke={palette.axis}
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  width={68}
                  tickFormatter={(v) => formatValue(Number(v))}
                />
                <Tooltip
                  content={
                    <TrendTooltip
                      granularity={granularity}
                      formatValue={formatValue}
                      labels={{
                        download: t("traffic.chart.download"),
                        upload: t("traffic.chart.upload"),
                        total: t("traffic.trend.total"),
                      }}
                    />
                  }
                />
                <Area
                  type="monotone"
                  dataKey="download"
                  stroke={palette.chart1}
                  strokeWidth={2}
                  fill="url(#trendDl)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="upload"
                  stroke={palette.chart3}
                  strokeWidth={2}
                  fill="url(#trendUl)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
    </Card>
  );
});
