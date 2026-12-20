import { useMemo } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AlertTriangle, Loader2 } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  fillInboundTrendBuckets,
  type InboundChartPoint,
} from "@/lib/api/traffic-api";
import type { InboundGranularity } from "@/lib/api/traffic-types";
import { useOptionalResolvedTheme } from "@/components/providers/theme-provider";
import { resolveChartPalette } from "@/lib/chart-palette";
import { formatBytes, formatNumber, parseApiTimestamp } from "@/lib/utils";

const INBOUND_CHART_MARGIN = { top: 8, right: 12, left: 0, bottom: 0 };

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

interface InboundChartTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: InboundChartPoint }>;
  labels: {
    bytesIn: string;
    bytesOut: string;
    count: string;
  };
}

function InboundChartTooltip({
  active,
  payload,
  labels,
}: InboundChartTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0].payload;
  const date = parseApiTimestamp(point.time);
  const title = Number.isNaN(date.getTime())
    ? point.time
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
        <span className="w-2 h-2 rounded-full bg-chart-1" />
        <span className="text-muted-foreground">{labels.bytesIn}:</span>
        <span className="font-mono font-medium tabular-nums">
          {formatBytes(point.bytesIn)}
        </span>
      </p>
      <p className="flex items-center gap-2">
        <span className="w-2 h-2 rounded-full bg-chart-3" />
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

interface InboundMetricBoxProps {
  label: string;
  value: string;
}

export function InboundMetricBox({ label, value }: InboundMetricBoxProps) {
  return (
    <div className="rounded-lg bg-muted/40 border border-border/50 p-2.5">
      <div className="text-[11px] text-muted-foreground">{label}</div>
      <div className="text-base font-bold font-mono tabular-nums mt-0.5">
        {value}
      </div>
    </div>
  );
}

interface InboundTrendChartCardProps {
  title: string;
  description: string;
  points: InboundChartPoint[];
  start?: string;
  end?: string;
  granularity: InboundGranularity;
  isLoading: boolean;
  errorMessage?: string | null;
  emptyText: string;
  labels: {
    bytesIn: string;
    bytesOut: string;
    count: string;
  };
}

export function InboundTrendChartCard({
  title,
  description,
  points,
  start,
  end,
  granularity,
  isLoading,
  errorMessage,
  emptyText,
  labels,
}: InboundTrendChartCardProps) {
  const palette = resolveChartPalette(useOptionalResolvedTheme());
  const axisTick = useMemo(
    () => ({ fontSize: 11, fill: palette.axis }),
    [palette.axis],
  );
  const filledData = useMemo(
    () => fillInboundTrendBuckets(points, start, end, granularity),
    [points, start, end, granularity],
  );

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm font-semibold">{title}</CardTitle>
        <CardDescription className="text-xs">{description}</CardDescription>
      </CardHeader>
      <CardContent>
        {errorMessage ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        ) : isLoading ? (
          <div className="flex items-center justify-center py-10">
            <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
          </div>
        ) : filledData.length === 0 ? (
          <div className="text-center py-10 text-xs text-muted-foreground">
            {emptyText}
          </div>
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={filledData}
                margin={INBOUND_CHART_MARGIN}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke={palette.grid}
                />
                <XAxis
                  dataKey="time"
                  stroke={palette.axis}
                  tick={axisTick}
                  tickFormatter={(v: string) => formatAxisTime(v, granularity)}
                  minTickGap={24}
                />
                <YAxis
                  stroke={palette.axis}
                  tick={axisTick}
                  tickFormatter={(v: number) => formatBytes(v, 0)}
                  width={64}
                />
                <Tooltip content={<InboundChartTooltip labels={labels} />} />
                <Area
                  type="linear"
                  dataKey="bytesIn"
                  stroke={palette.chart1}
                  fill={palette.chart1}
                  fillOpacity={0.18}
                  strokeWidth={2}
                  isAnimationActive={false}
                />
                <Area
                  type="linear"
                  dataKey="bytesOut"
                  stroke={palette.chart3}
                  fill={palette.chart3}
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
  );
}
