import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { LinkHourlyPoint, LinkProbePath } from "@/lib/api/netdiag-api";
import { useOptionalResolvedTheme } from "@/components/providers/theme-provider";
import {
  CHART_PALETTES,
  resolveChartPalette,
  type ChartPalette,
} from "@/lib/chart-palette";

export interface RawChartDatum {
  label: string;
  at: string;
  ok: boolean;
  total_ms: number;
  dns_ms: number;
  connect_ms: number;
  tls_ms: number;
  ttfb_ms: number;
  http_status: number;
  error_category: string;
}

interface LinkDiagnosticsChartsProps {
  resolution?: "raw" | "hourly";
  activeDetailPath: LinkProbePath;
  hourlyPoints: (LinkHourlyPoint & { label: string })[];
  rawPoints: RawChartDatum[];
  stageBarData: RawChartDatum[];
}

function CustomLatencyDot(props: {
  cx?: number;
  cy?: number;
  payload?: RawChartDatum;
  palette: ChartPalette;
  haloStroke: string;
}) {
  const { cx, cy, payload, palette, haloStroke } = props;
  if (cx === undefined || cy === undefined || !payload) return null;
  if (!payload.ok) {
    return (
      <circle
        cx={cx}
        cy={cy}
        r={4.5}
        fill={palette.danger}
        stroke={haloStroke}
        strokeWidth={1.5}
      />
    );
  }
  return <circle cx={cx} cy={cy} r={2.5} fill={palette.success} />;
}

/**
 * 连通性测试展开详情图表子模块（按需懒加载，避免未展开时首屏下载 Recharts）。
 */
export default function LinkDiagnosticsCharts({
  resolution,
  activeDetailPath,
  hourlyPoints,
  rawPoints,
  stageBarData,
}: LinkDiagnosticsChartsProps) {
  const { t } = useTranslation();
  const palette = resolveChartPalette(useOptionalResolvedTheme());
  const haloStroke = palette === CHART_PALETTES.dark ? "#141924" : "#FFFFFF";
  const axisTick = useMemo(
    () => ({ fontSize: 11, fill: palette.axis }),
    [palette.axis],
  );

  if (resolution === "hourly") {
    if (hourlyPoints.length === 0) {
      return (
        <p className="text-sm text-muted-foreground py-8 text-center">
          {t("linkDiag.detail.noSamples")}
        </p>
      );
    }
    return (
      <div className="space-y-2">
        <h3 className="text-sm font-medium">
          {t("linkDiag.detail.hourlyLatencyChart")}
        </h3>
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={hourlyPoints}>
              <CartesianGrid strokeDasharray="3 3" stroke={palette.grid} />
              <XAxis
                dataKey="label"
                stroke={palette.axis}
                tick={axisTick}
              />
              <YAxis stroke={palette.axis} tick={axisTick} unit="ms" />
              <Tooltip />
              <Legend />
              <Line
                type="monotone"
                dataKey="p50_ms"
                name="p50 (ms)"
                stroke={palette.success}
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
              <Line
                type="monotone"
                dataKey="p95_ms"
                name="p95 (ms)"
                stroke={palette.warning}
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>
    );
  }

  if (rawPoints.length === 0) {
    return (
      <p className="text-sm text-muted-foreground py-8 text-center">
        {t("linkDiag.detail.noSamples")}
      </p>
    );
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
      <div className="space-y-2">
        <h3 className="text-sm font-medium">
          {t("linkDiag.detail.latencyChart")}
        </h3>
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={rawPoints}>
              <CartesianGrid strokeDasharray="3 3" stroke={palette.grid} />
              <XAxis
                dataKey="label"
                stroke={palette.axis}
                tick={axisTick}
              />
              <YAxis stroke={palette.axis} tick={axisTick} unit="ms" />
              <Tooltip />
              <Line
                type="monotone"
                dataKey="total_ms"
                name={t("linkDiag.detail.totalMs")}
                stroke={palette.chart1}
                strokeWidth={2}
                dot={
                  <CustomLatencyDot
                    palette={palette}
                    haloStroke={haloStroke}
                  />
                }
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium">
          {t("linkDiag.detail.stageChart")}
        </h3>
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={stageBarData}>
              <CartesianGrid strokeDasharray="3 3" stroke={palette.grid} />
              <XAxis
                dataKey="label"
                stroke={palette.axis}
                tick={axisTick}
              />
              <YAxis stroke={palette.axis} tick={axisTick} unit="ms" />
              <Tooltip />
              <Legend />
              <Bar
                dataKey="dns_ms"
                stackId="stages"
                name="DNS"
                fill={palette.chart2}
                isAnimationActive={false}
              />
              <Bar
                dataKey="connect_ms"
                stackId="stages"
                name={
                  activeDetailPath === "proxy"
                    ? t("linkDiag.detail.stageProxyConnect")
                    : t("linkDiag.detail.stageConnect")
                }
                fill={palette.chart3}
                isAnimationActive={false}
              />
              <Bar
                dataKey="tls_ms"
                stackId="stages"
                name="TLS"
                fill={palette.chart4}
                isAnimationActive={false}
              />
              <Bar
                dataKey="ttfb_ms"
                stackId="stages"
                name="TTFB"
                fill={palette.chart5}
                isAnimationActive={false}
              />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
