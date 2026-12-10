/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/countries/country-traffic-chart.tsx
 */

import { useMemo } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { Globe } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { CountryFlag } from "@/components/common/country-flag";
import { formatBytes, formatNumber } from "@/lib/utils";
import { useCountryName } from "@/lib/i18n-country";
import type { CountryStats } from "@/lib/traffic-types";

interface CountryTrafficChartProps {
  data: CountryStats[];
}

const CONTINENT_COLORS: Record<string, string> = {
  AS: "#F59E0B",
  NA: "#3B82F6",
  EU: "#8B5CF6",
  SA: "#10B981",
  AF: "#EF4444",
  OC: "#06B6D4",
  LOCAL: "#6B7280",
  Unknown: "#9CA3AF",
};

function getContinentColor(continent: string): string {
  return CONTINENT_COLORS[continent] || CONTINENT_COLORS.Unknown;
}

interface CountryPieItem {
  name: string;
  code: string;
  value: number;
  download: number;
  upload: number;
  connections: number;
  color: string;
}

function CountryChartTooltip({
  active,
  payload,
  labels,
}: {
  active?: boolean;
  payload?: Array<{ payload: CountryPieItem }>;
  labels: {
    total: string;
    download: string;
    upload: string;
    connections: string;
  };
}) {
  if (!active || !payload?.length) return null;
  const item = payload[0].payload;
  return (
    <div className="bg-popover border border-border p-3 rounded-lg shadow-lg">
      <div className="flex items-center gap-2 mb-2">
        <CountryFlag country={item.code} className="h-4 w-6" />
        <span className="font-medium text-sm">{item.name}</span>
      </div>
      <div className="space-y-1 text-xs tabular-nums">
        <div className="flex justify-between gap-4">
          <span className="text-muted-foreground">{labels.total}:</span>
          <span className="font-medium">{formatBytes(item.value)}</span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-blue-500">↓ {labels.download}:</span>
          <span>{formatBytes(item.download)}</span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-purple-500">↑ {labels.upload}:</span>
          <span>{formatBytes(item.upload)}</span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-emerald-500">{labels.connections}:</span>
          <span>{formatNumber(item.connections)}</span>
        </div>
      </div>
    </div>
  );
}

export function CountryTrafficChart({ data }: CountryTrafficChartProps) {
  const { t } = useTranslation();
  const countryName = useCountryName();

  const chartData = useMemo<CountryPieItem[]>(() => {
    if (!data) return [];
    return [...data]
      .sort(
        (a, b) =>
          b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
      )
      .slice(0, 12)
      .map((country) => ({
        name: countryName(country.country),
        code: country.country,
        value: country.totalDownload + country.totalUpload,
        download: country.totalDownload,
        upload: country.totalUpload,
        connections: country.totalConnections,
        color: getContinentColor(country.continent),
      }));
  }, [data, countryName]);

  if (chartData.length === 0) return null;

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold flex items-center gap-2">
          <Globe className="h-5 w-5 text-primary" />
          {t("traffic.countries.distribution")}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="h-[220px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={chartData}
                cx="50%"
                cy="50%"
                innerRadius={52}
                outerRadius={84}
                paddingAngle={2}
                dataKey="value"
                isAnimationActive={false}
              >
                {chartData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                content={
                  <CountryChartTooltip
                    labels={{
                      total: t("traffic.map.total"),
                      download: t("traffic.map.download"),
                      upload: t("traffic.map.upload"),
                      connections: t("traffic.map.connections"),
                    }}
                  />
                }
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </CardContent>
    </Card>
  );
}
