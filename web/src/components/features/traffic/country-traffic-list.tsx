/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/countries/country-traffic-list.tsx
 */

import { useMemo } from "react";
import { Link2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { CountryFlag } from "@/components/common/country-flag";
import { formatBytes, formatNumber } from "@/lib/utils";
import { useCountryName } from "@/lib/i18n-country";
import type { CountryStats } from "@/lib/traffic-types";

interface CountryTrafficListProps {
  data: CountryStats[];
  sortBy?: "traffic" | "connections";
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

export function CountryTrafficList({
  data,
  sortBy = "traffic",
}: CountryTrafficListProps) {
  const { t } = useTranslation();
  const countryName = useCountryName();

  const countries = useMemo(() => {
    if (!data) return [];
    return data
      .map((country) => ({
        ...country,
        color: getContinentColor(country.continent),
        total: country.totalDownload + country.totalUpload,
      }))
      .sort((a, b) => {
        if (sortBy === "connections") {
          return b.totalConnections - a.totalConnections;
        }
        return b.total - a.total;
      });
  }, [data, sortBy]);

  const totalTraffic = useMemo(
    () => countries.reduce((sum, c) => sum + c.total, 0),
    [countries],
  );

  if (countries.length === 0) {
    return (
      <div className="py-10 text-center text-sm text-muted-foreground">
        {t("traffic.countries.noData")}
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6 gap-3">
      {countries.map((country) => {
        const percentage =
          totalTraffic > 0 ? (country.total / totalTraffic) * 100 : 0;

        return (
          <div
            key={country.country}
            className="p-3 rounded-xl border border-border/50 bg-card/50 hover:bg-card transition-colors"
          >
            <div className="flex items-center gap-2 mb-2">
              <CountryFlag country={country.country} className="h-4 w-6" />
              <p
                className="flex-1 font-medium text-sm truncate"
                title={countryName(country.country)}
              >
                {countryName(country.country)}
              </p>
              <span className="text-base font-bold tabular-nums whitespace-nowrap shrink-0 sm:hidden">
                {formatBytes(country.total)}
              </span>
            </div>

            <div className="space-y-1.5">
              <div className="hidden sm:flex items-baseline justify-between">
                <span className="text-base font-bold tabular-nums whitespace-nowrap">
                  {formatBytes(country.total)}
                </span>
                <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                  {percentage.toFixed(1)}%
                </span>
              </div>

              <div className="h-1 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${percentage}%`,
                    backgroundColor: country.color,
                  }}
                />
              </div>

              <div className="flex items-end justify-between text-xs">
                <div className="flex items-center gap-2 sm:flex-col sm:items-start sm:gap-1 min-w-0">
                  <span className="text-blue-500 tabular-nums whitespace-nowrap">
                    ↓ {formatBytes(country.totalDownload)}
                  </span>
                  <span className="text-purple-500 tabular-nums whitespace-nowrap">
                    ↑ {formatBytes(country.totalUpload)}
                  </span>
                  <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums whitespace-nowrap">
                    <Link2 className="w-3 h-3" />
                    <span>{formatNumber(country.totalConnections)}</span>
                  </span>
                </div>
                <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap shrink-0 sm:hidden">
                  {percentage.toFixed(1)}%
                </span>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
