/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/countries/world-traffic-map.tsx
 * Adapted: uses local /topojson/countries-110m.json, ThemeProvider, react-i18next.
 */

import { memo, useCallback, useMemo, useState } from "react";
import {
  ComposableMap,
  Geographies,
  Geography,
  ZoomableGroup,
} from "react-simple-maps";
import { scaleLinear } from "d3-scale";
import { Globe, Info } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useTheme } from "@/components/providers/theme-provider";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatBytes, formatNumber } from "@/lib/utils";
import { useCountryName } from "@/lib/i18n-country";
import type { CountryStats } from "@/lib/api/traffic-types";

interface WorldTrafficMapProps {
  data: CountryStats[];
}

const GEO_URL = "/topojson/countries-110m.json";
const MAP_PROJECTION_CONFIG = {
  scale: 150,
  center: [0, 40] as [number, number],
};
const MAP_STYLE = { width: "100%", height: "100%" } as const;
const TOOLTIP_POSITION_STYLE = {
  left: "50%",
  top: "16px",
  transform: "translateX(-50%)",
} as const;
const GEO_BASE_STYLE = {
  outline: "none",
  transition: "fill 200ms ease",
} as const;
const GEO_INTERACTIVE_STYLE = {
  outline: "none",
  transition: "fill 200ms ease",
  cursor: "pointer",
} as const;

const COUNTRY_NAME_MAPPING: Record<string, string> = {
  US: "United States of America",
  CN: "China",
  JP: "Japan",
  SG: "Singapore",
  HK: "Hong Kong",
  TW: "Taiwan",
  KR: "South Korea",
  GB: "United Kingdom",
  DE: "Germany",
  FR: "France",
  NL: "Netherlands",
  CA: "Canada",
  AU: "Australia",
  IN: "India",
  BR: "Brazil",
  RU: "Russia",
  SE: "Sweden",
  CH: "Switzerland",
  IL: "Israel",
};

const MAP_THEME = {
  light: {
    noData: "#f1f5f9",
    stroke: "#cbd5e1",
    scale: ["#e0e7ff", "#818cf8", "#6366f1", "#4f46e5"],
  },
  dark: {
    noData: "#1e2536",
    stroke: "rgba(148, 163, 184, 0.18)",
    scale: ["#312e81", "#4f46e5", "#818cf8", "#c7d2fe"],
  },
} as const;

interface GeoFeatureLike {
  rsmKey: string;
  properties: {
    name?: string;
    ISO_A2?: string;
    iso_a2?: string;
  };
}

interface TooltipData {
  country: string;
  traffic: number;
  download: number;
  upload: number;
  connections: number;
}

interface WorldMapCanvasProps {
  countryMap: ReadonlyMap<string, CountryStats>;
  colorScale: (value: number) => string;
  noDataColor: string;
  strokeColor: string;
  onHoverCountry: (stats: CountryStats) => void;
  onLeaveCountry: () => void;
}

function lookupCountryStats(
  countryMap: ReadonlyMap<string, CountryStats>,
  geo: GeoFeatureLike,
): CountryStats | undefined {
  const geoName = geo.properties?.name ?? "";
  const isoCode = geo.properties?.ISO_A2 || geo.properties?.iso_a2 || "";
  return (
    (isoCode ? countryMap.get(isoCode) : undefined) ?? countryMap.get(geoName)
  );
}

/**
 * 隔离地图投影与全部国家路径到独立 memo 子组件：
 * 悬停高亮改由 CSS hover 处理，鼠标移动更新外层 Tooltip 时不再重新投影 Geographies。
 */
const WorldMapCanvas = memo(function WorldMapCanvas({
  countryMap,
  colorScale,
  noDataColor,
  strokeColor,
  onHoverCountry,
  onLeaveCountry,
}: WorldMapCanvasProps) {
  return (
    <ComposableMap
      projection="geoMercator"
      projectionConfig={MAP_PROJECTION_CONFIG}
      style={MAP_STYLE}
    >
      <ZoomableGroup>
        <Geographies geography={GEO_URL}>
          {({ geographies }) =>
            geographies.map((geo) => {
              const featureLike: GeoFeatureLike = {
                rsmKey: geo.rsmKey,
                properties:
                  (geo.properties as GeoFeatureLike["properties"]) ?? {},
              };
              const stats = lookupCountryStats(countryMap, featureLike);
              const hasTraffic = Boolean(
                stats &&
                  stats.country !== "LOCAL" &&
                  stats.country !== "Unknown" &&
                  stats.country !== "UNKNOWN",
              );
              const fillColor =
                hasTraffic && stats
                  ? colorScale(stats.totalDownload + stats.totalUpload)
                  : noDataColor;
              return (
                <Geography
                  key={geo.rsmKey}
                  geography={geo}
                  fill={fillColor}
                  stroke={strokeColor}
                  strokeWidth={0.5}
                  className={
                    hasTraffic ? "hover:!fill-[#f59e0b]" : undefined
                  }
                  style={hasTraffic ? GEO_INTERACTIVE_STYLE : GEO_BASE_STYLE}
                  onMouseEnter={
                    hasTraffic && stats
                      ? () => onHoverCountry(stats)
                      : undefined
                  }
                  onMouseLeave={hasTraffic ? onLeaveCountry : undefined}
                />
              );
            })
          }
        </Geographies>
      </ZoomableGroup>
    </ComposableMap>
  );
});

export function WorldTrafficMap({ data }: WorldTrafficMapProps) {
  const { t } = useTranslation();
  const { resolvedTheme } = useTheme();
  const mapTheme = resolvedTheme === "dark" ? MAP_THEME.dark : MAP_THEME.light;
  const countryName = useCountryName();
  const [tooltipData, setTooltipData] = useState<TooltipData | null>(null);

  const maxTraffic = useMemo(() => {
    if (!data || data.length === 0) return 1;
    return Math.max(1, ...data.map((d) => d.totalDownload + d.totalUpload));
  }, [data]);

  const colorScale = useMemo(() => {
    const scale = scaleLinear<string>()
      .domain([0, maxTraffic * 0.1, maxTraffic * 0.5, maxTraffic])
      .range([...mapTheme.scale]);
    return (value: number) => scale(value);
  }, [maxTraffic, mapTheme]);

  const countryMap = useMemo(() => {
    const map = new Map<string, CountryStats>();
    if (!data) return map;
    data.forEach((country) => {
      map.set(country.country, country);
      const fullName = COUNTRY_NAME_MAPPING[country.country];
      if (fullName) {
        map.set(fullName, country);
      }
    });
    return map;
  }, [data]);

  const handleHoverCountry = useCallback(
    (countryData: CountryStats) => {
      setTooltipData({
        country: countryName(countryData.country),
        traffic: countryData.totalDownload + countryData.totalUpload,
        download: countryData.totalDownload,
        upload: countryData.totalUpload,
        connections: countryData.totalConnections,
      });
    },
    [countryName],
  );

  const handleLeaveCountry = useCallback(() => {
    setTooltipData(null);
  }, []);

  const topCountries = useMemo(() => {
    if (!data || data.length === 0) return [];
    return [...data]
      .filter((c) => {
        const code = (c.country || "").toUpperCase();
        return (
          code !== "" &&
          code !== "LOCAL" &&
          code !== "UNKNOWN" &&
          code !== "XX" &&
          code !== "PRIVATE"
        );
      })
      .sort(
        (a, b) => b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
      )
      .slice(0, 5);
  }, [data]);

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold flex items-center gap-2">
          <Globe className="h-5 w-5 text-primary" />
          {t("traffic.map.title")}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="relative aspect-[2/1] w-full bg-slate-50 dark:bg-slate-900/50 rounded-lg overflow-hidden">
          <span className="absolute bottom-2 left-2 z-10 inline-flex items-center gap-1 rounded-md bg-background/80 backdrop-blur-xs px-2 py-1 text-[11px] text-muted-foreground pointer-events-none">
            <Info className="h-3 w-3" />
            {t("traffic.map.hoverHint")}
          </span>
          <WorldMapCanvas
            countryMap={countryMap}
            colorScale={colorScale}
            noDataColor={mapTheme.noData}
            strokeColor={mapTheme.stroke}
            onHoverCountry={handleHoverCountry}
            onLeaveCountry={handleLeaveCountry}
          />

          {tooltipData && (
            <div
              className="absolute z-50 pointer-events-none"
              style={TOOLTIP_POSITION_STYLE}
            >
              <div className="bg-popover/95 border border-border px-4 py-3 rounded-lg shadow-lg min-w-[200px]">
                <p className="font-semibold text-sm mb-2">
                  {tooltipData.country}
                </p>
                <div className="space-y-1 text-xs tabular-nums">
                  <div className="flex justify-between gap-4">
                    <span className="text-muted-foreground">
                      {t("traffic.map.total")}:
                    </span>
                    <span className="font-medium">
                      {formatBytes(tooltipData.traffic)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-4">
                    <span className="text-blue-500">
                      ↓ {t("traffic.map.download")}:
                    </span>
                    <span>{formatBytes(tooltipData.download)}</span>
                  </div>
                  <div className="flex justify-between gap-4">
                    <span className="text-purple-500">
                      ↑ {t("traffic.map.upload")}:
                    </span>
                    <span>{formatBytes(tooltipData.upload)}</span>
                  </div>
                  <div className="flex justify-between gap-4">
                    <span className="text-emerald-500">
                      {t("traffic.map.connections")}:
                    </span>
                    <span>{formatNumber(tooltipData.connections)}</span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Color scale legend & Top 5 countries inline summary (matching neko-master) */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-muted-foreground">
          <div className="flex items-center gap-2">
            <span>{t("traffic.map.traffic")}</span>
            <span>{t("traffic.map.low")}</span>
            <div className="flex items-center gap-0.5">
              {mapTheme.scale.map((hex) => (
                <span
                  key={hex}
                  className="w-4 h-2.5 rounded-[2px]"
                  style={{ backgroundColor: hex }}
                />
              ))}
            </div>
            <span>{t("traffic.map.high")}</span>
          </div>

          {topCountries.length > 0 && (
            <div className="flex flex-wrap items-center gap-3">
              {topCountries.map((country) => (
                <span
                  key={country.country}
                  className="inline-flex items-center gap-1 tabular-nums"
                >
                  <span className="font-medium text-foreground">
                    {countryName(country.country)}
                  </span>
                  <span>
                    {formatBytes(country.totalDownload + country.totalUpload)}
                  </span>
                </span>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
