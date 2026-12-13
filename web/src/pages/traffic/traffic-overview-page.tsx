/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Sources:
 *   - apps/web/app/[locale]/dashboard/components/content/index.tsx (OverviewContent)
 *   - apps/web/components/overview/index.tsx (OverviewTab)
 */

import { useCallback, useEffect, useMemo, useState, useTransition } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { StatsCards } from "@/components/features/traffic/stats-cards";
import {
  TrafficTrendChart,
  type TrendGranularity,
  type TrendTimeRange,
} from "@/components/features/traffic/trend-chart";
import { TopDomainsSimple } from "@/components/features/traffic/top-domains-simple";
import { TopProxiesSimple } from "@/components/features/traffic/top-proxies-simple";
import { TopCountriesSimple } from "@/components/features/traffic/top-countries-simple";
import { trafficApi } from "@/lib/traffic-api";
import { useTrafficWebSocket } from "@/lib/use-traffic-ws";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useTransferRate } from "@/lib/transfer-rate";
import { getTrafficTrendQueryKey } from "@/lib/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/query-config";
import type {
  DomainStats,
  ProxyStats,
  StatsSummary,
  TrafficTrendPoint,
} from "@/lib/traffic-types";
import { useTrafficContext } from "./traffic-context";

const THIRTY_MINUTES_MS = 30 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;
const ONE_DAY_MS = 24 * 60 * 60 * 1000;
const REALTIME_END_TOLERANCE_MS = 2 * 60 * 1000;
const TREND_WS_MIN_PUSH_MS = 3_000;
const EMPTY_DOMAINS: DomainStats[] = [];
const EMPTY_PROXIES: ProxyStats[] = [];

function getMinuteBucket(durationMs: number): number {
  if (durationMs <= 2 * ONE_HOUR_MS) return 1;
  if (durationMs <= 6 * ONE_HOUR_MS) return 2;
  if (durationMs <= 12 * ONE_HOUR_MS) return 5;
  return 10;
}

function getTrendQuickOptions(
  durationMs: number,
  isToday = false,
): TrendTimeRange[] {
  const options: TrendTimeRange[] = [];
  if (durationMs >= THIRTY_MINUTES_MS) options.push("30m");
  if (durationMs >= ONE_HOUR_MS) options.push("1h");
  if (durationMs >= ONE_DAY_MS) options.push("24h");
  if (isToday) options.push("today");
  return options;
}

function getQuickRangeMinutes(range: TrendTimeRange): number {
  if (range === "30m") return 30;
  if (range === "1h") return 60;
  if (range === "today") {
    const now = new Date();
    const midnight = new Date(now);
    midnight.setHours(0, 0, 0, 0);
    return Math.max(1, Math.round((now.getTime() - midnight.getTime()) / 60000));
  }
  return 1440;
}

function getTrendDataSpanMs(points: TrafficTrendPoint[]): number {
  if (points.length <= 1) return 0;
  let minTs = Number.POSITIVE_INFINITY;
  let maxTs = Number.NEGATIVE_INFINITY;
  for (const pt of points) {
    const d = new Date(pt.time.endsWith("Z") ? pt.time : `${pt.time}Z`);
    if (Number.isNaN(d.getTime())) continue;
    const ts = d.getTime();
    if (ts < minTs) minTs = ts;
    if (ts > maxTs) maxTs = ts;
  }
  if (!Number.isFinite(minTs) || !Number.isFinite(maxTs)) return 0;
  return Math.max(0, maxTs - minTs);
}

export default function TrafficOverviewPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const {
    activeInstanceId,
    timeRange,
    timePreset,
    autoRefresh,
    backendStatus,
    summary,
    countryData,
    summaryError,
    isLoading,
  } = useTrafficContext();

  const stableRange = useStableTimeRange(timeRange, { roundToMinute: true });
  const isLiveWindow = autoRefresh && timePreset !== "custom";
  const rate = useTransferRate(summary?.totalDownload, summary?.totalUpload, {
    windowKey: `${stableRange?.start ?? ""}|${stableRange?.end ?? ""}`,
    sourceKey: String(activeInstanceId ?? ""),
    enabled: isLiveWindow && !!activeInstanceId,
  });

  const [domainSort, setDomainSort] = useState<"traffic" | "connections">(
    "traffic",
  );
  const [proxySort, setProxySort] = useState<"traffic" | "connections">(
    "traffic",
  );
  const [countrySort, setCountrySort] = useState<"traffic" | "connections">(
    "traffic",
  );
  const [trendTimeRange, setTrendTimeRange] = useState<TrendTimeRange>("24h");
  const [forceMinuteGranularity, setForceMinuteGranularity] = useState(false);
  const [, startTransition] = useTransition();

  const parsedRange = useMemo(() => {
    const end = new Date(timeRange.end);
    const start = new Date(timeRange.start);
    const validEnd = Number.isNaN(end.getTime()) ? new Date() : end;
    const validStart = Number.isNaN(start.getTime())
      ? new Date(validEnd.getTime() - ONE_DAY_MS)
      : start;
    const durationMs = Math.max(60_000, validEnd.getTime() - validStart.getTime());
    return { start: validStart, end: validEnd, durationMs };
  }, [timeRange.start, timeRange.end]);

  const trendTimeOptions = useMemo(
    () =>
      getTrendQuickOptions(parsedRange.durationMs, timePreset === "today"),
    [parsedRange.durationMs, timePreset],
  );
  const canUseTrendSelector =
    timePreset !== "custom" &&
    trendTimeOptions.length > 1 &&
    parsedRange.durationMs <= ONE_DAY_MS + 60_000;

  useEffect(() => {
    if (!canUseTrendSelector) return;
    if (timePreset === "today" && trendTimeOptions.includes("today")) {
      setTrendTimeRange("today");
    } else if (!trendTimeOptions.includes(trendTimeRange)) {
      setTrendTimeRange(trendTimeOptions[trendTimeOptions.length - 1] ?? "24h");
    }
  }, [canUseTrendSelector, timePreset, trendTimeOptions, trendTimeRange]);

  const trendQuerySpec = useMemo(() => {
    const tzOffsetMinutes = -new Date().getTimezoneOffset();
    const isMultiDay = parsedRange.durationMs > ONE_DAY_MS + 60_000;
    const granularity: TrendGranularity =
      isMultiDay && !forceMinuteGranularity ? "day" : "minute";

    let startIso = parsedRange.start.toISOString();
    const endIso = parsedRange.end.toISOString();
    let minutes = Math.max(1, Math.round(parsedRange.durationMs / 60_000));

    if (canUseTrendSelector) {
      minutes = getQuickRangeMinutes(trendTimeRange);
      startIso = new Date(
        parsedRange.end.getTime() - minutes * 60_000,
      ).toISOString();
    }

    const bucketMinutes =
      granularity === "day"
        ? 1440
        : getMinuteBucket(minutes * 60_000);

    return {
      granularity,
      minutes,
      bucketMinutes,
      start: startIso,
      end: endIso,
      tzOffsetMinutes,
    };
  }, [parsedRange, forceMinuteGranularity, canUseTrendSelector, trendTimeRange]);

  const isNearRealtime =
    Math.abs(Date.now() - parsedRange.end.getTime()) <=
    REALTIME_END_TOLERANCE_MS;
  const wsTrendEnabled = autoRefresh && !!activeInstanceId && isNearRealtime;

  const { status: wsTrendStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: { start: trendQuerySpec.start, end: trendQuerySpec.end },
    minPushIntervalMs: TREND_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeTrend: wsTrendEnabled,
    trendMinutes: trendQuerySpec.minutes,
    trendBucketMinutes: trendQuerySpec.bucketMinutes,
    tzOffsetMinutes: trendQuerySpec.tzOffsetMinutes,
    enabled: wsTrendEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (!stats.trendStats) return;
        const key = getTrafficTrendQueryKey(
          activeInstanceId,
          trendQuerySpec.minutes,
          trendQuerySpec.bucketMinutes,
          { start: trendQuerySpec.start, end: trendQuerySpec.end },
          trendQuerySpec.tzOffsetMinutes,
        );
        queryClient.setQueryData(key, stats.trendStats);
      },
      [activeInstanceId, trendQuerySpec, queryClient],
    ),
  });

  const trendQuery = useQuery({
    queryKey: getTrafficTrendQueryKey(
      activeInstanceId,
      trendQuerySpec.minutes,
      trendQuerySpec.bucketMinutes,
      { start: trendQuerySpec.start, end: trendQuerySpec.end },
      trendQuerySpec.tzOffsetMinutes,
    ),
    queryFn: () =>
      trafficApi.getTrafficTrendAggregated(
        activeInstanceId,
        trendQuerySpec.minutes,
        trendQuerySpec.bucketMinutes,
        { start: trendQuerySpec.start, end: trendQuerySpec.end },
        trendQuerySpec.tzOffsetMinutes,
      ),
    enabled: !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
    refetchInterval:
      wsTrendEnabled && wsTrendStatus === "connected" ? 90_000 : false,
  });

  const trendData = useMemo(
    () => trendQuery.data ?? [],
    [trendQuery.data],
  );

  // 多天窗口数据稀疏时自动回落到分钟粒度（与 neko-master 一致）
  useEffect(() => {
    if (
      trendQuerySpec.granularity === "day" &&
      !forceMinuteGranularity &&
      trendData.length > 0 &&
      trendData.length <= 2 &&
      getTrendDataSpanMs(trendData) <= ONE_DAY_MS
    ) {
      setForceMinuteGranularity(true);
    }
  }, [trendData, trendQuerySpec.granularity, forceMinuteGranularity]);

  useEffect(() => {
    setForceMinuteGranularity(false);
  }, [activeInstanceId, timeRange.start, timeRange.end, trendTimeRange]);

  const handleTrendTimeRangeChange = useCallback(
    (next: TrendTimeRange) => {
      startTransition(() => {
        setTrendTimeRange(next);
        setForceMinuteGranularity(false);
      });
    },
    [],
  );

  const handleViewAllDomains = useCallback(
    () => navigate("/traffic/domains"),
    [navigate],
  );
  const handleViewAllProxies = useCallback(
    () => navigate("/traffic/proxies"),
    [navigate],
  );
  const handleViewAllCountries = useCallback(
    () => navigate("/traffic/countries"),
    [navigate],
  );

  return (
    <div className="space-y-6">
      <StatsCards
        data={summary}
        error={summaryError}
        backendStatus={backendStatus}
        isLoading={isLoading}
        rate={isLiveWindow ? rate : undefined}
      />

      <TrafficTrendChart
        data={trendData}
        granularity={trendQuerySpec.granularity}
        bucketMinutes={trendQuerySpec.bucketMinutes}
        rangeEnd={trendQuerySpec.end}
        timeRange={canUseTrendSelector ? trendTimeRange : undefined}
        timeRangeOptions={trendTimeOptions}
        onTimeRangeChange={
          canUseTrendSelector ? handleTrendTimeRangeChange : undefined
        }
        isLoading={
          isLoading || (trendQuery.isLoading && trendData.length === 0)
        }
        emptyHint={
          backendStatus === "unhealthy"
            ? t("traffic.toolbar.backendUnavailableHint")
            : undefined
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <TopDomainsSimple
          domains={summary?.topDomains ?? EMPTY_DOMAINS}
          sortBy={domainSort}
          onSortChange={setDomainSort}
          onViewAll={handleViewAllDomains}
          isLoading={isLoading}
        />
        <TopProxiesSimple
          proxies={summary?.proxyStats ?? EMPTY_PROXIES}
          sortBy={proxySort}
          onSortChange={setProxySort}
          onViewAll={handleViewAllProxies}
          isLoading={isLoading}
        />
        <TopCountriesSimple
          countries={countryData}
          sortBy={countrySort}
          onSortChange={setCountrySort}
          onViewAll={handleViewAllCountries}
          isLoading={isLoading}
        />
      </div>
    </div>
  );
}
