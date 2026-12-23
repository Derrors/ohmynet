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
import { trafficApi } from "@/lib/api/traffic-api";
import {
  isSameTimeRange,
  useStableTimeRange,
} from "@/lib/hooks/use-stable-time-range";
import { useTransferRate } from "@/lib/hooks/transfer-rate";
import { getTrafficTrendQueryKey } from "@/lib/queries/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import type {
  DomainStats,
  ProxyStats,
  StatsSummary,
  TrafficTrendPoint,
} from "@/lib/api/traffic-types";
import {
  isMatchingTrafficWsFrame,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import {
  applyWsQueryData,
  fetchWithWsPrecedence,
} from "@/lib/queries/ws-cache-guard";
import {
  useSharedTrafficWsSubscription,
  useTrafficContext,
} from "@/lib/traffic-context";

const THIRTY_MINUTES_MS = 30 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;
const ONE_DAY_MS = 24 * 60 * 60 * 1000;
const REALTIME_END_TOLERANCE_MS = 2 * 60 * 1000;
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
    const baseRange = stableRange ?? timeRange;
    const end = new Date(baseRange.end);
    const start = new Date(baseRange.start);
    const validEnd = Number.isNaN(end.getTime()) ? new Date() : end;
    const validStart = Number.isNaN(start.getTime())
      ? new Date(validEnd.getTime() - ONE_DAY_MS)
      : start;
    const durationMs = Math.max(60_000, validEnd.getTime() - validStart.getTime());
    return { start: validStart, end: validEnd, durationMs };
  }, [stableRange, timeRange]);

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
    const tzOffsetMinutes = -new Date().getTimezoneOffset() || 0;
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

  const trendRange = useMemo(
    () => ({ start: trendQuerySpec.start, end: trendQuerySpec.end }),
    [trendQuerySpec.start, trendQuerySpec.end],
  );
  const trendQueryKey = useMemo(
    () =>
      getTrafficTrendQueryKey(
        activeInstanceId,
        trendQuerySpec.minutes,
        trendQuerySpec.bucketMinutes,
        trendRange,
        trendQuerySpec.tzOffsetMinutes,
      ),
    [activeInstanceId, trendQuerySpec, trendRange],
  );
  const isNearRealtime =
    Math.abs(Date.now() - parsedRange.end.getTime()) <=
    REALTIME_END_TOLERANCE_MS;
  // 仅当趋势窗口与工作区窗口完全一致且不超过服务端 WS 上限（30 天）时复用共享 WS；
  // 独立局部窗口（如 24h 工作区下看 30m 趋势）沿用既有聚合趋势 HTTP 查询，不建第二条 socket 也不覆盖全局摘要窗口。
  const canShareWsTrend =
    autoRefresh &&
    !!activeInstanceId &&
    isNearRealtime &&
    trendQuerySpec.minutes >= 1 &&
    trendQuerySpec.minutes <= 30 * 24 * 60 &&
    isSameTimeRange(trendRange, stableRange);

  const handleTrendMessage = useCallback(
    (stats: StatsSummary, meta: TrafficWsFrameMeta) => {
      if (
        !isMatchingTrafficWsFrame(
          meta,
          activeInstanceId,
          trendRange,
          stats.instance?.id,
        )
      ) {
        return;
      }
      // 必须由服务端在信封上精确回显本次趋势订阅参数；未回显或不匹配时仅拒绝趋势片段，不影响同窗摘要
      if (
        meta.trendMinutes !== trendQuerySpec.minutes ||
        meta.trendBucketMinutes !== trendQuerySpec.bucketMinutes ||
        meta.tzOffsetMinutes !== trendQuerySpec.tzOffsetMinutes
      ) {
        return;
      }
      const nextTrend = stats.trendStats ?? [];
      const reportedBucket = nextTrend.find(
        (pt) => pt.bucketMinutes !== undefined,
      )?.bucketMinutes;
      // 保留合法保留期升桶（有效桶 >= 请求桶，例如 10 -> 60），拒绝有效桶反而更细的错位数据
      if (
        reportedBucket !== undefined &&
        reportedBucket < trendQuerySpec.bucketMinutes
      ) {
        return;
      }
      applyWsQueryData(queryClient, trendQueryKey, nextTrend);
    },
    [activeInstanceId, trendQuerySpec, trendRange, trendQueryKey, queryClient],
  );

  const wsTrendStatus = useSharedTrafficWsSubscription(
    "trend",
    canShareWsTrend,
    {
      includeTrend: canShareWsTrend,
      trendMinutes: trendQuerySpec.minutes,
      trendBucketMinutes: trendQuerySpec.bucketMinutes,
      tzOffsetMinutes: trendQuerySpec.tzOffsetMinutes,
    },
    handleTrendMessage,
    {
      expectedInstance: activeInstanceId,
      expectedRange: trendRange,
    },
  );

  const trendQuery = useQuery({
    queryKey: trendQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, trendQueryKey, () =>
        trafficApi.getTrafficTrendAggregated(
          activeInstanceId,
          trendQuerySpec.minutes,
          trendQuerySpec.bucketMinutes,
          trendRange,
          trendQuerySpec.tzOffsetMinutes,
        ),
      ),
    enabled: !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
    refetchInterval:
      !autoRefresh || !isNearRealtime
        ? false
        : canShareWsTrend && wsTrendStatus === "connected"
          ? 90_000
          : 15_000,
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
        showTotalsSummary={canUseTrendSelector && trendTimeRange !== timePreset}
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
