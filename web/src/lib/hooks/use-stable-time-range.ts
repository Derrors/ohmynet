/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/hooks/use-stable-time-range.ts
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { getPresetTimeRange } from "@/lib/api/traffic-api";
import type { TimePreset, TimeRange } from "@/lib/api/traffic-types";

export function isSameTimeRange(a?: TimeRange, b?: TimeRange): boolean {
  if (!a || !b) return a === b;
  const aStart = new Date(a.start).getTime();
  const aEnd = new Date(a.end).getTime();
  const bStart = new Date(b.start).getTime();
  const bEnd = new Date(b.end).getTime();
  if (
    Number.isNaN(aStart) ||
    Number.isNaN(aEnd) ||
    Number.isNaN(bStart) ||
    Number.isNaN(bEnd)
  ) {
    return a.start === b.start && a.end === b.end;
  }
  return aStart === bStart && aEnd === bEnd;
}

export function useStableTimeRange(
  timeRange?: TimeRange,
  options?: { roundToMinute?: boolean },
): TimeRange | undefined {
  return useMemo<TimeRange | undefined>(() => {
    if (!timeRange?.start && !timeRange?.end) return undefined;
    const start = new Date(timeRange.start);
    const end = new Date(timeRange.end);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
      return undefined;
    }
    if (options?.roundToMinute) {
      start.setUTCSeconds(0, 0);
      end.setUTCSeconds(0, 0);
    }
    return { start: start.toISOString(), end: end.toISOString() };
  }, [timeRange?.start, timeRange?.end, options?.roundToMinute]);
}

interface UseRollingTimeRangeOptions {
  initialPreset?: Exclude<TimePreset, "custom">;
  autoRefresh?: boolean;
}

/**
 * 概览页与流量工作区共用的稳定时间窗口状态：
 * - 自动刷新开启且非 custom 预设时，在整分钟边界向前推进；
 * - 暂停或 custom 窗口下保持锁定，不发生时间漂移；
 * - 输出经分钟规整后的 stableRange，保证 queryKey 与请求参数使用同一对起止时间。
 */
export function useRollingTimeRange(options: UseRollingTimeRangeOptions = {}) {
  const { initialPreset = "24h", autoRefresh = true } = options;
  const [timePreset, setTimePreset] = useState<TimePreset>(initialPreset);
  const [timeRange, setTimeRangeState] = useState<TimeRange>(() =>
    getPresetTimeRange(initialPreset),
  );

  const setTimeRange = useCallback(
    (nextRange: TimeRange, nextPreset: TimePreset) => {
      setTimeRangeState(nextRange);
      setTimePreset(nextPreset);
    },
    [],
  );

  const refreshPresetRange = useCallback(() => {
    if (timePreset === "custom") return timeRange;
    const nextRange = getPresetTimeRange(timePreset);
    setTimeRangeState(nextRange);
    return nextRange;
  }, [timePreset, timeRange]);

  useEffect(() => {
    if (!autoRefresh || timePreset === "custom") return;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const scheduleNextMinute = () => {
      const msIntoMinute = Date.now() % 60_000;
      const delay = msIntoMinute === 0 ? 60_000 : 60_000 - msIntoMinute;
      timer = setTimeout(() => {
        setTimeRangeState(getPresetTimeRange(timePreset));
        scheduleNextMinute();
      }, delay);
    };

    scheduleNextMinute();
    return () => {
      if (timer) clearTimeout(timer);
    };
  }, [autoRefresh, timePreset]);

  const stableRange = useStableTimeRange(timeRange, { roundToMinute: true });

  return {
    timeRange,
    timePreset,
    stableRange,
    setTimeRange,
    refreshPresetRange,
  };
}
