/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/hooks/use-stable-time-range.ts
 */

import { useMemo } from "react";
import type { TimeRange } from "@/lib/traffic-types";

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
