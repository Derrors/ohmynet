import { describe, expect, it } from "vitest";
import { renderHook } from "@testing-library/react";
import { useStableTimeRange } from "./use-stable-time-range";

describe("useStableTimeRange", () => {
  it("preserves object reference when start and end strings are identical", () => {
    const { result, rerender } = renderHook(
      ({ start, end }) => useStableTimeRange({ start, end }),
      {
        initialProps: {
          start: "2026-12-10T00:00:00.000Z",
          end: "2026-12-10T01:00:00.000Z",
        },
      },
    );

    const first = result.current;
    rerender({
      start: "2026-12-10T00:00:00.000Z",
      end: "2026-12-10T01:00:00.000Z",
    });
    expect(result.current).toBe(first);

    rerender({
      start: "2026-12-10T00:05:00.000Z",
      end: "2026-12-10T01:05:00.000Z",
    });
    expect(result.current).not.toBe(first);
    expect(result.current?.start).toBe("2026-12-10T00:05:00.000Z");
  });

  it("rounds timestamps down to UTC minute when roundToMinute is true", () => {
    const { result } = renderHook(() =>
      useStableTimeRange(
        {
          start: "2026-12-10T00:12:34.567Z",
          end: "2026-12-10T01:23:45.678Z",
        },
        { roundToMinute: true },
      ),
    );
    expect(result.current).toEqual({
      start: "2026-12-10T00:12:00.000Z",
      end: "2026-12-10T01:23:00.000Z",
    });
  });

  it("returns undefined for empty input", () => {
    const { result } = renderHook(() => useStableTimeRange(undefined));
    expect(result.current).toBeUndefined();
  });
});
