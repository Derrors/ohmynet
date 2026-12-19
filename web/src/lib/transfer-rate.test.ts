import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import { useTransferRate } from "./transfer-rate";

interface HookProps {
  download: number | undefined;
  upload: number | undefined;
  windowKey: string;
  sourceKey: string;
  enabled: boolean;
}

describe("useTransferRate", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-10T00:00:00Z"));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("holds back transitional snapshots, computes steady byte/s after >=5s span, and clears on sourceKey or disable", () => {
    const { result, rerender } = renderHook(
      ({ download, upload, windowKey, sourceKey, enabled }: HookProps) =>
        useTransferRate(download, upload, { windowKey, sourceKey, enabled }),
      {
        initialProps: {
          download: 1_000,
          upload: 200,
          windowKey: "w1",
          sourceKey: "inst-a",
          enabled: true,
        },
      },
    );

    // Initial mount enters transitional holdback
    expect(result.current).toBeNull();

    // First changed snapshot consumes holdback
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 2_000,
      upload: 400,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toBeNull();

    // First real sample recorded
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 3_000,
      upload: 600,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toBeNull();

    // Elapsed span < 5s still yields null
    vi.setSystemTime(Date.now() + 3_000);
    rerender({
      download: 9_000,
      upload: 1_800,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toBeNull();

    // Elapsed span = 6s from first real sample (t+2s -> t+8s) computes exact byte/s
    vi.setSystemTime(Date.now() + 3_000);
    rerender({
      download: 15_000,
      upload: 3_000,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toEqual({ download: 2_000, upload: 400 });

    // Changing windowKey does not flash null immediately while re-warming samples
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 15_000,
      upload: 3_000,
      windowKey: "w2",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toEqual({ download: 2_000, upload: 400 });

    // Changing sourceKey immediately clears displayed rate
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 100,
      upload: 50,
      windowKey: "w2",
      sourceKey: "inst-b",
      enabled: true,
    });
    expect(result.current).toBeNull();
  });

  it("ignores out-of-order cumulative dips, clears stale readings after >30s, and resets cleanly when disabled", () => {
    const { result, rerender } = renderHook(
      ({ download, upload, windowKey, sourceKey, enabled }: HookProps) =>
        useTransferRate(download, upload, { windowKey, sourceKey, enabled }),
      {
        initialProps: {
          download: 1_000,
          upload: 100,
          windowKey: "w1",
          sourceKey: "inst-a",
          enabled: true,
        },
      },
    );

    // Consume holdback
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 2_000,
      upload: 200,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });

    // Record baseline sample
    vi.setSystemTime(Date.now() + 1_000);
    rerender({
      download: 5_000,
      upload: 1_000,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });

    // Out-of-order cumulative dip within window is ignored
    vi.setSystemTime(Date.now() + 2_000);
    rerender({
      download: 2_000,
      upload: 400,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toBeNull();

    // Valid monotonic sample >= 5s after baseline produces steady rate (ignoring the dip)
    vi.setSystemTime(Date.now() + 4_000);
    rerender({
      download: 11_000,
      upload: 2_200,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    expect(result.current).toEqual({ download: 1_000, upload: 200 });

    // Going stale (>30s without fresh reading) clears rate via the 5s cleanup timer
    act(() => {
      vi.advanceTimersByTime(35_000);
    });
    expect(result.current).toBeNull();

    // Disabling keeps rate null
    rerender({
      download: 12_000,
      upload: 2_500,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: false,
    });
    expect(result.current).toBeNull();
  });
});
