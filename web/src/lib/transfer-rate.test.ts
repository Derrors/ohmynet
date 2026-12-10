import { describe, expect, it } from "vitest";
import {
  computeRate,
  initialRateTrackerState,
  pushSample,
  stepRateTracker,
} from "./transfer-rate";

describe("transfer-rate", () => {
  it("computes steady byte/s download and upload rates over a sliding window", () => {
    const samples = pushSample(
      pushSample([], { at: 1_000, download: 1_000, upload: 500 }),
      { at: 6_000, download: 11_000, upload: 3_000 },
    );
    const rate = computeRate(samples, 6_000);
    expect(rate).toEqual({
      download: 2_000,
      upload: 500,
    });
  });

  it("returns null when elapsed span is below MIN_SPAN_MS (5s) or sample is stale", () => {
    const shortSamples = pushSample(
      pushSample([], { at: 1_000, download: 0, upload: 0 }),
      { at: 4_000, download: 3_000, upload: 900 },
    );
    expect(computeRate(shortSamples, 4_000)).toBeNull();

    const okSamples = pushSample(
      pushSample([], { at: 1_000, download: 0, upload: 0 }),
      { at: 7_000, download: 6_000, upload: 1_200 },
    );
    expect(computeRate(okSamples, 7_000)).toEqual({
      download: 1_000,
      upload: 200,
    });
    // Stale (> 30s after last sample)
    expect(computeRate(okSamples, 40_000)).toBeNull();
  });

  it("ignores out-of-order cumulative dips within window and resets after >30s gap", () => {
    let state = pushSample([], { at: 1_000, download: 5_000, upload: 1_000 });
    state = pushSample(state, { at: 3_000, download: 2_000, upload: 400 });
    expect(state).toHaveLength(1);
    expect(state[0]).toEqual({ at: 1_000, download: 5_000, upload: 1_000 });

    // After >30s gap, starts fresh history
    state = pushSample(state, { at: 40_000, download: 100, upload: 50 });
    expect(state).toEqual([{ at: 40_000, download: 100, upload: 50 }]);
  });

  it("holds back transitional snapshots on switch, computes rate after holdback, and clears on sourceKey change", () => {
    let s = initialRateTrackerState;
    // Initial enable enters holdback (holds = 1, pending = initial totals)
    let res = stepRateTracker(s, {
      at: 1_000,
      download: 1_000,
      upload: 200,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    s = res.state;
    expect(res.rate).toBeNull();

    // First changed snapshot consumes the transitional hold (holds -> 0)
    res = stepRateTracker(s, {
      at: 2_000,
      download: 2_000,
      upload: 400,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    s = res.state;
    expect(res.rate).toBeNull();

    // First real sample recorded
    res = stepRateTracker(s, {
      at: 3_000,
      download: 3_000,
      upload: 600,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    s = res.state;
    expect(res.rate).toBeNull();

    // Second real sample >= 5s later produces accurate rate
    res = stepRateTracker(s, {
      at: 9_000,
      download: 15_000,
      upload: 3_000,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: true,
    });
    s = res.state;
    expect(res.rate).toEqual({ download: 2_000, upload: 400 });

    // Changing windowKey resets samples without flashing null
    res = stepRateTracker(s, {
      at: 10_000,
      download: 15_000,
      upload: 3_000,
      windowKey: "w2",
      sourceKey: "inst-a",
      enabled: true,
    });
    s = res.state;
    expect(res.clear).toBe(false);
    expect(res.rate).toBeNull();
    expect(res.state.samples).toEqual([]);

    // Changing sourceKey explicitly clears the displayed reading
    res = stepRateTracker(s, {
      at: 11_000,
      download: 100,
      upload: 50,
      windowKey: "w2",
      sourceKey: "inst-b",
      enabled: true,
    });
    expect(res.clear).toBe(true);
    expect(res.rate).toBeNull();
  });

  it("clears reading and resets samples when disabled", () => {
    const res = stepRateTracker(initialRateTrackerState, {
      at: 1_000,
      download: 1_000,
      upload: 100,
      windowKey: "w1",
      sourceKey: "inst-a",
      enabled: false,
    });
    expect(res.clear).toBe(true);
    expect(res.rate).toBeNull();
    expect(res.state.samples).toEqual([]);
    expect(res.state.enabled).toBe(false);
  });
});
