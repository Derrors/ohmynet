/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/transfer-rate.ts
 */

import { useEffect, useRef, useState } from "react";

export interface TotalsSample {
  at: number;
  download: number;
  upload: number;
}

export interface TransferRate {
  download: number;
  upload: number;
}

export const RATE_WINDOW_MS = 15_000;
const MIN_SPAN_MS = 5_000;
const MAX_SAMPLE_AGE_MS = 30_000;

export function pushSample(
  samples: TotalsSample[],
  next: TotalsSample,
): TotalsSample[] {
  const last = samples[samples.length - 1];
  if (
    last &&
    next.at - last.at <= MAX_SAMPLE_AGE_MS &&
    next.at >= last.at &&
    (next.download < last.download || next.upload < last.upload)
  ) {
    return samples;
  }
  if (last && (next.at - last.at > MAX_SAMPLE_AGE_MS || next.at < last.at)) {
    return [next];
  }
  if (
    last &&
    next.download === last.download &&
    next.upload === last.upload &&
    next.at === last.at
  ) {
    return samples;
  }
  const kept = samples.filter(
    (sample) => next.at - sample.at <= RATE_WINDOW_MS,
  );
  return [...kept, next];
}

export function computeRate(
  samples: TotalsSample[],
  now: number,
): TransferRate | null {
  if (samples.length < 2) return null;
  const first = samples[0];
  const last = samples[samples.length - 1];
  if (now - last.at > MAX_SAMPLE_AGE_MS) return null;
  const spanMs = last.at - first.at;
  if (spanMs < MIN_SPAN_MS) return null;
  return {
    download: Math.max(0, ((last.download - first.download) * 1000) / spanMs),
    upload: Math.max(0, ((last.upload - first.upload) * 1000) / spanMs),
  };
}

export interface RateTrackerState {
  samples: TotalsSample[];
  windowKey: string;
  sourceKey: string;
  enabled: boolean;
  pending: Pick<TotalsSample, "download" | "upload"> | null;
  holds: number;
}

export interface RateTrackerInput {
  at: number;
  download: number | undefined;
  upload: number | undefined;
  windowKey: string;
  sourceKey: string;
  enabled: boolean;
}

export const initialRateTrackerState: RateTrackerState = {
  samples: [],
  windowKey: "",
  sourceKey: "",
  enabled: false,
  pending: null,
  holds: 0,
};

export function stepRateTracker(
  state: RateTrackerState,
  input: RateTrackerInput,
): { state: RateTrackerState; rate: TransferRate | null; clear: boolean } {
  const { at, download, upload, windowKey, sourceKey, enabled } = input;
  const sourceChanged = state.sourceKey !== sourceKey;
  const switched =
    sourceChanged ||
    state.windowKey !== windowKey ||
    (enabled && !state.enabled);
  const clear = sourceChanged || !enabled;
  const hasTotals = download !== undefined && upload !== undefined;

  let samples = state.samples;
  let pending = state.pending;
  let holds = state.holds;
  if (switched || !enabled) {
    samples = [];
    pending = hasTotals ? { download, upload } : null;
    holds = 1;
  }

  const base = { windowKey, sourceKey, enabled };
  if (!enabled || !hasTotals) {
    return { state: { ...base, samples, pending, holds }, rate: null, clear };
  }
  if (pending && pending.download === download && pending.upload === upload) {
    return { state: { ...base, samples, pending, holds }, rate: null, clear };
  }
  if (holds > 0) {
    return {
      state: {
        ...base,
        samples,
        pending: { download, upload },
        holds: holds - 1,
      },
      rate: null,
      clear,
    };
  }
  samples = pushSample(samples, { at, download, upload });
  return {
    state: { ...base, samples, pending: null, holds: 0 },
    rate: computeRate(samples, at),
    clear,
  };
}

export function useTransferRate(
  download: number | undefined,
  upload: number | undefined,
  {
    windowKey,
    sourceKey,
    enabled,
  }: { windowKey: string; sourceKey: string; enabled: boolean },
): TransferRate | null {
  const trackerRef = useRef<RateTrackerState>(initialRateTrackerState);
  const lastReadingAtRef = useRef(0);
  const [rate, setRate] = useState<TransferRate | null>(null);

  useEffect(() => {
    const now = Date.now();
    const step = stepRateTracker(trackerRef.current, {
      at: now,
      download,
      upload,
      windowKey,
      sourceKey,
      enabled,
    });
    trackerRef.current = step.state;
    if (step.clear) setRate(null);
    if (step.rate) {
      lastReadingAtRef.current = now;
      setRate(step.rate);
    }
  }, [download, upload, windowKey, sourceKey, enabled]);

  useEffect(() => {
    if (!enabled) return;
    const timer = setInterval(() => {
      if (Date.now() - lastReadingAtRef.current > MAX_SAMPLE_AGE_MS) {
        setRate((current) => (current ? null : current));
      }
    }, 5_000);
    return () => clearInterval(timer);
  }, [enabled]);

  return rate;
}
