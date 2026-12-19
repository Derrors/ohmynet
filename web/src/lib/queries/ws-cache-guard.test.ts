import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient } from "@tanstack/react-query";
import { getSummaryQueryKey } from "./stats-query-keys";
import { applyWsQueryData, fetchWithWsPrecedence } from "./ws-cache-guard";

describe("ws-cache-guard lifetime and precedence", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("retains zero guard keys after 16 rolling summary windows are written, removed, and cleared", () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const observedGuardMaps = new Set<Map<unknown, unknown>>();
    const origWeakSet = WeakMap.prototype.set;
    vi.spyOn(WeakMap.prototype, "set").mockImplementation(function (
      this: WeakMap<object, unknown>,
      key: object,
      value: unknown,
    ) {
      if (key === qc && value instanceof Map) {
        observedGuardMaps.add(value);
      }
      return origWeakSet.call(this, key, value);
    });

    const keys = Array.from({ length: 16 }, (_, i) => {
      const start = new Date(Date.UTC(2026, 11, 19, 8, i, 0)).toISOString();
      const end = new Date(Date.UTC(2026, 11, 19, 9, i, 0)).toISOString();
      return getSummaryQueryKey("inst-1", { start, end });
    });

    for (const [idx, key] of keys.entries()) {
      applyWsQueryData(qc, key, { totalDownload: idx + 1 });
      expect(qc.getQueryData<{ totalDownload: number }>(key)?.totalDownload).toBe(
        idx + 1,
      );
    }

    for (const key of keys) {
      qc.removeQueries({ queryKey: key, exact: true });
    }
    qc.clear();

    expect(qc.getQueryCache().getAll()).toHaveLength(0);
    for (const map of observedGuardMaps) {
      expect(map.size).toBe(0);
    }
  });

  it("cleans up all in-flight guard entries after fetches settle (resolved, superseded, or rejected)", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const observedGuardMaps = new Set<Map<unknown, unknown>>();
    const origWeakSet = WeakMap.prototype.set;
    vi.spyOn(WeakMap.prototype, "set").mockImplementation(function (
      this: WeakMap<object, unknown>,
      key: object,
      value: unknown,
    ) {
      if (key === qc && value instanceof Map) {
        observedGuardMaps.add(value);
      }
      return origWeakSet.call(this, key, value);
    });

    for (let i = 0; i < 16; i++) {
      const start = new Date(Date.UTC(2026, 11, 19, 10, i, 0)).toISOString();
      const end = new Date(Date.UTC(2026, 11, 19, 11, i, 0)).toISOString();
      const key = getSummaryQueryKey("inst-1", { start, end });

      if (i % 3 === 0) {
        // WS supersedes in-flight HTTP
        let resolveHttp: ((v: { totalDownload: number }) => void) | null = null;
        const p = fetchWithWsPrecedence(
          qc,
          key,
          () =>
            new Promise<{ totalDownload: number }>((resolve) => {
              resolveHttp = resolve;
            }),
        );
        applyWsQueryData(qc, key, { totalDownload: 1000 + i });
        resolveHttp!({ totalDownload: 10 + i });
        expect(await p).toEqual({ totalDownload: 1000 + i });
      } else if (i % 3 === 1) {
        // Normal HTTP completes without WS interference
        const res = await fetchWithWsPrecedence(qc, key, async () => ({
          totalDownload: 200 + i,
        }));
        expect(res).toEqual({ totalDownload: 200 + i });
      } else {
        // Rejected HTTP still cleans up in finally
        await expect(
          fetchWithWsPrecedence(qc, key, async () => {
            throw new Error("boom");
          }),
        ).rejects.toThrow("boom");
      }

      qc.removeQueries({ queryKey: key, exact: true });
    }

    qc.clear();
    expect(qc.getQueryCache().getAll()).toHaveLength(0);
    expect(observedGuardMaps.size).toBeGreaterThan(0);
    for (const map of observedGuardMaps) {
      expect(map.size).toBe(0);
    }
  });

  it("prevents same-key late HTTP from overwriting newer WS while leaving other keys unaffected", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const keyA = getSummaryQueryKey("inst-1", {
      start: "2026-12-19T07:00:00Z",
      end: "2026-12-19T08:00:00Z",
    });
    const keyB = getSummaryQueryKey("inst-1", {
      start: "2026-12-19T08:00:00Z",
      end: "2026-12-19T09:00:00Z",
    });

    let resolveA: ((v: { totalDownload: number }) => void) | null = null;
    let resolveB: ((v: { totalDownload: number }) => void) | null = null;

    const fetchA = qc.fetchQuery({
      queryKey: keyA,
      queryFn: () =>
        fetchWithWsPrecedence(
          qc,
          keyA,
          () =>
            new Promise<{ totalDownload: number }>((resolve) => {
              resolveA = resolve;
            }),
        ),
    });
    const fetchB = qc.fetchQuery({
      queryKey: keyB,
      queryFn: () =>
        fetchWithWsPrecedence(
          qc,
          keyB,
          () =>
            new Promise<{ totalDownload: number }>((resolve) => {
              resolveB = resolve;
            }),
        ),
    });

    // WS arrives only for keyA with newer value 12
    applyWsQueryData(qc, keyA, { totalDownload: 12 });

    // Late HTTP resolves for both keyA (stale 10) and keyB (valid 99)
    resolveA!({ totalDownload: 10 });
    resolveB!({ totalDownload: 99 });

    await Promise.allSettled([fetchA, fetchB]);

    expect(qc.getQueryData<{ totalDownload: number }>(keyA)).toEqual({
      totalDownload: 12,
    });
    expect(qc.getQueryData<{ totalDownload: number }>(keyB)).toEqual({
      totalDownload: 99,
    });
  });
});
