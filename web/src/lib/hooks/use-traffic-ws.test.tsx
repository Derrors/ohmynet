import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import { APIError } from "../http-client";
import {
  computeReconnectDelayMs,
  useTrafficWebSocket,
  WS_CLOSE_UNAUTHORIZED,
} from "./use-traffic-ws";
import type { StatsSummary, WSTicketResponse } from "../api/traffic-types";

const WS_TICKET_SUBPROTOCOL_PREFIX = "ohmynet-ticket.";
const WS_THROTTLE_INTERVAL_MS = 500;
const WS_INITIAL_BACKOFF_MS = 1000;
const WS_MAX_BACKOFF_MS = 30_000;
const WS_MIN_JITTER_MS = 250;
const WS_STABLE_OPEN_RESET_MS = 5_000;

class FakeWebSocket {
  readyState = 0; // CONNECTING
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sent: string[] = [];
  closedWith: { code?: number; reason?: string } | null = null;

  constructor(
    public readonly url: string,
    public readonly protocols: string[],
  ) {}

  send(data: string) {
    this.sent.push(data);
  }

  close(code?: number, reason?: string) {
    this.readyState = 3; // CLOSED
    this.closedWith = { code, reason };
  }

  triggerOpen() {
    this.readyState = 1; // OPEN
    this.onopen?.(new Event("open"));
  }

  triggerMessage(payload: unknown) {
    this.onmessage?.(
      new MessageEvent("message", { data: JSON.stringify(payload) }),
    );
  }

  triggerClose(code = 1006, reason = "") {
    this.readyState = 3;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }
}

const SAMPLE_SUMMARY: StatsSummary = {
  totalUpload: 1024,
  totalDownload: 4096,
  totalConnections: 12,
  totalDomains: 3,
  totalIPs: 2,
  totalProxies: 1,
  topDomains: [],
  topIPs: [],
  proxyStats: [],
};

async function flushMicrotasks() {
  await Promise.resolve();
  await Promise.resolve();
}

describe("useTrafficWebSocket", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("computes capped full-jitter exponential backoff delays within expected bounds", () => {
    // Deterministic boundary checks via injected rng
    expect(computeReconnectDelayMs(0, () => 1)).toBe(WS_INITIAL_BACKOFF_MS);
    expect(computeReconnectDelayMs(1, () => 1)).toBe(WS_INITIAL_BACKOFF_MS * 2);
    expect(computeReconnectDelayMs(2, () => 1)).toBe(WS_INITIAL_BACKOFF_MS * 4);
    expect(computeReconnectDelayMs(20, () => 1)).toBe(WS_MAX_BACKOFF_MS);
    expect(computeReconnectDelayMs(0, () => 0)).toBe(WS_MIN_JITTER_MS);
    expect(computeReconnectDelayMs(3, () => 0.5)).toBe(
      Math.floor(0.5 * WS_INITIAL_BACKOFF_MS * 8),
    );

    // Randomized full-jitter samples always stay in [WS_MIN_JITTER_MS, cap]
    for (const attempt of [0, 1, 2, 5, 12]) {
      const cap = Math.min(WS_INITIAL_BACKOFF_MS * Math.pow(2, attempt), WS_MAX_BACKOFF_MS);
      const seen = new Set<number>();
      for (let i = 0; i < 40; i++) {
        const d = computeReconnectDelayMs(attempt);
        expect(d).toBeGreaterThanOrEqual(WS_MIN_JITTER_MS);
        expect(d).toBeLessThanOrEqual(cap);
        seen.add(d);
      }
      expect(seen.size).toBeGreaterThan(1);
    }
  });

  it("issues a one-time ticket and passes it ONLY in Sec-WebSocket-Protocol (never in URL)", async () => {
    const sockets: FakeWebSocket[] = [];
    const issueTicket = vi
      .fn()
      .mockResolvedValue({ ticket: "tok-secret-123", expires_in: 30 });

    const { result, unmount } = renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-1",
        enabled: true,
        issueTicket,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });

    expect(issueTicket).toHaveBeenCalledTimes(1);
    expect(sockets).toHaveLength(1);
    expect(sockets[0].url).toMatch(/\/api\/traffic\/ws$/);
    expect(sockets[0].url).not.toContain("tok-secret-123");
    expect(sockets[0].url).not.toContain("ticket");
    expect(sockets[0].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}tok-secret-123`,
    ]);

    act(() => {
      sockets[0].triggerOpen();
    });
    expect(result.current.status).toBe("connected");
    expect(sockets[0].sent).toHaveLength(1);
    expect(JSON.parse(sockets[0].sent[0])).toMatchObject({
      type: "subscribe",
      instance: "inst-1",
    });

    unmount();
    expect(sockets[0].closedWith).not.toBeNull();
  });

  it("stops reconnecting and invokes onUnauthorized on close code 4003", async () => {
    const sockets: FakeWebSocket[] = [];
    const issueTicket = vi
      .fn()
      .mockResolvedValue({ ticket: "tok-4003", expires_in: 30 });
    const onUnauthorized = vi.fn();

    renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-1",
        enabled: true,
        onUnauthorized,
        issueTicket,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(1);

    act(() => {
      sockets[0].triggerClose(WS_CLOSE_UNAUTHORIZED, "unauthorized");
    });

    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    // Advancing timers must NOT trigger another ticket request or reconnect
    await act(async () => {
      vi.advanceTimersByTime(60_000);
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(1);
    expect(sockets).toHaveLength(1);
  });

  it("re-issues a fresh ticket on every exponential backoff reconnect", async () => {
    const sockets: FakeWebSocket[] = [];
    let counter = 0;
    const issueTicket = vi.fn().mockImplementation(async () => ({
      ticket: `fresh-ticket-${++counter}`,
      expires_in: 30,
    }));

    renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-1",
        enabled: true,
        issueTicket,
        random: () => 1,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(1);
    expect(sockets[0].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}fresh-ticket-1`,
    ]);

    // First disconnect -> 1s backoff -> fresh ticket #2
    act(() => {
      sockets[0].triggerClose(1006);
    });
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(2);
    expect(sockets[1].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}fresh-ticket-2`,
    ]);

    // Second consecutive disconnect -> 2s backoff (not 1s!) -> fresh ticket #3
    act(() => {
      sockets[1].triggerClose(1006);
    });
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(2);

    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(3);
    expect(sockets).toHaveLength(3);
    expect(sockets[2].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}fresh-ticket-3`,
    ]);
  });

  it("throttles stats updates to <= 2/sec and stops pushing when disabled (logout)", async () => {
    const sockets: FakeWebSocket[] = [];
    const onMessage = vi.fn();
    const issueTicket = vi
      .fn()
      .mockResolvedValue({ ticket: "tok-throttle", expires_in: 30 });

    const { rerender } = renderHook(
      ({ enabled }) =>
        useTrafficWebSocket({
          instance: "inst-1",
          enabled,
          onMessage,
          issueTicket,
          createWebSocket: (url, protocols) => {
            const sock = new FakeWebSocket(url, protocols);
            sockets.push(sock);
            return sock;
          },
        }),
      { initialProps: { enabled: true } },
    );

    await act(async () => {
      await flushMicrotasks();
    });

    act(() => {
      sockets[0].triggerOpen();
      // Burst 4 messages within 100ms
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 100 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 200 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 300 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 400 },
      });
    });

    // First message delivered immediately; subsequent burst coalesced
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 100 }),
      expect.objectContaining({ instance: "inst-1" }),
    );

    act(() => {
      vi.advanceTimersByTime(WS_THROTTLE_INTERVAL_MS);
    });
    expect(onMessage).toHaveBeenCalledTimes(2);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 400 }),
      expect.objectContaining({ instance: "inst-1" }),
    );

    // Disabling immediately closes socket (e.g. on logout)
    rerender({ enabled: false });
    expect(sockets[0].closedWith).not.toBeNull();
  });

  it("does not leak sockets or timers under React.StrictMode double mount", async () => {
    const sockets: FakeWebSocket[] = [];
    const resolvers: Array<(res: WSTicketResponse) => void> = [];
    const issueTicket = vi.fn(
      () =>
        new Promise<WSTicketResponse>((resolve) => {
          resolvers.push(resolve);
        }),
    );

    const { unmount } = renderHook(
      () =>
        useTrafficWebSocket({
          instance: "inst-strict",
          enabled: true,
          issueTicket,
          random: () => 1,
          createWebSocket: (url, protocols) => {
            const sock = new FakeWebSocket(url, protocols);
            sockets.push(sock);
            return sock;
          },
        }),
      { reactStrictMode: true },
    );

    // StrictMode runs mount -> cleanup -> mount, so two ticket calls are in flight
    expect(resolvers).toHaveLength(2);

    // Resolve the STALE first mount ticket AFTER cleanup already ran
    await act(async () => {
      resolvers[0]({ ticket: "stale-mount-ticket", expires_in: 30 });
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(0);

    // Resolve the ACTIVE second mount ticket
    await act(async () => {
      resolvers[1]({ ticket: "active-mount-ticket", expires_in: 30 });
      await flushMicrotasks();
    });

    const openSockets = sockets.filter((s) => s.closedWith === null);
    expect(sockets).toHaveLength(1);
    expect(openSockets).toHaveLength(1);
    expect(openSockets[0].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}active-mount-ticket`,
    ]);

    act(() => {
      openSockets[0].triggerOpen();
    });
    expect(vi.getTimerCount()).toBe(1); // only stability reset timer

    unmount();
    expect(openSockets[0].closedWith).not.toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("ignores stale ticket when switching instance before issueTicket resolves", async () => {
    const sockets: FakeWebSocket[] = [];
    const resolvers: Array<(res: WSTicketResponse) => void> = [];
    const issueTicket = vi.fn(
      () =>
        new Promise<WSTicketResponse>((resolve) => {
          resolvers.push(resolve);
        }),
    );

    const { rerender, unmount } = renderHook(
      ({ instance }) =>
        useTrafficWebSocket({
          instance,
          enabled: true,
          issueTicket,
          random: () => 1,
          createWebSocket: (url, protocols) => {
            const sock = new FakeWebSocket(url, protocols);
            sockets.push(sock);
            return sock;
          },
        }),
      { initialProps: { instance: "inst-a" } },
    );
    expect(resolvers).toHaveLength(1);

    // Switch instance while inst-a's ticket request is still in flight
    rerender({ instance: "inst-b" });
    expect(resolvers).toHaveLength(2);

    // Resolve inst-b first, then stale inst-a
    await act(async () => {
      resolvers[1]({ ticket: "ticket-b", expires_in: 30 });
      resolvers[0]({ ticket: "ticket-a-stale", expires_in: 30 });
      await flushMicrotasks();
    });

    const openSockets = sockets.filter((s) => s.closedWith === null);
    expect(sockets).toHaveLength(1);
    expect(openSockets).toHaveLength(1);
    expect(openSockets[0].protocols).toEqual([
      `${WS_TICKET_SUBPROTOCOL_PREFIX}ticket-b`,
    ]);

    act(() => {
      openSockets[0].triggerOpen();
    });
    expect(JSON.parse(openSockets[0].sent[0])).toMatchObject({
      type: "subscribe",
      instance: "inst-b",
    });

    unmount();
    expect(openSockets[0].closedWith).not.toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("honors Retry-After backoff on 429 ws-ticket response", async () => {
    const sockets: FakeWebSocket[] = [];
    let attempt = 0;
    const issueTicket = vi.fn().mockImplementation(async () => {
      attempt += 1;
      if (attempt === 1) {
        throw new APIError("too many requests", 429, 22);
      }
      return { ticket: "after-429-ticket", expires_in: 30 };
    });

    const { unmount } = renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-429",
        enabled: true,
        issueTicket,
        random: () => 1,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(1);
    expect(sockets).toHaveLength(0);

    // Must not retry before Retry-After (22s)
    await act(async () => {
      vi.advanceTimersByTime(21_000);
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(1);

    // Retries once 22s elapses
    await act(async () => {
      vi.advanceTimersByTime(1_000);
      await flushMicrotasks();
    });
    expect(issueTicket).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(1);
    unmount();
  });

  it("pauses delivery while document.hidden and flushes latest frame on visibilitychange", async () => {
    const sockets: FakeWebSocket[] = [];
    const onMessage = vi.fn();
    const issueTicket = vi
      .fn()
      .mockResolvedValue({ ticket: "tok-vis", expires_in: 30 });

    let hiddenState = true;
    const hiddenGetter = vi
      .spyOn(document, "hidden", "get")
      .mockImplementation(() => hiddenState);

    const { unmount } = renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-vis",
        enabled: true,
        onMessage,
        issueTicket,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });

    act(() => {
      sockets[0].triggerOpen();
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-vis",
        data: { ...SAMPLE_SUMMARY, totalDownload: 111 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-vis",
        data: { ...SAMPLE_SUMMARY, totalDownload: 999 },
      });
    });

    // While hidden, no frame is delivered
    expect(onMessage).not.toHaveBeenCalled();

    // Becoming visible immediately flushes the latest buffered frame
    act(() => {
      hiddenState = false;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 999 }),
      expect.objectContaining({ instance: "inst-vis" }),
    );

    hiddenGetter.mockRestore();
    unmount();
  });

  it("only resets backoff attempt after stable open duration", async () => {
    const sockets: FakeWebSocket[] = [];
    let n = 0;
    const issueTicket = vi.fn().mockImplementation(async () => ({
      ticket: `stable-${++n}`,
      expires_in: 30,
    }));

    const { unmount } = renderHook(() =>
      useTrafficWebSocket({
        instance: "inst-s8",
        enabled: true,
        issueTicket,
        random: () => 1,
        createWebSocket: (url, protocols) => {
          const sock = new FakeWebSocket(url, protocols);
          sockets.push(sock);
          return sock;
        },
      }),
    );

    await act(async () => {
      await flushMicrotasks();
    });
    // Open then close immediately (before 5s stability threshold)
    act(() => {
      sockets[0].triggerOpen();
      sockets[0].triggerClose(1006);
    });
    // Attempt 0 -> 1000ms
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(2);

    // Again open and immediately close -> attempt was NOT reset, so next delay must be 2000ms
    act(() => {
      sockets[1].triggerOpen();
      sockets[1].triggerClose(1006);
    });
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(2);
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(3);

    // Stay open >= WS_STABLE_OPEN_RESET_MS -> resets attempt back to 0 (next delay 1000ms)
    act(() => {
      sockets[2].triggerOpen();
      vi.advanceTimersByTime(WS_STABLE_OPEN_RESET_MS + 100);
      sockets[2].triggerClose(1006);
    });
    await act(async () => {
      vi.advanceTimersByTime(WS_INITIAL_BACKOFF_MS);
      await flushMicrotasks();
    });
    expect(sockets).toHaveLength(4);
    unmount();
  });

  it("enforces fail-closed instance and range attribution on receive and throttled flush", async () => {
    const sockets: FakeWebSocket[] = [];
    const onMessage = vi.fn();
    const issueTicket = vi
      .fn()
      .mockResolvedValue({ ticket: "tok-attr", expires_in: 30 });

    const range1 = {
      start: "2026-12-19T07:00:00.000Z",
      end: "2026-12-19T08:00:00.000Z",
    };
    const range2 = {
      start: "2026-12-19T08:00:00.000Z",
      end: "2026-12-19T09:00:00.000Z",
    };

    const { rerender, unmount } = renderHook(
      ({ range }) =>
        useTrafficWebSocket({
          instance: "inst-1",
          range,
          enabled: true,
          onMessage,
          issueTicket,
          createWebSocket: (url, protocols) => {
            const sock = new FakeWebSocket(url, protocols);
            sockets.push(sock);
            return sock;
          },
        }),
      { initialProps: { range: range1 as typeof range1 | undefined } },
    );

    await act(async () => {
      await flushMicrotasks();
    });

    act(() => {
      sockets[0].triggerOpen();
      // 1. Missing instance -> rejected
      sockets[0].triggerMessage({
        type: "stats",
        start: range1.start,
        end: range1.end,
        data: { ...SAMPLE_SUMMARY, totalDownload: 1 },
      });
      // 2. Unbound initial snapshot (no start/end) on bounded subscription -> rejected
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 2 },
      });
      // 3. Partial range (missing end) -> rejected
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        start: range1.start,
        data: { ...SAMPLE_SUMMARY, totalDownload: 3 },
      });
      // 4. Mismatched window -> rejected
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        start: range2.start,
        end: range2.end,
        data: { ...SAMPLE_SUMMARY, totalDownload: 4 },
      });
    });
    expect(onMessage).not.toHaveBeenCalled();

    // 5. Exact matching bounded frame (Go RFC3339 without .000 still equals epoch ms) -> delivered with trend meta
    act(() => {
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        start: "2026-12-19T07:00:00Z",
        end: "2026-12-19T08:00:00Z",
        trendMinutes: 60,
        trendBucketMinutes: 10,
        tzOffsetMinutes: 0,
        data: { ...SAMPLE_SUMMARY, totalDownload: 11 },
      });
    });
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 11 }),
      {
        instance: "inst-1",
        start: "2026-12-19T07:00:00Z",
        end: "2026-12-19T08:00:00Z",
        trendMinutes: 60,
        trendBucketMinutes: 10,
        tzOffsetMinutes: 0,
      },
    );

    // 6. Buffer a second range1 frame during throttle window, then switch to range2 -> buffered range1 frame is dropped
    act(() => {
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        start: range1.start,
        end: range1.end,
        data: { ...SAMPLE_SUMMARY, totalDownload: 12 },
      });
    });
    rerender({ range: range2 });
    act(() => {
      vi.advanceTimersByTime(WS_THROTTLE_INTERVAL_MS);
    });
    expect(onMessage).toHaveBeenCalledTimes(1);

    // 7. Unbounded subscription rejects bounded frames and accepts unbound frames
    rerender({ range: undefined });
    act(() => {
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        start: range2.start,
        end: range2.end,
        data: { ...SAMPLE_SUMMARY, totalDownload: 99 },
      });
    });
    expect(onMessage).toHaveBeenCalledTimes(1);

    act(() => {
      sockets[0].triggerMessage({
        type: "stats",
        instance: "inst-1",
        data: { ...SAMPLE_SUMMARY, totalDownload: 77 },
      });
    });
    expect(onMessage).toHaveBeenCalledTimes(2);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 77 }),
      expect.objectContaining({ instance: "inst-1", start: undefined, end: undefined }),
    );
    unmount();
  });
});
