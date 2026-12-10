import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import {
  computeReconnectDelayMs,
  useTrafficWebSocket,
  WS_CLOSE_UNAUTHORIZED,
  WS_INITIAL_BACKOFF_MS,
  WS_MAX_BACKOFF_MS,
  WS_THROTTLE_INTERVAL_MS,
  WS_TICKET_SUBPROTOCOL_PREFIX,
  type WebSocketLike,
} from "./use-traffic-ws";
import type { StatsSummary } from "./traffic-types";

class FakeWebSocket implements WebSocketLike {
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

describe("useTrafficWebSocket (M2b §2.5 & §7.4)", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("computes capped exponential backoff delays", () => {
    expect(computeReconnectDelayMs(0)).toBe(WS_INITIAL_BACKOFF_MS);
    expect(computeReconnectDelayMs(1)).toBe(WS_INITIAL_BACKOFF_MS * 2);
    expect(computeReconnectDelayMs(2)).toBe(WS_INITIAL_BACKOFF_MS * 4);
    expect(computeReconnectDelayMs(20)).toBe(WS_MAX_BACKOFF_MS);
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
        data: { ...SAMPLE_SUMMARY, totalDownload: 100 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        data: { ...SAMPLE_SUMMARY, totalDownload: 200 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        data: { ...SAMPLE_SUMMARY, totalDownload: 300 },
      });
      sockets[0].triggerMessage({
        type: "stats",
        data: { ...SAMPLE_SUMMARY, totalDownload: 400 },
      });
    });

    // First message delivered immediately; subsequent burst coalesced
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 100 }),
    );

    act(() => {
      vi.advanceTimersByTime(WS_THROTTLE_INTERVAL_MS);
    });
    expect(onMessage).toHaveBeenCalledTimes(2);
    expect(onMessage).toHaveBeenLastCalledWith(
      expect.objectContaining({ totalDownload: 400 }),
    );

    // Disabling immediately closes socket (e.g. on logout)
    rerender({ enabled: false });
    expect(sockets[0].closedWith).not.toBeNull();
  });
});
