import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "@/i18n";
import { tunnelApi, type FRPServerDTO } from "@/lib/tunnel-api";
import { ServerLogsDialog } from "./frp-dialogs";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  url: string;
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string; lastEventId?: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, Array<(ev: { data: string }) => void>>();

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  addEventListener(type: string, cb: (ev: { data: string }) => void) {
    const arr = this.listeners.get(type) ?? [];
    arr.push(cb);
    this.listeners.set(type, arr);
  }

  removeEventListener(type: string, cb: (ev: { data: string }) => void) {
    const arr = this.listeners.get(type);
    if (!arr) return;
    this.listeners.set(type, arr.filter((fn) => fn !== cb));
  }

  emitEvent(type: string, data = "{}") {
    for (const cb of this.listeners.get(type) ?? []) {
      cb({ data });
    }
  }

  close() {
    this.closed = true;
  }
}

const SAMPLE_SERVER: FRPServerDTO = {
  id: "srv-1",
  name: "vps-edge",
  server_addr: "203.0.113.10",
  server_port: 7000,
  user: "",
  auth_method: "token",
  auth_secret: "",
  auth_config: {},
  transport: {},
  log_config: {},
  metadatas: {},
  tls_client_key: "",
  tls_client_cert: "",
  tls_trusted_ca: "",
  tls_insecure_skip_verify: false,
  tls_unverified: false,
  description: "",
  enabled: true,
  auto_start: true,
  owned_by: "",
  status: "running",
  last_error: "",
  resolved_ips: [],
  resolved_at: "",
  bound_local_ip: "",
  proxy_count: 0,
  online_proxy_count: 0,
  visitor_count: 0,
  created: "2026-12-11T00:00:00Z",
  updated: "2026-12-11T00:00:00Z",
};

describe("ServerLogsDialog SSE single-use ticket reconnect", () => {
  const originalEventSource = globalThis.EventSource;

  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.stubGlobal(
      "EventSource",
      FakeEventSource as unknown as typeof EventSource,
    );
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.stubGlobal("EventSource", originalEventSource);
    vi.restoreAllMocks();
  });

  it("closes EventSource immediately on error and reconnects with a fresh single-use ticket", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.spyOn(tunnelApi, "tailLogs").mockResolvedValue({
      server_id: "srv-1",
      lines: ["[init] frpc started"],
    });
    const ticketSpy = vi
      .spyOn(tunnelApi, "issueLogTicket")
      .mockResolvedValueOnce({
        ticket: "ticket-one",
        expires_in_seconds: 60,
      })
      .mockResolvedValueOnce({
        ticket: "ticket-two",
        expires_in_seconds: 60,
      });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <ServerLogsDialog server={SAMPLE_SERVER} onClose={vi.fn()} />
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(FakeEventSource.instances).toHaveLength(1);
    });
    const first = FakeEventSource.instances[0];
    expect(first.url).toContain("ticket=ticket-one");
    expect(first.closed).toBe(false);

    // 触发 SSE 断开错误，必须立即关闭旧连接并在退避后换领新 ticket
    act(() => {
      first.onerror?.();
    });
    expect(first.closed).toBe(true);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1100);
    });

    await waitFor(() => {
      expect(FakeEventSource.instances).toHaveLength(2);
    });
    const second = FakeEventSource.instances[1];
    expect(ticketSpy).toHaveBeenCalledTimes(2);
    expect(second.url).toContain("ticket=ticket-two");
    expect(second.url).not.toContain("ticket-one");

    unmount();
    expect(second.closed).toBe(true);
  });

  it("deduplicates replayed log lines by SSE id without dropping identical burst lines", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.spyOn(tunnelApi, "tailLogs").mockResolvedValue({
      server_id: "srv-1",
      lines: ["[1] boot", "[burst] identical"],
      entries: [
        { id: "1-1:10", line: "[1] boot" },
        { id: "1-1:30", line: "[burst] identical" },
      ],
    });
    vi.spyOn(tunnelApi, "issueLogTicket")
      .mockResolvedValueOnce({ ticket: "ticket-a", expires_in_seconds: 60 })
      .mockResolvedValueOnce({ ticket: "ticket-b", expires_in_seconds: 60 });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <ServerLogsDialog server={SAMPLE_SERVER} onClose={vi.fn()} />
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(FakeEventSource.instances).toHaveLength(1);
    });
    const first = FakeEventSource.instances[0];
    act(() => {
      first.onopen?.();
      // 首次建连回放与 tailLogs 相同 ID 的行（去重），再收到同毫秒逐字节相同的突发新行（不同 ID，必须保留）。
      first.onmessage?.({ lastEventId: "1-1:10", data: "[1] boot" });
      first.onmessage?.({ lastEventId: "1-1:30", data: "[burst] identical" });
      first.emitEvent("replay-end");
      first.onmessage?.({ lastEventId: "1-1:50", data: "[burst] identical" });
    });

    const pre = document.body.querySelector("pre");
    expect(pre?.textContent).toBe("[1] boot\n[burst] identical\n[burst] identical");

    // 断线重连后服务端回放旧 ID 行 + 断线期间新产生的同文本突发行（新 ID 1-1:70）。
    act(() => {
      first.onerror?.();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1100);
    });
    await waitFor(() => {
      expect(FakeEventSource.instances).toHaveLength(2);
    });

    const second = FakeEventSource.instances[1];
    act(() => {
      second.onopen?.();
      second.onmessage?.({ lastEventId: "1-1:30", data: "[burst] identical" });
      second.onmessage?.({ lastEventId: "1-1:50", data: "[burst] identical" });
      second.onmessage?.({ lastEventId: "1-1:70", data: "[burst] identical" });
      second.emitEvent("replay-end");
      second.onmessage?.({ lastEventId: "1-1:90", data: "[live] after reconnect" });
    });

    expect(pre?.textContent).toBe(
      "[1] boot\n[burst] identical\n[burst] identical\n[burst] identical\n[live] after reconnect",
    );

    unmount();
  });
});
