import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxyApi from "@/lib/api/proxy-api";
import * as proxyConsoleApi from "@/lib/api/proxy-console-api";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import ProxyLayout from "./proxy-layout";
import ProxyConsolePage from "./proxy-console-page";
import { ProxyConsoleLogsPanel } from "./proxy-console-logs-panel";
import * as proxyContextModule from "./proxy-context";
import type { ProxyOutletContext } from "./proxy-context";

const LOG_BATCH_FLUSH_MS = 100;

class FakeLogWebSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSED = 3;
  static instances: FakeLogWebSocket[] = [];

  url: string;
  protocols: string[];
  readyState = FakeLogWebSocket.CONNECTING;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  closed = false;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = Array.isArray(protocols)
      ? protocols
      : protocols
        ? [protocols]
        : [];
    FakeLogWebSocket.instances.push(this);
  }

  emitOpen() {
    this.readyState = FakeLogWebSocket.OPEN;
    this.onopen?.(new Event("open"));
  }

  emitMessage(data: unknown) {
    this.onmessage?.(
      new MessageEvent("message", { data: JSON.stringify(data) }),
    );
  }

  emitError() {
    this.onerror?.(new Event("error"));
  }

  emitClose(code: number, reason = "") {
    this.readyState = FakeLogWebSocket.CLOSED;
    this.closed = true;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }

  close() {
    this.readyState = FakeLogWebSocket.CLOSED;
    this.closed = true;
  }
}

const INSTANCES: MihomoInstanceDTO[] = [
  {
    id: "inst-1",
    name: "edge-a",
    controller_url: "http://127.0.0.1:9090",
    secret: "sec-1",
    config_path: "/data/mihomo/config.yaml",
    reload_path: "",
    manage_config: true,
    auto_apply_owned: false,
    collect_traffic: true,
    enabled: true,
    created: "2026-12-11T08:00:00Z",
    updated: "2026-12-11T08:00:00Z",
  },
  {
    id: "inst-2",
    name: "edge-b",
    controller_url: "http://127.0.0.1:9091",
    secret: "sec-2",
    config_path: "/data/mihomo/config2.yaml",
    reload_path: "",
    manage_config: true,
    auto_apply_owned: false,
    collect_traffic: true,
    enabled: true,
    created: "2026-12-11T09:00:00Z",
    updated: "2026-12-11T09:00:00Z",
  },
];

function makeConnections(count: number): proxyConsoleApi.ConsoleConnectionItem[] {
  return Array.from({ length: count }, (_, idx) => {
    const n = idx + 1;
    return {
      id: `conn-${n}`,
      upload: n * 10,
      download: n * 100,
      start: "2026-12-19T07:00:00Z",
      chains: [n % 2 === 0 ? "PROXY-HK" : "DIRECT"],
      rule: n === count ? "DOMAIN-SUFFIX" : "MATCH",
      rule_payload: n === count ? "target.example.com" : "",
      metadata: {
        network: "tcp",
        type: "HTTPS",
        source_ip: "192.168.1.50",
        source_port: String(40000 + n),
        destination_ip: "198.51.100.10",
        destination_port: "443",
        host: n === count ? "needle-tail.example.com" : `host-${n}.example.com`,
      },
    };
  });
}

function renderConsole(role: "admin" | "viewer" = "admin") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: role === "admin" ? "u-admin" : "u-viewer",
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return {
    qc,
    ...render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/proxy/console?instance=inst-1"]}>
          <Routes>
            <Route path="/proxy" element={<ProxyLayout />}>
              <Route path="console" element={<ProxyConsolePage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    ),
  };
}

describe("ProxyConsolePage pagination and batched log lifecycle", () => {
  const OriginalWebSocket = globalThis.WebSocket;

  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    FakeLogWebSocket.instances = [];
    globalThis.WebSocket = FakeLogWebSocket as unknown as typeof WebSocket;

    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: INSTANCES,
    });
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockImplementation(
      async (id) => ({
        instance_id: id,
        instance_name: id === "inst-1" ? "edge-a" : "edge-b",
        manage_config: true,
        proxy_mode: "full",
        auto_apply_subscriptions: false,
        effective_speedtest_url: "http://example.com/generate_204",
        last_proxy_apply_sha256: "abc",
        current_config_sha256: "abc",
        externally_modified: false,
        can_enable_full: true,
        latest_import_id: "imp-1",
        latest_import_at: "2026-12-11T09:00:00Z",
        latest_round_trip_ok: true,
        counts: {
          manual_nodes: 0,
          sources: 0,
          groups: 0,
          rule_providers: 0,
          rules: 0,
          managed_rules: 0,
        },
        has_pending_changes: false,
      }),
    );
    vi.spyOn(proxyConsoleApi, "getConsoleProxies").mockResolvedValue({
      instance_id: "inst-1",
      effective_speedtest_url: "http://example.com/generate_204",
      groups: [],
      nodes: [],
      proxies: {},
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.WebSocket = OriginalWebSocket;
    cleanup();
    vi.restoreAllMocks();
  });

  it("paginates 1,050 connections on the frontend, filters across full set, clamps on shrink, and preserves close RBAC/confirm", async () => {
    let currentConns = makeConnections(1050);
    vi.spyOn(proxyConsoleApi, "getConsoleConnections").mockImplementation(async () => ({
      instance_id: "inst-1",
      captured_at: "2026-12-19T07:00:00Z",
      upload_total: 10000,
      download_total: 20000,
      connections: currentConns,
    }));
    const closeOneSpy = vi
      .spyOn(proxyConsoleApi, "closeConsoleConnection")
      .mockResolvedValue({ id: "conn-51", closed: true });
    const closeAllSpy = vi
      .spyOn(proxyConsoleApi, "closeAllConsoleConnections")
      .mockResolvedValue({ closed_all: true, previous_count: 1050 });

    const { qc } = renderConsole("admin");

    const connTab = await screen.findByRole("tab", { name: /活动连接|Connections/i });
    fireEvent.mouseDown(connTab);
    fireEvent.click(connTab);

    await waitFor(() => {
      expect(screen.getByText(/host-1\.example\.com/)).toBeInTheDocument();
    });

    // DOM renders only one page (50 rows), never all 1,050 rows
    expect(document.querySelectorAll("tbody tr")).toHaveLength(50);
    expect(screen.queryByText(/needle-tail\.example\.com/)).not.toBeInTheDocument();

    // Navigate to page 2 -> rows 51..100
    fireEvent.click(screen.getByRole("button", { name: /下一页|Next/i }));
    await waitFor(() => {
      expect(screen.getByText(/host-51\.example\.com/)).toBeInTheDocument();
    });
    expect(screen.queryByText(/host-1\.example\.com/)).not.toBeInTheDocument();

    // Close single connection uses conn.id
    const closeButtons = screen.getAllByRole("button", { name: /^关闭$|^Close$/i });
    fireEvent.click(closeButtons[0]);
    await waitFor(() => {
      expect(closeOneSpy).toHaveBeenCalledWith("inst-1", "conn-51");
    });

    // Close all requires AlertDialog confirmation before calling API
    fireEvent.click(screen.getByRole("button", { name: /关闭全部|Close All/i }));
    expect(closeAllSpy).not.toHaveBeenCalled();
    fireEvent.click(
      await screen.findByRole("button", { name: /确认关闭全部|Confirm Close All/i }),
    );
    await waitFor(() => {
      expect(closeAllSpy).toHaveBeenCalledWith("inst-1");
    });

    // Filtering operates on the full 1,050 collection and surfaces item #1050 on page 1
    const hostFilter = screen.getByPlaceholderText(/按主机|Filter by host/i);
    fireEvent.change(hostFilter, { target: { value: "needle-tail" } });
    await waitFor(() => {
      expect(screen.getByText(/needle-tail\.example\.com/)).toBeInTheDocument();
    });
    expect(document.querySelectorAll("tbody tr")).toHaveLength(1);

    // Clear filter, jump to page 2, then shrink total dataset to 10 items -> clamps back to page 1
    fireEvent.change(hostFilter, { target: { value: "" } });
    await waitFor(() => {
      expect(document.querySelectorAll("tbody tr")).toHaveLength(50);
    });
    fireEvent.click(screen.getByRole("button", { name: /下一页|Next/i }));
    await waitFor(() => {
      expect(screen.getByText(/host-51\.example\.com/)).toBeInTheDocument();
    });

    currentConns = makeConnections(10);
    await act(async () => {
      await qc.invalidateQueries({
        queryKey: ["proxy", "console", "connections", "inst-1"],
      });
    });
    await waitFor(() => {
      expect(screen.getByText(/host-1\.example\.com/)).toBeInTheDocument();
      expect(document.querySelectorAll("tbody tr")).toHaveLength(10);
    });
  });

  it("hides connection close actions for viewer role", async () => {
    vi.spyOn(proxyConsoleApi, "getConsoleConnections").mockResolvedValue({
      instance_id: "inst-1",
      captured_at: "2026-12-19T07:00:00Z",
      upload_total: 100,
      download_total: 200,
      connections: makeConnections(3),
    });

    renderConsole("viewer");
    const connTab = await screen.findByRole("tab", { name: /活动连接|Connections/i });
    fireEvent.mouseDown(connTab);
    fireEvent.click(connTab);

    await waitFor(() => {
      expect(screen.getByText(/host-1\.example\.com/)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /关闭全部|Close All/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^关闭$|^Close$/i })).not.toBeInTheDocument();
  });

  it("batches 1,200 log lines into bounded flush with tail-1000 cap, snapshot replace, pause/clear, and zero reconnect on language switch", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let ticketNum = 0;
    const ticketSpy = vi
      .spyOn(proxyConsoleApi, "issueConsoleLogTicket")
      .mockImplementation(async () => ({
        ticket: `log-tkt-${++ticketNum}`,
        expires_in: 30,
      }));

    renderConsole("admin");

    const logsTab = await screen.findByRole("tab", { name: /实时日志|Logs/i });
    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);

    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(1);
    });
    const sock = FakeLogWebSocket.instances[0];
    expect(sock.protocols).toEqual(["ohmynet-ticket.log-tkt-1"]);
    expect(sock.url).not.toContain("log-tkt-1");

    act(() => {
      sock.emitOpen();
    });

    // Burst 1,200 log messages synchronously: nothing commits until bounded flush timer fires
    act(() => {
      for (let i = 1; i <= 1200; i++) {
        sock.emitMessage({
          type: "log",
          entry: {
            seq: i,
            time: "2026-12-19T07:00:00Z",
            type: "info",
            payload: `burst-line-${i}`,
          },
        });
      }
    });
    expect(screen.getByText("0/0")).toBeInTheDocument();

    // Single bounded batch commit (<= 250ms) commits tail 1,000 lines (201..1200)
    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });
    expect(screen.getByText("1000/1000")).toBeInTheDocument();
    expect(screen.getByText("burst-line-1200")).toBeInTheDocument();
    expect(screen.getByText("burst-line-201")).toBeInTheDocument();
    expect(screen.queryByText("burst-line-1")).not.toBeInTheDocument();

    // Snapshot frame replaces existing history
    act(() => {
      sock.emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 9001,
            time: "2026-12-19T07:01:00Z",
            type: "warning",
            payload: "snapshot-entry-1",
          },
        ],
      });
    });
    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });
    expect(screen.getByText("1/1")).toBeInTheDocument();
    expect(screen.getByText("snapshot-entry-1")).toBeInTheDocument();
    expect(screen.queryByText("burst-line-1200")).not.toBeInTheDocument();

    // Pause ignores incoming frames
    fireEvent.click(screen.getByRole("button", { name: /暂停|Pause/i }));
    act(() => {
      sock.emitMessage({
        type: "log",
        entry: { seq: 9002, time: "", type: "info", payload: "ignored-while-paused" },
      });
    });
    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });
    expect(screen.queryByText("ignored-while-paused")).not.toBeInTheDocument();

    // Clear empties immediately
    fireEvent.click(screen.getByRole("button", { name: /清空|Clear/i }));
    expect(screen.getByText("0/0")).toBeInTheDocument();

    // Language switch changes UI copy ONLY — must NOT re-issue ticket or open a 2nd socket
    await act(async () => {
      await i18n.changeLanguage("en");
    });
    expect(ticketSpy).toHaveBeenCalledTimes(1);
    expect(FakeLogWebSocket.instances).toHaveLength(1);
    expect(sock.closed).toBe(false);
    expect(screen.getByText("Live Logs")).toBeInTheDocument();
  });

  it("cancels pending batches and isolates stale generations across instance switch, unmount, and 4003 close", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let ticketNum = 0;
    vi.spyOn(proxyConsoleApi, "issueConsoleLogTicket").mockImplementation(async () => ({
      ticket: `gen-tkt-${++ticketNum}`,
      expires_in: 30,
    }));

    const unauthSpy = vi.fn();
    window.addEventListener("ohmynet:unauthorized", unauthSpy);

    const { rerender, unmount } = render(
      <ProxyConsoleLogsPanel instanceId="inst-1" locale="zh-CN" />,
    );

    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(1);
    });
    const sock1 = FakeLogWebSocket.instances[0];
    act(() => {
      sock1.emitOpen();
      // Enqueue a batch on inst-1, do NOT advance timer yet
      sock1.emitMessage({
        type: "log",
        entry: { seq: 1, time: "", type: "info", payload: "inst1-pending-stale" },
      });
    });

    // Switch to inst-2 BEFORE flush fires -> must cancel inst-1 batch and close sock1
    rerender(<ProxyConsoleLogsPanel instanceId="inst-2" locale="zh-CN" />);

    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(2);
    });
    expect(sock1.closed).toBe(true);
    const sock2 = FakeLogWebSocket.instances[1];
    act(() => {
      sock2.emitOpen();
      // Even if a late frame somehow arrives on closed sock1, generation guard rejects it
      sock1.emitMessage({
        type: "log",
        entry: { seq: 2, time: "", type: "info", payload: "inst1-late-frame" },
      });
      sock2.emitMessage({
        type: "log",
        entry: { seq: 10, time: "", type: "info", payload: "inst2-fresh-frame" },
      });
    });

    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });

    expect(screen.getByText("inst2-fresh-frame")).toBeInTheDocument();
    expect(screen.queryByText("inst1-pending-stale")).not.toBeInTheDocument();
    expect(screen.queryByText("inst1-late-frame")).not.toBeInTheDocument();

    // 4003 close dispatches global unauthorized event
    act(() => {
      sock2.emitClose(4003, "unauthorized");
    });
    expect(unauthSpy).toHaveBeenCalledTimes(1);

    unmount();
    expect(sock2.closed).toBe(true);
    window.removeEventListener("ohmynet:unauthorized", unauthSpy);
  });

  it("preserves same-instance connections filters, auto-refresh toggle, and logs paused state across tab switches while closing background log WS", async () => {
    vi.spyOn(proxyConsoleApi, "getConsoleConnections").mockResolvedValue({
      instance_id: "inst-1",
      captured_at: "2026-12-19T08:00:00Z",
      upload_total: 100,
      download_total: 200,
      connections: [
        {
          id: "c-1",
          upload: 10,
          download: 20,
          start: "2026-12-19T07:59:00Z",
          chains: ["PROXY"],
          rule: "MATCH",
          rule_payload: "",
          metadata: {
            network: "tcp",
            type: "HTTPS",
            source_ip: "192.168.1.50",
            source_port: "50000",
            destination_ip: "198.51.100.1",
            host: "needle-tail.example.com",
            destination_port: "443",
          },
        },
      ],
    });
    vi.spyOn(proxyConsoleApi, "issueConsoleLogTicket").mockResolvedValue({
      ticket: "tab-switch-tkt",
      expires_in: 30,
    });

    renderConsole();

    // 1. 切到活动连接：关闭自动刷新、输入主机筛选 needle-tail
    const connTab = await screen.findByRole("tab", { name: "活动连接" });
    fireEvent.mouseDown(connTab);
    fireEvent.click(connTab);
    await screen.findByText(/needle-tail\.example\.com/);

    const autoRefreshSwitch = screen.getByRole("switch", { name: "每 5 秒刷新" });
    expect(autoRefreshSwitch).toHaveAttribute("aria-checked", "true");
    fireEvent.click(autoRefreshSwitch);
    expect(autoRefreshSwitch).toHaveAttribute("aria-checked", "false");

    const hostInput = screen.getByPlaceholderText(
      "按主机 / IP / 进程筛选…",
    ) as HTMLInputElement;
    fireEvent.change(hostInput, { target: { value: "needle-tail" } });
    expect(hostInput.value).toBe("needle-tail");

    // 切到策略组再回到活动连接：自动刷新保持关闭、筛选关键字保持 needle-tail
    const groupsTab = screen.getByRole("tab", { name: "策略组" });
    fireEvent.mouseDown(groupsTab);
    fireEvent.click(groupsTab);

    fireEvent.mouseDown(connTab);
    fireEvent.click(connTab);

    expect(
      await screen.findByRole("switch", { name: "每 5 秒刷新" }),
    ).toHaveAttribute("aria-checked", "false");
    expect(
      (
        screen.getByPlaceholderText(
          "按主机 / IP / 进程筛选…",
        ) as HTMLInputElement
      ).value,
    ).toBe("needle-tail");

    // 2. 切到实时日志：接收快照行并点暂停后，切回策略组再切回日志，
    // 仍保持暂停状态、离开期间旧 WS 已关闭、新帧被忽略，且暂停前冻结的快照行完整保留
    const logsTab = screen.getByRole("tab", { name: "实时日志" });
    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);
    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(1);
    });
    const firstLogSock = FakeLogWebSocket.instances[0];
    act(() => {
      firstLogSock.emitOpen();
      firstLogSock.emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 1,
            time: "2026-12-19T08:00:00Z",
            type: "info",
            payload: "frozen-snapshot-line",
          },
        ],
      });
    });

    fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    expect(screen.getByRole("button", { name: "继续" })).toBeInTheDocument();
    expect(screen.getByText("frozen-snapshot-line")).toBeInTheDocument();

    fireEvent.mouseDown(groupsTab);
    fireEvent.click(groupsTab);
    expect(firstLogSock.closed).toBe(true);

    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);
    expect(
      await screen.findByRole("button", { name: "继续" }),
    ).toBeInTheDocument();
    expect(screen.getByText("frozen-snapshot-line")).toBeInTheDocument();

    // 返回后仍为暂停态：新 WS 连接到达的新帧必须继续被忽略，冻结行保持可见
    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(2);
    });
    const secondLogSock = FakeLogWebSocket.instances[1];
    act(() => {
      secondLogSock.emitOpen();
      secondLogSock.emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 2,
            time: "2026-12-19T08:01:00Z",
            type: "info",
            payload: "ignored-snapshot-after-return",
          },
        ],
      });
    });
    expect(screen.getByText("frozen-snapshot-line")).toBeInTheDocument();
    expect(
      screen.queryByText("ignored-snapshot-after-return"),
    ).not.toBeInTheDocument();

    // 显式清空后再次往返切换 Tab：已清空的历史不得复活
    fireEvent.click(screen.getByRole("button", { name: "清空" }));
    expect(screen.queryByText("frozen-snapshot-line")).not.toBeInTheDocument();
    fireEvent.mouseDown(groupsTab);
    fireEvent.click(groupsTab);
    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);
    expect(
      await screen.findByRole("button", { name: "继续" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("frozen-snapshot-line")).not.toBeInTheDocument();
  });

  it("clears frozen log history on instance or level switch and avoids parent page re-renders during live log commits", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.spyOn(proxyConsoleApi, "issueConsoleLogTicket").mockResolvedValue({
      ticket: "switch-inst-tkt",
      expires_in: 30,
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const ctxSpy = vi.spyOn(proxyContextModule, "useProxyContext");
    const makeCtx = (instanceId: string): ProxyOutletContext => ({
      instances: INSTANCES,
      instanceId,
      selectedInstance:
        INSTANCES.find((inst) => inst.id === instanceId) ?? null,
      status: null,
      statusLoading: false,
      refetchStatus: vi.fn(),
      isAdmin: true,
    });
    function Harness({ instanceId }: { instanceId: string }) {
      const ctx = makeCtx(instanceId);
      return (
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={["/proxy/console"]}>
            <Routes>
              <Route path="/proxy" element={<Outlet context={ctx} />}>
                <Route path="console" element={<ProxyConsolePage />} />
              </Route>
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>
      );
    }

    const { rerender } = render(<Harness instanceId="inst-1" />);

    const logsTab = await screen.findByRole("tab", { name: "实时日志" });
    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);
    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(1);
    });
    act(() => {
      FakeLogWebSocket.instances[0].emitOpen();
    });

    // 实时日志持续批量提交时，父页 ProxyConsolePage 自身不得发生任何重渲染
    const parentRendersBeforeLogs = ctxSpy.mock.calls.length;
    act(() => {
      FakeLogWebSocket.instances[0].emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 1,
            time: "2026-12-19T08:00:00Z",
            type: "info",
            payload: "inst1-frozen-only",
          },
        ],
      });
      for (let i = 2; i <= 25; i++) {
        FakeLogWebSocket.instances[0].emitMessage({
          type: "log",
          entry: {
            seq: i,
            time: "2026-12-19T08:00:01Z",
            type: "info",
            payload: `inst1-burst-${i}`,
          },
        });
      }
    });
    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });
    expect(screen.getByText("inst1-frozen-only")).toBeInTheDocument();
    expect(screen.getByText("inst1-burst-25")).toBeInTheDocument();
    expect(ctxSpy.mock.calls.length).toBe(parentRendersBeforeLogs);

    // 暂停后切换日志级别（info -> debug）：冻结的旧级别快照必须清空且不串行
    fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    const levelTrigger = screen.getByRole("combobox");
    fireEvent.click(levelTrigger);
    const debugOption = await screen.findByRole("option", { name: "debug" });
    fireEvent.click(debugOption);
    await waitFor(() => {
      expect(screen.queryByText("inst1-frozen-only")).not.toBeInTheDocument();
    });

    // 恢复并在 debug 级别写入新快照再暂停，随后切到策略组并切换实例 inst-1 -> inst-2，
    // 切回实时日志不得串出 inst-1 的冻结历史
    fireEvent.click(screen.getByRole("button", { name: "继续" }));
    const latestSock = FakeLogWebSocket.instances.at(-1)!;
    act(() => {
      latestSock.emitOpen();
      latestSock.emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 100,
            time: "2026-12-19T08:02:00Z",
            type: "debug",
            payload: "inst1-debug-frozen",
          },
        ],
      });
    });
    fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    expect(screen.getByText("inst1-debug-frozen")).toBeInTheDocument();

    const groupsTab = screen.getByRole("tab", { name: "策略组" });
    fireEvent.mouseDown(groupsTab);
    fireEvent.click(groupsTab);

    rerender(<Harness instanceId="inst-2" />);

    fireEvent.mouseDown(logsTab);
    fireEvent.click(logsTab);
    expect(
      await screen.findByRole("button", { name: "继续" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("inst1-debug-frozen")).not.toBeInTheDocument();
  });

  it("flushes already-received snapshot when paused within batch window instead of discarding it", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.spyOn(proxyConsoleApi, "issueConsoleLogTicket").mockResolvedValue({
      ticket: "pause-flush-tkt",
      expires_in: 30,
    });

    render(<ProxyConsoleLogsPanel instanceId="inst-1" locale="zh-CN" />);

    await waitFor(() => {
      expect(FakeLogWebSocket.instances).toHaveLength(1);
    });
    const sock = FakeLogWebSocket.instances[0];
    act(() => {
      sock.emitOpen();
      sock.emitMessage({
        type: "snapshot",
        entries: [
          {
            seq: 1,
            time: "2026-12-19T08:00:00Z",
            type: "info",
            payload: "snapshot-before-pause",
          },
        ],
      });
    });

    // 100ms 批次尚未到期即点击暂停：暂停前已收到的快照必须立刻刷出并保留，绝不丢弃
    fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    expect(screen.getByText("snapshot-before-pause")).toBeInTheDocument();

    // 暂停期间到达的行应被忽略
    act(() => {
      sock.emitMessage({
        type: "log",
        entry: {
          seq: 2,
          time: "2026-12-19T08:00:01Z",
          type: "info",
          payload: "ignored-while-paused",
        },
      });
    });

    // 恢复后再收一行：暂停前快照与恢复后新行均可见，暂停期间的行不出现
    fireEvent.click(screen.getByRole("button", { name: "继续" }));
    act(() => {
      sock.emitMessage({
        type: "log",
        entry: {
          seq: 3,
          time: "2026-12-19T08:00:02Z",
          type: "info",
          payload: "log-after-resume",
        },
      });
    });
    await act(async () => {
      vi.advanceTimersByTime(LOG_BATCH_FLUSH_MS);
    });

    expect(screen.getByText("snapshot-before-pause")).toBeInTheDocument();
    expect(screen.getByText("log-after-resume")).toBeInTheDocument();
    expect(screen.queryByText("ignored-while-paused")).not.toBeInTheDocument();
  });

  it("shows HTTPS reverse proxy hint when live log WebSocket fails over https", async () => {
    vi.spyOn(proxyConsoleApi, "issueConsoleLogTicket").mockResolvedValue({
      ticket: "https-proxy-tkt",
      expires_in: 30,
    });
    const origLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: new URL("https://panel.example.com/proxy/console"),
    });
    try {
      render(<ProxyConsoleLogsPanel instanceId="inst-1" locale="zh-CN" />);
      await waitFor(() => {
        expect(FakeLogWebSocket.instances).toHaveLength(1);
      });
      act(() => {
        FakeLogWebSocket.instances[0].emitError();
        FakeLogWebSocket.instances[0].emitClose(1006, "");
      });
      expect(
        await screen.findByText(/OHMYNET_TRUSTED_PROXIES/),
      ).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: origLocation,
      });
    }
  });
});
