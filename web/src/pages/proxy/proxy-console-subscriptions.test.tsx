import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxyApi from "@/lib/api/proxy-api";
import * as proxyConsoleApi from "@/lib/api/proxy-console-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import ProxyLayout from "./proxy-layout";
import ProxyConsolePage from "./proxy-console-page";
import ProxyRulesPage from "./proxy-rules-page";
import ProxySubscriptionsPage from "./proxy-subscriptions-page";
import ProxyTakeoverPage from "./proxy-takeover-page";
import { ProxySubscriptionFormDialog } from "./proxy-subscription-dialogs";
import { validateDeviceTemplateClient } from "./device-template-validation";

function mockRole(role: "admin" | "viewer") {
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
}

const SAMPLE_INSTANCES: MihomoInstanceDTO[] = [
  {
    id: "inst-1",
    name: "nas-mihomo",
    controller_url: "http://192.168.1.2:9090",
    secret: "sec-1",
    config_path: "/data/mihomo/config.yaml",
    reload_path: "/root/.config/mihomo/config.yaml",
    manage_config: true,
    auto_apply_owned: true,
    collect_traffic: true,
    enabled: true,
    created: "2026-12-11T08:00:00Z",
    updated: "2026-12-11T08:00:00Z",
  },
];

const BASE_STATUS: proxyApi.InstanceProxyStatus = {
  instance_id: "inst-1",
  instance_name: "nas-mihomo",
  manage_config: true,
  proxy_mode: "full",
  auto_apply_subscriptions: false,
  effective_speedtest_url: "http://example.com/generate_204",
  last_proxy_apply_sha256: "abc123",
  current_config_sha256: "abc123",
  externally_modified: false,
  can_enable_full: true,
  latest_import_id: "imp-1",
  latest_import_at: "2026-12-11T09:00:00Z",
  latest_round_trip_ok: true,
  counts: {
    manual_nodes: 1,
    sources: 1,
    groups: 2,
    rule_providers: 0,
    rules: 2,
    managed_rules: 0,
  },
  has_pending_changes: false,
};

function renderM4bProxyRoute(initialPath: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/proxy" element={<ProxyLayout />}>
            <Route path="takeover" element={<ProxyTakeoverPage />} />
            <Route path="rules" element={<ProxyRulesPage />} />
            <Route path="console" element={<ProxyConsolePage />} />
            <Route path="subscriptions" element={<ProxySubscriptionsPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

class FakeWebSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  url: string;
  protocols: string[];
  readyState = FakeWebSocket.CONNECTING;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = Array.isArray(protocols)
      ? protocols
      : protocols
        ? [protocols]
        : [];
    FakeWebSocket.instances.push(this);
  }

  emitOpen() {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.(new Event("open"));
  }

  emitMessage(data: unknown) {
    this.onmessage?.(
      new MessageEvent("message", { data: JSON.stringify(data) }),
    );
  }

  emitClose(code: number, reason = "") {
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }

  close() {
    this.readyState = FakeWebSocket.CLOSED;
  }
}

describe("Console, Device Subscriptions, and Apply Warnings UI", () => {
  const OriginalWebSocket = globalThis.WebSocket;

  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    mockRole("admin");
    FakeWebSocket.instances = [];
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: SAMPLE_INSTANCES,
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-1",
          name: "MyPhone",
          kind: "client",
          ips: ["192.168.1.50"],
          mac: "",
          notes: "",
          created: "2026-12-11T08:00:00Z",
          updated: "2026-12-11T08:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue(BASE_STATUS);
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([]);
  });

  afterEach(() => {
    globalThis.WebSocket = OriginalWebSocket;
    cleanup();
    vi.restoreAllMocks();
  });

  it("ConsolePage switches Selector node, runs node & group speedtests, and handles providers/connections/logs", async () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

    vi.spyOn(proxyConsoleApi, "getConsoleProxies").mockResolvedValue({
      instance_id: "inst-1",
      effective_speedtest_url: "http://example.com/generate_204",
      groups: [
        {
          name: "PROXY",
          type: "Selector",
          now: "HK-01",
          all: ["HK-01", "JP-01", "DIRECT"],
          delay: 0,
          alive: true,
          udp: true,
        },
      ],
      nodes: [
        {
          name: "HK-01",
          type: "Shadowsocks",
          delay: 42,
          alive: true,
          udp: true,
        },
        {
          name: "JP-01",
          type: "Shadowsocks",
          delay: 0,
          alive: true,
          udp: true,
        },
      ],
      proxies: {
        PROXY: {
          name: "PROXY",
          type: "Selector",
          now: "HK-01",
          all: ["HK-01", "JP-01", "DIRECT"],
          delay: 0,
          alive: true,
          udp: true,
        },
        "HK-01": {
          name: "HK-01",
          type: "Shadowsocks",
          delay: 42,
          alive: true,
          udp: true,
        },
        "JP-01": {
          name: "JP-01",
          type: "Shadowsocks",
          delay: 0,
          alive: true,
          udp: true,
        },
      },
    });
    const selectSpy = vi
      .spyOn(proxyConsoleApi, "selectConsoleProxy")
      .mockResolvedValue({ group: "PROXY", old: "HK-01", now: "JP-01" });
    const delayNodeSpy = vi
      .spyOn(proxyConsoleApi, "delayConsoleProxy")
      .mockResolvedValue({
        name: "JP-01",
        delay: 88,
        url: "http://example.com/generate_204",
        timeout: 5000,
      });
    const delayGroupSpy = vi
      .spyOn(proxyConsoleApi, "delayConsoleGroup")
      .mockResolvedValue({
        group: "PROXY",
        delays: { "HK-01": 35, "JP-01": 91 },
        url: "http://example.com/generate_204",
        timeout: 5000,
      });

    vi.spyOn(proxyConsoleApi, "listConsoleProviders").mockResolvedValue([
      {
        name: "sub-alpha",
        vehicle_type: "HTTP",
        updated_at: "2026-12-11T10:00:00Z",
        count: 12,
        proxies: [],
      },
    ]);
    const refreshProvSpy = vi
      .spyOn(proxyConsoleApi, "refreshConsoleProvider")
      .mockResolvedValue({
        name: "sub-alpha",
        old_count: 12,
        new_count: 14,
      });
    const hcProvSpy = vi
      .spyOn(proxyConsoleApi, "healthCheckConsoleProvider")
      .mockResolvedValue({ name: "sub-alpha", ok: true });

    vi.spyOn(proxyConsoleApi, "getConsoleConnections").mockResolvedValue({
      instance_id: "inst-1",
      captured_at: "2026-12-11T10:01:00Z",
      download_total: 2048,
      upload_total: 1024,
      connections: [
        {
          id: "conn-1",
          metadata: {
            network: "tcp",
            type: "HTTP",
            source_ip: "192.168.1.50",
            source_port: "50000",
            destination_ip: "198.51.100.10",
            destination_port: "443",
            host: "api.example.com",
          },
          upload: 512,
          download: 1024,
          start: "2026-12-11T10:00:50Z",
          chains: ["HK-01", "PROXY"],
          rule: "DOMAIN-SUFFIX",
          rule_payload: "example.com",
        },
        {
          id: "conn-2",
          metadata: {
            network: "tcp",
            type: "HTTP",
            source_ip: "192.168.1.51",
            source_port: "50001",
            destination_ip: "203.0.113.5",
            destination_port: "80",
            host: "other.example.com",
          },
          upload: 100,
          download: 200,
          start: "2026-12-11T10:00:55Z",
          chains: ["DIRECT"],
          rule: "MATCH",
        },
      ],
    });
    const closeOneSpy = vi
      .spyOn(proxyConsoleApi, "closeConsoleConnection")
      .mockResolvedValue({ id: "conn-1", closed: true });
    const closeAllSpy = vi
      .spyOn(proxyConsoleApi, "closeAllConsoleConnections")
      .mockResolvedValue({ closed_all: true, previous_count: 2 });

    const ticketSpy = vi
      .spyOn(proxyConsoleApi, "issueConsoleLogTicket")
      .mockResolvedValue({ ticket: "ticket-abc999", expires_in: 30 });

    renderM4bProxyRoute("/proxy/console");

    // 1. Groups: switch JP-01, single-node test, group test
    await screen.findByText("PROXY");
    fireEvent.click(screen.getByLabelText("将策略组 PROXY 切换到 JP-01"));
    await waitFor(() =>
      expect(selectSpy).toHaveBeenCalledWith("inst-1", "PROXY", "JP-01"),
    );

    fireEvent.click(screen.getByLabelText("测速节点 JP-01"));
    await waitFor(() =>
      expect(delayNodeSpy).toHaveBeenCalledWith("inst-1", "JP-01", {
        timeout: 5000,
      }),
    );
    await screen.findByText("88 ms");

    fireEvent.click(screen.getByRole("button", { name: "整组测速" }));
    await waitFor(() =>
      expect(delayGroupSpy).toHaveBeenCalledWith("inst-1", "PROXY", {
        timeout: 5000,
      }),
    );
    await screen.findByText("35 ms");

    // 2. Providers tab
    fireEvent.mouseDown(screen.getByRole("tab", { name: "Providers" }));
    fireEvent.click(screen.getByRole("tab", { name: "Providers" }));
    await screen.findByText("sub-alpha");
    const provRow = screen.getByText("sub-alpha").closest("tr")!;
    fireEvent.click(within(provRow).getByRole("button", { name: "刷新" }));
    await waitFor(() =>
      expect(refreshProvSpy).toHaveBeenCalledWith("inst-1", "sub-alpha"),
    );
    fireEvent.click(within(provRow).getByRole("button", { name: "健康检查" }));
    await waitFor(() =>
      expect(hcProvSpy).toHaveBeenCalledWith("inst-1", "sub-alpha"),
    );

    // 3. Connections tab: filter + close single + two-step close all
    fireEvent.mouseDown(screen.getByRole("tab", { name: "活动连接" }));
    fireEvent.click(screen.getByRole("tab", { name: "活动连接" }));
    await screen.findByText(/api\.example\.com/);
    expect(screen.getByText(/other\.example\.com/)).toBeInTheDocument();

    fireEvent.change(
      screen.getByPlaceholderText("按主机 / IP / 进程筛选…"),
      { target: { value: "api.example" } },
    );
    expect(screen.queryByText(/other\.example\.com/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    await waitFor(() =>
      expect(closeOneSpy).toHaveBeenCalledWith("inst-1", "conn-1"),
    );

    fireEvent.click(screen.getByRole("button", { name: "关闭全部" }));
    expect(closeAllSpy).not.toHaveBeenCalled();
    await screen.findByText("确认关闭全部活动连接？");
    fireEvent.click(screen.getByRole("button", { name: "确认关闭全部" }));
    await waitFor(() => expect(closeAllSpy).toHaveBeenCalledWith("inst-1"));

    // 4. Logs tab: ticket via Sec-WebSocket-Protocol (never in URL), live message, pause, clear, 4003 unauthorized
    fireEvent.mouseDown(screen.getByRole("tab", { name: "实时日志" }));
    fireEvent.click(screen.getByRole("tab", { name: "实时日志" }));
    await waitFor(() => expect(ticketSpy).toHaveBeenCalledWith("inst-1"));
    await waitFor(() => expect(FakeWebSocket.instances.length).toBe(1));
    const ws = FakeWebSocket.instances[0];
    expect(ws.url).not.toContain("ticket=");
    expect(ws.url).not.toContain("ticket-abc999");
    expect(ws.url).not.toContain("token=");
    expect(ws.protocols).toEqual(["ohmynet-ticket.ticket-abc999"]);

    act(() => {
      ws.emitOpen();
      ws.emitMessage({
        type: "snapshot",
        instance_id: "inst-1",
        level: "info",
        entries: [
          {
            seq: 1,
            time: "2026-12-11T10:01:59Z",
            type: "info",
            payload: "backlog line from ring buffer",
          },
        ],
      });
      ws.emitMessage({
        type: "log",
        entry: {
          seq: 2,
          time: "2026-12-11T10:02:00Z",
          type: "info",
          payload: "connected via HK-01 to example.com",
        },
      });
    });
    await screen.findByText("backlog line from ring buffer");
    await screen.findByText("connected via HK-01 to example.com");

    // Pause blocks incoming lines
    fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    act(() => {
      ws.emitMessage({
        type: "log",
        entry: {
          seq: 3,
          time: "2026-12-11T10:02:01Z",
          type: "warning",
          payload: "paused-should-not-appear",
        },
      });
    });
    expect(
      screen.queryByText("paused-should-not-appear"),
    ).not.toBeInTheDocument();

    // Clear logs
    fireEvent.click(screen.getByRole("button", { name: "清空" }));
    expect(
      screen.queryByText("connected via HK-01 to example.com"),
    ).not.toBeInTheDocument();

    // Close code 4003 dispatches global ohmynet:unauthorized event
    const onUnauthorized = vi.fn();
    window.addEventListener("ohmynet:unauthorized", onUnauthorized);
    try {
      act(() => {
        ws.emitClose(4003, "Session revoked");
      });
      expect(onUnauthorized).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener("ohmynet:unauthorized", onUnauthorized);
    }
  });

  it("SubscriptionsPage creates sub with one-time URL + QR SVG, validates template, warns on include_upstream_urls, rotates, and previews", async () => {
    const baseSub: proxySubApi.DeviceSubscriptionDTO = {
      id: "sub-1",
      instance: "inst-1",
      instance_name: "nas-mihomo",
      name: "iPhone-Main",
      device: "dev-1",
      device_name: "MyPhone",
      token_prefix: "abc123",
      enabled: true,
      format: "mihomo_profile",
      template: "mixed-port: 7890\nmode: rule\n",
      include_upstream_urls: false,
      include_groups: ["PROXY"],
      exclude_rules_with_policies: [],
      update_interval_hours: 24,
      last_fetched_at: "2026-12-11T09:30:00Z",
      last_fetched_ip: "192.168.1.50",
      fetch_count: 5,
    };

    vi.spyOn(proxySubApi, "listDeviceSubscriptions").mockResolvedValue({
      items: [baseSub],
      proxy_mode: "full",
      has_deployed_artifact: true,
      deployed_at: "2026-12-11T09:00:00Z",
      drift_warning: "NAS 当前配置与已部署记录不一致",
      deployed_groups: ["PROXY", "Auto-HK"],
      default_template: "mixed-port: 7890\nmode: rule\n",
      forbidden_template_keys: [
        "proxies",
        "proxy-groups",
        "secret",
        "external-controller",
        "interface-name",
      ],
    });

    const createSpy = vi
      .spyOn(proxySubApi, "createDeviceSubscription")
      .mockResolvedValue({
        ...baseSub,
        id: "sub-2",
        name: "MacBook-Air",
        token_prefix: "tok999",
        token: "tok999_ONE_TIME_SECRET_TOKEN",
      });

    const rotateSpy = vi
      .spyOn(proxySubApi, "rotateDeviceSubscription")
      .mockResolvedValue({
        ...baseSub,
        token_prefix: "rot777",
        token: "rot777_ROTATED_SECRET_TOKEN",
      });

    const previewSpy = vi
      .spyOn(proxySubApi, "previewDeviceSubscription")
      .mockResolvedValue({
        subscription_id: "sub-1",
        format: "mihomo_profile",
        redacted_yaml: "mixed-port: 7890\nproxies:\n  - name: HK-01\n",
        warnings: [
          {
            code: "passthrough_provider_omitted",
            message: "已省略上游 HTTP provider",
          },
        ],
        drift_warning: "NAS 当前配置与已部署记录不一致",
        inline_proxy_count: 3,
        kept_provider_count: 0,
        group_count: 2,
        rule_count: 4,
      });

    renderM4bProxyRoute("/proxy/subscriptions");

    // List + drift warning
    await screen.findByText("iPhone-Main");
    expect(screen.getByText("MyPhone")).toBeInTheDocument();
    expect(screen.getByText("192.168.1.50")).toBeInTheDocument();
    expect(
      screen.getByText("NAS 当前配置与已部署记录不一致"),
    ).toBeInTheDocument();

    // Open Create Dialog -> verify template validation + include_upstream_urls warning
    fireEvent.click(screen.getByRole("button", { name: "新建订阅" }));
    await screen.findByText("新建按设备订阅");

    fireEvent.change(screen.getByLabelText("订阅名称"), {
      target: { value: "MacBook-Air" },
    });

    // Enable include_upstream_urls -> explicit warning shown
    fireEvent.click(
      screen.getByLabelText("包含上游订阅链接（include_upstream_urls）"),
    );
    expect(
      screen.getByText(/上游订阅链接及其中的查询参数\/请求头凭据将随配置下发/),
    ).toBeInTheDocument();

    // Inject forbidden key into template -> validation alert blocks submit
    const tplArea = screen.getByLabelText("客户端模板（YAML）");
    fireEvent.change(tplArea, {
      target: { value: "mixed-port: 7890\nsecret: bad\n" },
    });
    expect(screen.getByText(/禁止的顶层键：secret/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "保存" })).toBeDisabled();

    // Restore clean template and save
    fireEvent.change(tplArea, {
      target: { value: "mixed-port: 7890\nmode: rule\n" },
    });
    expect(screen.getByRole("button", { name: "保存" })).not.toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    await waitFor(() => expect(createSpy).toHaveBeenCalled());

    // One-time token modal with full URL from window.location.origin and local SVG QR code
    await screen.findByText("订阅链接已生成（仅显示一次）");
    const urlInput = screen.getByLabelText("完整订阅链接") as HTMLInputElement;
    expect(urlInput.value).toBe(
      `${window.location.origin}/sub/tok999_ONE_TIME_SECRET_TOKEN`,
    );
    const qrSvg = screen.getByRole("img", { name: "设备订阅二维码" });
    expect(qrSvg.tagName.toLowerCase()).toBe("svg");
    expect(qrSvg.querySelector("path")?.getAttribute("d")).toBeTruthy();

    // Closing modal clears one-time token from DOM
    fireEvent.click(screen.getByRole("button", { name: "我已保存，关闭窗口" }));
    await waitFor(() =>
      expect(
        screen.queryByDisplayValue(/tok999_ONE_TIME_SECRET_TOKEN/),
      ).not.toBeInTheDocument(),
    );

    // Preview modal renders redacted YAML + warnings
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("sub-1"));
    await screen.findByText("已省略上游 HTTP provider");
    expect(screen.getByText(/mixed-port: 7890/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));

    // Rotate token -> confirmation -> one-time modal
    fireEvent.click(screen.getByLabelText("轮换 Token"));
    await screen.findByText("确认轮换订阅 Token？");
    fireEvent.click(screen.getByRole("button", { name: "确认轮换" }));
    await waitFor(() => expect(rotateSpy).toHaveBeenCalledWith("sub-1"));
    await screen.findByText("新订阅链接已生成（仅显示一次）");
    expect(
      (screen.getByLabelText("完整订阅链接") as HTMLInputElement).value,
    ).toContain("rot777_ROTATED_SECRET_TOKEN");
  });

  it("TakeoverPage visibly renders warnings returned by ApplyResponse", async () => {
    vi.spyOn(proxyApi, "previewProxyApply").mockResolvedValue({
      plan_id: "prx_warn_1",
      instance_id: "inst-1",
      instance_name: "nas-mihomo",
      mode: "apply",
      scope: "proxy_keys",
      noop: false,
      before_config_sha256: "aaa",
      after_config_sha256: "bbb",
      externally_modified: false,
      summary: {
        sources: [],
        rule_count_from: 2,
        rule_count_to: 3,
      },
      redacted_config_diff: "+  - DOMAIN-SUFFIX,example.com,DIRECT",
      expires_at: "2026-12-11T10:30:00Z",
    });

    vi.spyOn(proxyApi, "applyProxyPlan").mockResolvedValue({
      plan_id: "prx_warn_1",
      instance_id: "inst-1",
      mode: "proxy_full",
      success: true,
      after_config_sha256: "bbb",
      warnings: [
        "已应用配置，但已部署记录保存失败（旧引用已清空，后续按设备订阅拉取将自动按哈希补建）",
      ],
    });

    renderM4bProxyRoute("/proxy/takeover");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "生成预览" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "确认应用" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "确认应用" }));

    await screen.findByText("本次 Apply 附带告警");
    expect(
      screen.getByText(/已部署记录保存失败（旧引用已清空/),
    ).toBeInTheDocument();
  });

  it("TakeoverPage translates structured warning_codes when deployed state persistence fails", async () => {
    vi.spyOn(proxyApi, "previewProxyApply").mockResolvedValue({
      plan_id: "prx_warn_state_1",
      instance_id: "inst-1",
      instance_name: "nas-mihomo",
      mode: "apply",
      scope: "proxy_keys",
      noop: false,
      before_config_sha256: "aaa",
      after_config_sha256: "bbb",
      externally_modified: false,
      summary: {
        sources: [],
        rule_count_from: 2,
        rule_count_to: 3,
      },
      redacted_config_diff: "+  - DOMAIN-SUFFIX,example.com,DIRECT",
      expires_at: "2026-12-11T10:30:00Z",
    });

    vi.spyOn(proxyApi, "applyProxyPlan").mockResolvedValue({
      plan_id: "prx_warn_state_1",
      instance_id: "inst-1",
      mode: "proxy_full",
      success: true,
      after_config_sha256: "bbb",
      warning_codes: [
        {
          code: "mihomo.proxy_apply_state_save_failed",
          params: { error: "database is locked" },
        },
      ],
      warnings: ["raw duplicate warning should not render alongside warning_codes"],
    });

    renderM4bProxyRoute("/proxy/takeover");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "生成预览" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "确认应用" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "确认应用" }));

    await screen.findByText("本次 Apply 附带告警");
    expect(
      screen.getByText(/保存代理已部署状态失败（database is locked）/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("raw duplicate warning should not render alongside warning_codes"),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/重新生成预览并执行一次应用以刷新基线/),
    ).toBeInTheDocument();
  });

  it("enforces viewer RBAC on Console (read-only) and Subscriptions (admin guard)", async () => {
    mockRole("viewer");
    vi.spyOn(proxyConsoleApi, "getConsoleProxies").mockResolvedValue({
      instance_id: "inst-1",
      effective_speedtest_url: "http://example.com/generate_204",
      groups: [
        {
          name: "PROXY",
          type: "Selector",
          now: "HK-01",
          all: ["HK-01", "JP-01"],
          delay: 0,
          alive: true,
          udp: true,
        },
      ],
      nodes: [],
      proxies: {},
    });

    const { unmount } = renderM4bProxyRoute("/proxy/console");
    await screen.findByText("只读模式（仅管理员可操作）");
    expect(
      screen.queryByRole("button", { name: "整组测速" }),
    ).not.toBeInTheDocument();
    unmount();

    const listSubSpy = vi.spyOn(proxySubApi, "listDeviceSubscriptions");
    renderM4bProxyRoute("/proxy/subscriptions");
    await screen.findByText(/管理员/);
    expect(listSubSpy).not.toHaveBeenCalled();
  });

  it("validateDeviceTemplateClient catches forbidden keys, merge keys, anchors, and binary tags", () => {
    const issues = validateDeviceTemplateClient(
      [
        "mixed-port: 7890",
        "External_Controller: 0.0.0.0:9090",
        "<<: { secret: bad }",
        "!!binary c2VjcmV0: bad",
        "dns: &base",
      ].join("\n"),
    );
    const kinds = new Set(issues.map((i) => i.kind));
    expect(kinds.has("forbidden_key")).toBe(true);
    expect(kinds.has("merge_key")).toBe(true);
    expect(kinds.has("tagged_key")).toBe(true);
    expect(kinds.has("anchor_or_alias")).toBe(true);
  });

  it("RulesPage shows default insert-before-MATCH hint and both previews display rule_unreachable_after_match", async () => {
    vi.spyOn(proxyApi, "listProxyRules").mockResolvedValue([
      {
        id: "r-match",
        instance: "inst-1",
        order: 1,
        raw: "MATCH,PROXY",
        enabled: true,
        note: "",
        created: "2026-12-12T00:00:00Z",
        updated: "2026-12-12T00:00:00Z",
      },
    ]);
    vi.spyOn(proxyApi, "listProxyManagedRules").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyRuleProviders").mockResolvedValue([]);

    // 1. RulesPage Create Rule dialog displays default insert-before-MATCH hint
    const rulesView = renderM4bProxyRoute("/proxy/rules");
    await screen.findByText("MATCH,PROXY");
    fireEvent.click(screen.getByRole("button", { name: "新增规则" }));
    await screen.findByText(/默认位置：未指定顺序时，新规则会自动插入到第一条 MATCH 规则之前/);
    rulesView.unmount();

    // 2. TakeoverPage NAS preview renders rule_unreachable_after_match banner with rule text
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([]);
    vi.spyOn(proxyApi, "previewProxyApply").mockResolvedValue({
      plan_id: "prx_r4_1",
      instance_id: "inst-1",
      instance_name: "nas-mihomo",
      mode: "apply",
      scope: "proxy_keys",
      noop: true,
      before_config_sha256: "aaa",
      after_config_sha256: "aaa",
      externally_modified: false,
      summary: {
        sources: [],
        groups_added: [],
        groups_removed: [],
        groups_changed: [],
        rule_count_from: 2,
        rule_count_to: 2,
      },
      redacted_config_diff: "",
      warnings: [
        {
          code: "rule_unreachable_after_match",
          message:
            "1 rule(s) appear after MATCH and will never be matched: DOMAIN-SUFFIX,after-match.example.com,DIRECT",
          detail: {
            rules: ["DOMAIN-SUFFIX,after-match.example.com,DIRECT"],
            count: 1,
          },
        },
      ],
      expires_at: "2026-12-12T01:00:00Z",
    });

    const takeoverView = renderM4bProxyRoute("/proxy/takeover");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "生成预览" })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await screen.findByText("检测到位于 MATCH 之后的不可达规则（不会自动删除）");
    expect(screen.getByText("rule_unreachable_after_match")).toBeInTheDocument();
    expect(
      screen.getByText("DOMAIN-SUFFIX,after-match.example.com,DIRECT"),
    ).toBeInTheDocument();
    takeoverView.unmount();

    // 3. SubscriptionsPage device preview renders rule_unreachable_after_match warning with rule text
    vi.spyOn(proxySubApi, "listDeviceSubscriptions").mockResolvedValue({
      items: [
        {
          id: "sub-r4",
          instance: "inst-1",
          instance_name: "nas-mihomo",
          name: "Phone-R4",
          token_prefix: "r4tok1",
          enabled: true,
          format: "mihomo_profile",
          include_upstream_urls: false,
          include_groups: [],
          exclude_rules_with_policies: [],
          update_interval_hours: 24,
          fetch_count: 0,
        },
      ],
      proxy_mode: "full",
      has_deployed_artifact: true,
      deployed_at: "2026-12-12T00:00:00Z",
      deployed_groups: ["PROXY"],
      default_template: "mixed-port: 7890\n",
      forbidden_template_keys: ["secret"],
    });
    vi.spyOn(proxySubApi, "previewDeviceSubscription").mockResolvedValue({
      subscription_id: "sub-r4",
      format: "mihomo_profile",
      redacted_yaml: "rules:\n  - MATCH,PROXY\n  - DOMAIN-SUFFIX,after-sub.example.com,DIRECT\n",
      warnings: [
        {
          code: "rule_unreachable_after_match",
          message:
            "以下 1 条规则位于 MATCH 兜底规则之后，永远不会生效：DOMAIN-SUFFIX,after-sub.example.com,DIRECT",
          detail: {
            rules: ["DOMAIN-SUFFIX,after-sub.example.com,DIRECT"],
            count: 1,
          },
        },
      ],
      inline_proxy_count: 1,
      kept_provider_count: 0,
      group_count: 1,
      rule_count: 2,
    });

    renderM4bProxyRoute("/proxy/subscriptions");
    await screen.findByText("Phone-R4");
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await screen.findByText("以下规则位于 MATCH 兜底规则之后，永远不会生效：");
    expect(screen.getByText("rule_unreachable_after_match")).toBeInTheDocument();
    expect(
      screen.getByText("DOMAIN-SUFFIX,after-sub.example.com,DIRECT"),
    ).toBeInTheDocument();
  });

  it("warns when /sub links are generated from loopback origin or via ingress", async () => {
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "http:", hostname: "127.0.0.1" },
        false,
      ),
    ).toBe("loopback");
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "http:", hostname: "localhost" },
        false,
      ),
    ).toBe("loopback");
    expect(
      proxySubApi.detectSubAccessIssue({ protocol: "http:", hostname: "[::1]" }, false),
    ).toBe("loopback");
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "http:", hostname: "192.168.1.10" },
        true,
      ),
    ).toBe("ingress");
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "https:", hostname: "192.168.1.10" },
        false,
      ),
    ).toBeNull();
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "https:", hostname: "admin.example.com" },
        true,
      ),
    ).toBe("ingress");
    expect(
      proxySubApi.detectSubAccessIssue(
        { protocol: "http:", hostname: "192.168.1.10" },
        false,
      ),
    ).toBeNull();

    // 1. 回环 origin（jsdom 默认 localhost）展示回环监听不可用提示。
    const listSpy = vi
      .spyOn(proxySubApi, "listDeviceSubscriptions")
      .mockResolvedValue({
        items: [],
        proxy_mode: "full",
        has_deployed_artifact: true,
        deployed_groups: ["PROXY"],
        default_template: "mixed-port: 7890\n",
        forbidden_template_keys: ["secret"],
        via_ingress: false,
      });
    const loopbackView = renderM4bProxyRoute("/proxy/subscriptions");
    await screen.findByText(/通过回环地址（127\.0\.0\.1 \/ localhost）访问控制面/);
    loopbackView.unmount();

    // 2. 经 ingress 访问（via_ingress=true）展示入口反代 403 提示。
    listSpy.mockResolvedValue({
      items: [],
      proxy_mode: "full",
      has_deployed_artifact: true,
      deployed_groups: ["PROXY"],
      default_template: "mixed-port: 7890\n",
      forbidden_template_keys: ["secret"],
      via_ingress: true,
    });
    renderM4bProxyRoute("/proxy/subscriptions");
    await screen.findByText(/经由入口反代（Ingress \/ HTTPS）访问控制面/);
  });

  it("ProxySubscriptionFormDialog preserves typed draft when defaultTemplate arrives asynchronously", () => {
    const { rerender } = render(
      <ProxySubscriptionFormDialog
        open
        onOpenChange={vi.fn()}
        editing={null}
        devices={[]}
        deployedGroups={["PROXY"]}
        forbiddenKeys={["secret"]}
        defaultTemplate=""
        isSaving={false}
        submitError=""
        onClearSubmitError={vi.fn()}
        onSubmit={vi.fn()}
      />,
    );

    const nameInput = screen.getByLabelText("订阅名称") as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: "my draft" } });
    expect(nameInput.value).toBe("my draft");

    // 默认模板异步迟到：不能重置已输入的名称草稿，同时应补填仍为空的默认模板
    rerender(
      <ProxySubscriptionFormDialog
        open
        onOpenChange={vi.fn()}
        editing={null}
        devices={[]}
        deployedGroups={["PROXY"]}
        forbiddenKeys={["secret"]}
        defaultTemplate={"mixed-port: 7890\nmode: rule\n"}
        isSaving={false}
        submitError=""
        onClearSubmitError={vi.fn()}
        onSubmit={vi.fn()}
      />,
    );

    expect((screen.getByLabelText("订阅名称") as HTMLInputElement).value).toBe(
      "my draft",
    );
    expect(
      (screen.getByLabelText(/模板/) as HTMLTextAreaElement).value,
    ).toBe("mixed-port: 7890\nmode: rule\n");
  });
});
