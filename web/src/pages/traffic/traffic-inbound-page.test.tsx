import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import { exposureApi, type ExposureDTO } from "@/lib/api/exposure-api";
import { fillInboundTrendBuckets, trafficApi } from "@/lib/api/traffic-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import { TrafficLayout } from "./traffic-layout";
import TrafficInboundPage from "./traffic-inbound-page";
import ExposuresPage from "@/pages/reachability/exposures-page";
import { ExposureDetailDialog } from "@/pages/reachability/exposure-detail-dialog";
import FRPPage from "@/pages/reachability/frp-page";

function mockAuth(role: "admin" | "viewer" = "admin") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderWithProviders(ui: ReactNode, initialEntry = "/traffic/inbound") {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function mockInboundData(retentionHourlyDays = 30) {
  const getSummary = vi
    .spyOn(trafficApi, "getInboundSummary")
    .mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      retention_minute_days: 7,
      retention_hourly_days: retentionHourlyDays,
      routes: {
        requests: 125,
        bytes_in: 102400,
        bytes_out: 2048000,
        status_2xx: 110,
        status_3xx: 5,
        status_4xx: 8,
        status_5xx: 2,
        ws_upgrades: 4,
        ws_bytes_in: 4096,
        ws_bytes_out: 8192,
        by_listener: {
          direct: {
            requests: 80,
            bytes_in: 61440,
            bytes_out: 1024000,
            status_2xx: 75,
            status_3xx: 2,
            status_4xx: 3,
            status_5xx: 0,
            ws_upgrades: 2,
            ws_bytes_in: 2048,
            ws_bytes_out: 4096,
          },
          frp: {
            requests: 45,
            bytes_in: 40960,
            bytes_out: 1024000,
            status_2xx: 35,
            status_3xx: 3,
            status_4xx: 5,
            status_5xx: 2,
            ws_upgrades: 2,
            ws_bytes_in: 2048,
            ws_bytes_out: 4096,
          },
        },
        unmatched: {
          requests: 7,
          bytes_in: 512,
          bytes_out: 1024,
          status_2xx: 0,
          status_3xx: 0,
          status_4xx: 7,
          status_5xx: 0,
          ws_upgrades: 0,
          ws_bytes_in: 0,
          ws_bytes_out: 0,
        },
      },
      tunnels: {
        conns: 42,
        bytes_in: 512000,
        bytes_out: 4096000,
      },
      overlap_note:
        "strategy=frp exposures appear in both route (listener=frp) and tunnel views; do not sum them.",
    });

  const getTrend = vi.spyOn(trafficApi, "getInboundTrend").mockResolvedValue({
    granularity: "minute",
    start: "2026-12-12T00:00:00Z",
    end: "2026-12-13T00:00:00Z",
    scope: "all",
    route_points: [
      {
        time: "2026-12-13T00:00:00Z",
        requests: 50,
        bytes_in: 20480,
        bytes_out: 512000,
        status_2xx: 48,
        status_3xx: 0,
        status_4xx: 2,
        status_5xx: 0,
        ws_upgrades: 1,
        ws_bytes_in: 1024,
        ws_bytes_out: 2048,
      },
    ],
    tunnel_points: [
      {
        time: "2026-12-13T00:00:00Z",
        conns: 10,
        bytes_in: 102400,
        bytes_out: 1024000,
      },
    ],
  });

  const getExposures = vi
    .spyOn(trafficApi, "getInboundExposures")
    .mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      retention_minute_days: 7,
      retention_hourly_days: retentionHourlyDays,
      total: 2,
      items: [
        {
          exposure_id: "exp1",
          exposure_name: "app.example.com",
          hostname: "app.example.com",
          strategy: "hybrid",
          deleted: false,
          total: {
            requests: 118,
            bytes_in: 101888,
            bytes_out: 2046976,
            status_2xx: 110,
            status_3xx: 5,
            status_4xx: 1,
            status_5xx: 2,
            ws_upgrades: 4,
            ws_bytes_in: 4096,
            ws_bytes_out: 8192,
          },
          direct: {
            requests: 73,
            bytes_in: 60928,
            bytes_out: 1022976,
            status_2xx: 75,
            status_3xx: 2,
            status_4xx: 0,
            status_5xx: 0,
            ws_upgrades: 2,
            ws_bytes_in: 2048,
            ws_bytes_out: 4096,
          },
          frp: {
            requests: 45,
            bytes_in: 40960,
            bytes_out: 1024000,
            status_2xx: 35,
            status_3xx: 3,
            status_4xx: 1,
            status_5xx: 2,
            ws_upgrades: 2,
            ws_bytes_in: 2048,
            ws_bytes_out: 4096,
          },
        },
        {
          exposure_id: "exp-old",
          deleted: true,
          total: {
            requests: 5,
            bytes_in: 512,
            bytes_out: 1024,
            status_2xx: 5,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 0,
            ws_upgrades: 0,
            ws_bytes_in: 0,
            ws_bytes_out: 0,
          },
          direct: {
            requests: 5,
            bytes_in: 512,
            bytes_out: 1024,
            status_2xx: 5,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 0,
            ws_upgrades: 0,
            ws_bytes_in: 0,
            ws_bytes_out: 0,
          },
          frp: {
            requests: 0,
            bytes_in: 0,
            bytes_out: 0,
            status_2xx: 0,
            status_3xx: 0,
            status_4xx: 0,
            status_5xx: 0,
            ws_upgrades: 0,
            ws_bytes_in: 0,
            ws_bytes_out: 0,
          },
        },
      ],
    });

  const getRoutes = vi.spyOn(trafficApi, "getInboundRoutes").mockResolvedValue({
    granularity: "minute",
    start: "2026-12-12T00:00:00Z",
    end: "2026-12-13T00:00:00Z",
    total: 2,
    items: [
      {
        route_id: "",
        listener_type: "direct",
        unmatched: true,
        requests: 7,
        bytes_in: 512,
        bytes_out: 1024,
        status_2xx: 0,
        status_3xx: 0,
        status_4xx: 7,
        status_5xx: 0,
        ws_upgrades: 0,
        ws_bytes_in: 0,
        ws_bytes_out: 0,
      },
      {
        route_id: "route-deleted",
        listener_type: "frp",
        deleted: true,
        requests: 3,
        bytes_in: 256,
        bytes_out: 512,
        status_2xx: 3,
        status_3xx: 0,
        status_4xx: 0,
        status_5xx: 0,
        ws_upgrades: 0,
        ws_bytes_in: 0,
        ws_bytes_out: 0,
      },
    ],
  });

  const getTunnels = vi
    .spyOn(trafficApi, "getInboundTunnels")
    .mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      retention_minute_days: 7,
      retention_hourly_days: retentionHourlyDays,
      total: 2,
      items: [
        {
          server_id: "srv1",
          server_name: "edge-frps",
          proxy_id: "p1",
          proxy_name: "web-tcp",
          proxy_type: "tcp",
          wire_bytes_note: true,
          conns: 42,
          bytes_in: 512000,
          bytes_out: 4096000,
        },
        {
          server_id: "srv1",
          server_name: "edge-frps",
          proxy_id: "p2",
          proxy_name: "p2p-xtcp",
          proxy_type: "xtcp",
          p2p_not_counted: true,
          conns: 0,
          bytes_in: 0,
          bytes_out: 0,
        },
      ],
    });

  return { getSummary, getTrend, getExposures, getRoutes, getTunnels };
}

const SAMPLE_EXPOSURE: ExposureDTO = {
  id: "exp1",
  service: "svc1",
  service_name: "nas-web",
  service_upstream: "http://192.0.2.50:8080",
  hostname: "app.example.com",
  strategy: "hybrid",
  resolved_strategy: "hybrid",
  resolve_reason: "",
  tls_mode: "acme",
  access: "public",
  allow_admin_ui: false,
  frp_server: "srv1",
  frp_server_name: "edge-frps",
  frp_agent_linked: true,
  frp_enable_ipv6: false,
  ipv6_port: 8443,
  dns_provider: "prov1",
  dns_provider_name: "fake-dns",
  dns_zone: "example.com",
  dns_ttl: 300,
  dns_proxied: false,
  acme_account: "acc1",
  mihomo_link: false,
  enabled: true,
  status: "active",
  visitor_urls: ["https://app.example.com:8443"],
  created: "2026-12-12T00:00:00Z",
  updated: "2026-12-12T00:00:00Z",
};

describe("Inbound Traffic UI", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("renders TrafficInboundPage with non-summing notices, Exposure/Routes view, Tunnel XTCP badge, and 7d window switch", async () => {
    mockAuth("viewer");
    const mocks = mockInboundData();
    const user = userEvent.setup();

    renderWithProviders(<TrafficInboundPage />);

    await waitFor(() => {
      expect(screen.getByTestId("traffic-inbound-page")).toBeInTheDocument();
    });

    // Non-summing & privacy notices
    const notice = screen.getByTestId("inbound-semantics-notice");
    expect(notice).toHaveTextContent("不与出站统计相加");
    expect(notice).toHaveTextContent("请勿将两个视角的数据相加");
    expect(notice).toHaveTextContent("不保存任何访客 IP");

    // Summary cards & Exposure rows
    await waitFor(() => {
      expect(screen.getByText("app.example.com")).toBeInTheDocument();
    });
    expect(screen.getAllByText("已删除").length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText("未匹配 / 扫描").length).toBeGreaterThanOrEqual(
      2,
    );
    // Unmatched is explicitly annotated as a subset of direct + frp
    expect(screen.getByTestId("inbound-unmatched-subset")).toHaveTextContent(
      "已包含在上方直连 / 隧道统计中",
    );

    // Switch to frp Tunnels tab -> verify wire bytes and XTCP P2P badge
    await user.click(screen.getByTestId("inbound-tab-tunnels"));
    await waitFor(() => {
      expect(screen.getByText("web-tcp")).toBeInTheDocument();
    });
    expect(screen.getByText("p2p-xtcp")).toBeInTheDocument();
    expect(screen.getByTestId("xtcp-p2p-badge")).toHaveTextContent(
      "不含 P2P 直连流量",
    );

    // Switch window to 7d
    await user.click(screen.getByTestId("inbound-window-7d"));
    await waitFor(() => {
      expect(mocks.getSummary).toHaveBeenCalledWith({ window: "7d" });
      expect(mocks.getExposures).toHaveBeenCalledWith({
        window: "7d",
        limit: 200,
      });
      expect(mocks.getTunnels).toHaveBeenCalledWith({
        window: "7d",
        limit: 200,
      });
    });
  });

  it("renders /traffic/inbound inside TrafficLayout even when 0 mihomo instances are configured", async () => {
    mockAuth("viewer");
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [],
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["host", "client"],
    });
    mockInboundData();

    renderWithProviders(
      <Routes>
        <Route path="/traffic" element={<TrafficLayout />}>
          <Route path="inbound" element={<TrafficInboundPage />} />
        </Route>
      </Routes>,
      "/traffic/inbound",
    );

    await waitFor(() => {
      expect(screen.getByTestId("traffic-inbound-page")).toBeInTheDocument();
    });
    expect(screen.queryByText("尚未配置 mihomo 实例")).not.toBeInTheDocument();
  });

  it("renders inbound traffic column with direct/frp split on ExposuresPage and ExposureDetailDialog", async () => {
    mockAuth("admin");
    const mocks = mockInboundData();
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [SAMPLE_EXPOSURE],
    });
    vi.spyOn(exposureApi, "listServices").mockResolvedValue({ items: [] });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      count: 0,
      items: [],
      checked_at: "2026-12-13T00:00:00Z",
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(SAMPLE_EXPOSURE);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({ items: [] });

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />, "/reachability/exposures");

    await waitFor(() => {
      expect(screen.getByTestId("exposure-inbound-exp1")).toBeInTheDocument();
    });
    const cell = screen.getByTestId("exposure-inbound-exp1");
    expect(cell).toHaveTextContent("118 次请求");
    expect(cell).toHaveTextContent("2xx:110");
    expect(cell).toHaveTextContent("3xx:5");
    expect(cell).toHaveTextContent("direct: 73");
    expect(cell).toHaveTextContent("frp: 45");

    // Toggle 24h -> 7d on list
    await user.click(screen.getByTestId("exposure-inbound-window-7d"));
    await waitFor(() => {
      expect(mocks.getExposures).toHaveBeenCalledWith({
        window: "7d",
        limit: 500,
      });
    });

    // Render detail dialog directly and verify direct/frp split & status codes
    cleanup();
    renderWithProviders(
      <ExposureDetailDialog
        exposureId="exp1"
        open={true}
        isAdmin={true}
        onOpenChange={() => {}}
        onEdit={() => {}}
      />,
      "/reachability/exposures",
    );

    await waitFor(() => {
      expect(screen.getByTestId("exposure-detail-inbound")).toBeInTheDocument();
    });
    expect(screen.getByTestId("exposure-detail-direct-split")).toHaveTextContent(
      "73 次请求",
    );
    expect(screen.getByTestId("exposure-detail-frp-split")).toHaveTextContent(
      "45 次请求",
    );
    expect(screen.getByTestId("exposure-detail-inbound")).toHaveTextContent(
      "2xx: 110",
    );
    expect(screen.getByTestId("exposure-detail-inbound")).toHaveTextContent(
      "3xx: 5",
    );
  });

  it("renders per-proxy connections, wire bytes, and XTCP P2P badge on FRPPage", async () => {
    mockAuth("admin");
    const mocks = mockInboundData();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 0,
      managed_instances: 0,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      items: [
        {
          id: "srv1",
          name: "edge-frps",
          server_addr: "frps.example.com",
          server_port: 7000,
          user: "",
          auth_method: "token",
          auth_secret: "",
          auth_config: {},
          transport: { protocol: "tcp", tls: { enable: true } },
          log_config: { level: "info", max_days: 3 },
          metadatas: {},
          tls_client_key: "",
          tls_client_cert: "",
          tls_trusted_ca: "",
          tls_insecure_skip_verify: false,
          tls_unverified: false,
          description: "",
          enabled: true,
          auto_start: true,
          status: "running",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          last_error: "",
          unsupported_reason: "",
          proxy_count: 2,
          online_proxy_count: 2,
          visitor_count: 0,
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({
      items: [
        {
          id: "p1",
          server: "srv1",
          name: "web-tcp",
          proxy_type: "tcp",
          local_ip: "127.0.0.1",
          local_port: 8443,
          remote_port: 9443,
          custom_domains: [],
          subdomain: "",
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          allow_users: [],
          health_check: {},
          options: {},
          description: "",
          owned_by: "",
          transport: {},
          plugin: {},
          enabled: true,
          boot_status: "online",
          last_error: "",
          unsupported_reason: "",
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
        {
          id: "p2",
          server: "srv1",
          name: "p2p-xtcp",
          proxy_type: "xtcp",
          local_ip: "127.0.0.1",
          local_port: 2222,
          remote_port: 0,
          custom_domains: [],
          subdomain: "",
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          allow_users: [],
          health_check: {},
          options: {},
          description: "",
          owned_by: "",
          transport: {},
          plugin: {},
          enabled: true,
          boot_status: "online",
          last_error: "",
          unsupported_reason: "",
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });

    const user = userEvent.setup();
    renderWithProviders(<FRPPage />, "/reachability/frp");

    await waitFor(() => {
      expect(screen.getByTestId("frp-proxy-inbound-web-tcp")).toHaveTextContent(
        "42 连接",
      );
    });
    expect(screen.getByTestId("frp-proxy-inbound-web-tcp")).toHaveTextContent(
      "500 KB",
    );
    expect(screen.getByTestId("frp-wire-note-web-tcp")).toHaveTextContent(
      "含加密/压缩线缆字节",
    );
    expect(screen.getByTestId("frp-xtcp-badge")).toHaveTextContent(
      "不含 P2P 直连流量",
    );

    // Switch window 24h -> 7d
    await user.click(screen.getByTestId("frp-inbound-window-7d"));
    await waitFor(() => {
      expect(mocks.getTunnels).toHaveBeenCalledWith({
        server_id: "srv1",
        window: "7d",
        limit: 500,
      });
    });
  });

  it("fills zero intermediate buckets for sparse trend points", () => {
    const filled = fillInboundTrendBuckets(
      [
        {
          time: "2026-12-13T01:00:00Z",
          bytesIn: 1024,
          bytesOut: 2048,
          count: 5,
        },
        {
          time: "2026-12-13T13:00:00Z",
          bytesIn: 512,
          bytesOut: 1024,
          count: 2,
        },
      ],
      "2026-12-13T01:00:00Z",
      "2026-12-13T13:00:00Z",
      "hourly",
    );
    // 01:00 through 13:00 inclusive = 13 buckets (11 intermediate zero buckets)
    expect(filled).toHaveLength(13);
    expect(filled[0].bytesIn).toBe(1024);
    expect(filled[1].bytesIn).toBe(0);
    expect(filled[1].count).toBe(0);
    expect(filled[6].bytesOut).toBe(0);
    expect(filled[12].bytesIn).toBe(512);
    expect(
      fillInboundTrendBuckets([], "2026-12-13T01:00:00Z", "2026-12-13T13:00:00Z", "hourly"),
    ).toEqual([]);
  });

  it("shows backend error states and disables windows exceeding retention across all 4 inbound views", async () => {
    mockAuth("viewer");
    // 1) Retention=7d disables 30d button on TrafficInboundPage
    mockInboundData(7);
    renderWithProviders(<TrafficInboundPage />);
    await waitFor(() => {
      expect(screen.getByTestId("inbound-window-30d")).toBeDisabled();
    });
    expect(screen.getByTestId("inbound-window-7d")).not.toBeDisabled();

    // 2) Error state on TrafficInboundPage displays backend error message instead of 0 req
    cleanup();
    vi.restoreAllMocks();
    mockAuth("viewer");
    const errMsg = "requested time range exceeds hourly retention (7 days)";
    vi.spyOn(trafficApi, "getInboundSummary").mockRejectedValue(new Error(errMsg));
    vi.spyOn(trafficApi, "getInboundTrend").mockRejectedValue(new Error(errMsg));
    vi.spyOn(trafficApi, "getInboundExposures").mockRejectedValue(new Error(errMsg));
    vi.spyOn(trafficApi, "getInboundRoutes").mockRejectedValue(new Error(errMsg));
    vi.spyOn(trafficApi, "getInboundTunnels").mockRejectedValue(new Error(errMsg));

    renderWithProviders(<TrafficInboundPage />);
    await waitFor(() => {
      const banner = screen.getByTestId("inbound-error-banner");
      expect(banner).toHaveTextContent("加载入站流量失败");
      expect(banner).not.toHaveTextContent(errMsg);
    });
    // 错误仅在顶层横幅提示一次，不在每个子卡片重复刷屏
    expect(screen.getAllByText(/加载入站流量失败/)).toHaveLength(1);

    // 3) Error state + retention=3d disabling 7d on ExposuresPage & ExposureDetailDialog
    cleanup();
    vi.restoreAllMocks();
    mockAuth("viewer");
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [SAMPLE_EXPOSURE],
    });
    vi.spyOn(exposureApi, "listServices").mockResolvedValue({ items: [] });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      count: 0,
      items: [],
      checked_at: "2026-12-13T00:00:00Z",
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(SAMPLE_EXPOSURE);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({ items: [] });
    vi.spyOn(trafficApi, "getInboundExposures").mockRejectedValue(new Error(errMsg));

    renderWithProviders(<ExposuresPage />, "/reachability/exposures");
    await waitFor(() => {
      const banner = screen.getByTestId("exposure-inbound-error");
      expect(banner).toHaveTextContent("加载入站流量统计失败");
      expect(banner).not.toHaveTextContent(errMsg);
    });
    expect(screen.getByTestId("exposure-inbound-exp1")).toHaveTextContent("加载失败");

    cleanup();
    renderWithProviders(
      <ExposureDetailDialog
        exposureId="exp1"
        open={true}
        isAdmin={false}
        onOpenChange={() => {}}
        onEdit={() => {}}
      />,
      "/reachability/exposures",
    );
    await waitFor(() => {
      const banner = screen.getByTestId("exposure-detail-inbound-error");
      expect(banner).toHaveTextContent("加载入站流量统计失败");
      expect(banner).not.toHaveTextContent(errMsg);
    });
    expect(screen.queryByText("该时间窗口内暂无入站流量统计。")).not.toBeInTheDocument();

    // 4) Error state on FRPPage (viewer role) + strict (name, type) non-fallback check
    cleanup();
    vi.restoreAllMocks();
    mockAuth("viewer");
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 0,
      managed_instances: 0,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      items: [
        {
          id: "srv1",
          name: "edge-frps",
          server_addr: "frps.example.com",
          server_port: 7000,
          user: "",
          auth_method: "token",
          auth_secret: "",
          auth_config: {},
          transport: { protocol: "tcp", tls: { enable: true } },
          log_config: { level: "info", max_days: 3 },
          metadatas: {},
          tls_client_key: "",
          tls_client_cert: "",
          tls_trusted_ca: "",
          tls_insecure_skip_verify: false,
          tls_unverified: false,
          description: "",
          enabled: true,
          auto_start: true,
          status: "running",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          last_error: "",
          unsupported_reason: "",
          proxy_count: 1,
          online_proxy_count: 1,
          visitor_count: 0,
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({
      items: [
        {
          id: "p1",
          server: "srv1",
          name: "web-tcp",
          proxy_type: "udp",
          local_ip: "127.0.0.1",
          local_port: 8443,
          remote_port: 9443,
          custom_domains: [],
          subdomain: "",
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          allow_users: [],
          health_check: {},
          options: {},
          description: "",
          owned_by: "",
          transport: {},
          plugin: {},
          enabled: true,
          boot_status: "online",
          last_error: "",
          unsupported_reason: "",
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(trafficApi, "getInboundTunnels").mockRejectedValue(new Error(errMsg));

    renderWithProviders(<FRPPage />, "/reachability/frp");
    await waitFor(() => {
      const banner = screen.getByTestId("frp-inbound-error");
      expect(banner).toHaveTextContent("加载隧道入站流量失败");
      expect(banner).not.toHaveTextContent(errMsg);
    });
    expect(screen.getByTestId("frp-proxy-inbound-web-tcp")).toHaveTextContent("加载失败");

    // Verify retention=3d disables 7d on FRPPage & mismatched proxy_type ("tcp" stat vs "udp" proxy) shows "—"
    cleanup();
    vi.spyOn(trafficApi, "getInboundTunnels").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      retention_minute_days: 3,
      retention_hourly_days: 3,
      total: 1,
      items: [
        {
          server_id: "srv1",
          server_name: "edge-frps",
          proxy_id: "p1",
          proxy_name: "web-tcp",
          proxy_type: "tcp",
          conns: 99,
          bytes_in: 9999,
          bytes_out: 9999,
        },
      ],
    });
    renderWithProviders(<FRPPage />, "/reachability/frp");
    await waitFor(() => {
      expect(screen.getByTestId("frp-inbound-window-7d")).toBeDisabled();
    });
    // Proxy is "udp" while stale stat is "tcp" -> must NOT falsely match!
    expect(screen.getByTestId("frp-proxy-inbound-web-tcp")).toHaveTextContent("—");
  });

  it("renders clean empty states on TrafficInboundPage when there is no inbound traffic", async () => {
    mockAuth("viewer");
    vi.spyOn(trafficApi, "getInboundSummary").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      retention_minute_days: 7,
      retention_hourly_days: 30,
      routes: {
        requests: 0,
        bytes_in: 0,
        bytes_out: 0,
        status_2xx: 0,
        status_3xx: 0,
        status_4xx: 0,
        status_5xx: 0,
        ws_upgrades: 0,
        ws_bytes_in: 0,
        ws_bytes_out: 0,
        by_listener: {},
        unmatched: {
          requests: 0,
          bytes_in: 0,
          bytes_out: 0,
          status_2xx: 0,
          status_3xx: 0,
          status_4xx: 0,
          status_5xx: 0,
          ws_upgrades: 0,
          ws_bytes_in: 0,
          ws_bytes_out: 0,
        },
      },
      tunnels: { conns: 0, bytes_in: 0, bytes_out: 0 },
      overlap_note: "",
    });
    vi.spyOn(trafficApi, "getInboundTrend").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      scope: "all",
      route_points: [],
      tunnel_points: [],
    });
    vi.spyOn(trafficApi, "getInboundExposures").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      total: 0,
      items: [],
    });
    vi.spyOn(trafficApi, "getInboundRoutes").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      total: 0,
      items: [],
    });
    vi.spyOn(trafficApi, "getInboundTunnels").mockResolvedValue({
      granularity: "minute",
      start: "2026-12-12T00:00:00Z",
      end: "2026-12-13T00:00:00Z",
      total: 0,
      items: [],
    });

    renderWithProviders(<TrafficInboundPage />);
    await waitFor(() => {
      expect(
        screen.getByText("当前时间窗口暂无 Exposure 入站流量"),
      ).toBeInTheDocument();
    });
    expect(
      screen.getByText("当前时间窗口暂无入站趋势数据"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("当前时间窗口暂无路由入站流量"),
    ).toBeInTheDocument();
  });
});
