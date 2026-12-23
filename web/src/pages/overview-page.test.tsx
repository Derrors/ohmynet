import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { netdiagApi } from "@/lib/api/netdiag-api";
import { systemApi } from "@/lib/api/system-api";
import * as authModule from "@/lib/auth";
import { exposureApi } from "@/lib/api/exposure-api";
import { acmeApi } from "@/lib/api/acme-api";
import { trafficApi } from "@/lib/api/traffic-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import { OverviewPage } from "./overview-page";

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

function renderOverview() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={qc}>
        <OverviewPage />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("OverviewPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders operational summary cards for admin with update badge, reachability, devices, traffic, and network profile", async () => {
    mockRole("admin");
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "v1.0.0",
        commit: "deadbeef1234",
        build_time: "2026-12-12T10:00:00Z",
      },
    });
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue({
      current_version: "v1.0.0",
      commit: "deadbeef1234",
      build_time: "2026-12-12T10:00:00Z",
      deployment: "systemd",
      update_policy: "manual",
      latest_version: "v1.1.0",
      update_available: true,
    });
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [
        {
          id: "exp-1",
          service: "svc-1",
          hostname: "app.example.com",
          strategy: "auto",
          tls_mode: "acme",
          access: "public",
          allow_admin_ui: false,
          frp_agent_linked: false,
          frp_enable_ipv6: false,
          dns_provider: "prov-1",
          dns_ttl: 300,
          dns_proxied: false,
          mihomo_link: true,
          enabled: true,
          status: "active",
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
        {
          id: "exp-2",
          service: "svc-2",
          hostname: "nas.example.com",
          strategy: "frp",
          tls_mode: "acme",
          access: "public",
          allow_admin_ui: false,
          frp_agent_linked: false,
          frp_enable_ipv6: false,
          dns_provider: "prov-1",
          dns_ttl: 300,
          dns_proxied: false,
          mihomo_link: false,
          enabled: true,
          status: "degraded",
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      items: [
        {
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
          status: "running",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 1,
          online_proxy_count: 1,
          visitor_count: 0,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: false,
      items: [
        {
          id: "cert-1",
          domains: ["app.example.com"],
          account: "acc-1",
          dns_provider: "prov-1",
          key_type: "ec256",
          status: "valid",
          fail_count: 0,
          daily_attempts: 0,
          deploy_ingress: true,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-1",
          name: "nas-box",
          kind: "host",
          mac: "02:00:00:00:00:01",
          ips: ["198.51.100.10"],
          confirmed: true,
          last_seen: new Date().toISOString(),
          notes: "",
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
        {
          id: "dev-2",
          name: "guest-phone",
          kind: "client",
          mac: "02:00:00:00:00:02",
          ips: ["198.51.100.20"],
          confirmed: false,
          notes: "",
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [
        {
          id: "inst-1",
          name: "router-mihomo",
          controller_url: "http://127.0.0.1:9090",
          secret: "",
          config_path: "",
          reload_path: "",
          manage_config: true,
          auto_apply_owned: true,
          collect_traffic: true,
          enabled: true,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(trafficApi, "getSummary").mockResolvedValue({
      totalUpload: 1024 * 1024,
      totalDownload: 4 * 1024 * 1024,
      totalConnections: 42,
      totalDomains: 12,
      totalIPs: 8,
      totalProxies: 3,
      topDomains: [],
      topIPs: [],
      proxyStats: [],
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({
      report: {
        id: "rep1",
        created: "2026-12-12T10:05:00Z",
        trigger: "manual",
        duration_ms: 420,
        nat_type: "double_nat",
        has_public_ipv4: false,
        has_ipv6: true,
        profile: {
          generated_at: "2026-12-12T10:05:00Z",
          trigger: "manual",
          duration_ms: 420,
          egress: { interface: "eth0", ipv4: "198.51.100.10" },
          tun: {
            present: true,
            interfaces: ["Meta"],
            policy_rule_count: 3,
            hijacks_unicast: true,
            hijacks_multicast: true,
            bound_restores_physical: true,
          },
          router: { discovered: true, wan_ipv4: "198.51.100.1" },
          public_ipv4: { status: "ok", ip: "203.0.113.10", consistent: true },
          nat: {
            type: "double_nat",
            has_public_ipv4: false,
            basis: "wan_private_rfc1918",
            detail: "private WAN",
          },
          ipv6: {
            available: true,
            preferred_stable: "2001:db8:1::10",
            prefix: "2001:db8:1::/64",
            prefix_length: 64,
            echo: { status: "ok", ip: "2001:db8:1::10", consistent: true },
            egress_matches_local: true,
            prefix_changed: false,
          },
          dns: {
            probe_host: "example.com",
            system_status: "hijacked",
            system_fakeip_hijacked: true,
            custom_healthy: true,
          },
          exposure_paths: [
            {
              path: "ipv6_direct",
              available: true,
              reason_code: "ipv6_direct_available",
              reason: "ok",
            },
          ],
          recommendations: [
            { code: "double_nat_bridge_ont", severity: "action" },
          ],
        },
      },
    });

    renderOverview();

    await waitFor(() => {
      expect(screen.getByText("v1.0.0 · systemd 服务")).toBeInTheDocument();
      expect(screen.getByTestId("overview-update-badge")).toHaveTextContent(
        "有新版本 v1.1.0",
      );
      expect(screen.getByText("1 / 2")).toBeInTheDocument();
      expect(screen.getByText("隧道 1/1 · 证书 1/1")).toBeInTheDocument();
      expect(screen.getByText("1 / 1")).toBeInTheDocument();
      expect(screen.getByText("1 项服务暴露异常")).toBeInTheDocument();
      expect(screen.getByText("1 台新设备待确认")).toBeInTheDocument();
      expect(screen.getByText("router-mihomo · 1/1")).toBeInTheDocument();
      expect(screen.getByText("eth0")).toBeInTheDocument();
      expect(screen.getByText("2001:db8:1::/64")).toBeInTheDocument();
    });

    // 版本号与运行状态在同屏只出现一次（无重复的「系统健康与版本」和三张复读卡片）
    expect(screen.getAllByText(/v1\.0\.0/)).toHaveLength(1);
    expect(screen.getAllByText("运行正常")).toHaveLength(1);
    expect(screen.queryByText("系统健康与版本")).not.toBeInTheDocument();

    // 确认无陈旧阶段标签
    expect(screen.queryByText(/M1|M2|M3|M4|开发中/)).not.toBeInTheDocument();
  });

  it("is viewer-role safe: renders read-only badge and hides admin-only mihomo configure link when empty", async () => {
    mockRole("viewer");
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "v1.0.0",
        commit: "abcdef01",
        build_time: "2026-12-12T10:00:00Z",
      },
    });
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue({
      current_version: "v1.0.0",
      commit: "abcdef01",
      build_time: "2026-12-12T10:00:00Z",
      deployment: "container",
      update_policy: "manual",
      update_available: false,
    });
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: false,
      items: [],
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [],
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });

    renderOverview();

    await waitFor(() => {
      expect(screen.getByText("只读视图")).toBeInTheDocument();
      expect(screen.getByText("v1.0.0 · 容器部署")).toBeInTheDocument();
      expect(screen.getByText("暂无设备")).toBeInTheDocument();
      expect(screen.getByText("尚未配置 mihomo 实例")).toBeInTheDocument();
      expect(screen.getByText("尚未执行网络环境诊断")).toBeInTheDocument();
    });

    // viewer 不应看到管理员专属的「配置 mihomo」按钮
    expect(screen.queryByText("配置 mihomo")).not.toBeInTheDocument();
  });

  it("degrades cleanly on subsystem API errors and displays system DNS failure accurately", async () => {
    mockRole("admin");
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "v1.0.0",
        commit: "deadbeef",
        build_time: "2026-12-12T10:00:00Z",
      },
    });
    vi.spyOn(systemApi, "getUpdateStatus").mockRejectedValue(new Error("offline"));
    vi.spyOn(exposureApi, "listExposures").mockRejectedValue(new Error("err"));
    vi.spyOn(tunnelApi, "listServers").mockRejectedValue(new Error("err"));
    vi.spyOn(acmeApi, "listCertificates").mockRejectedValue(new Error("err"));
    vi.spyOn(trafficApi, "listManagedDevices").mockRejectedValue(
      new Error("err"),
    );
    vi.spyOn(trafficApi, "listMihomoInstances").mockRejectedValue(
      new Error("err"),
    );
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({
      report: {
        id: "rep2",
        created: "2026-12-12T01:00:00Z",
        trigger: "manual",
        duration_ms: 510,
        nat_type: "unknown",
        has_public_ipv4: false,
        has_ipv6: false,
        profile: {
          generated_at: "2026-12-12T01:00:00Z",
          trigger: "manual",
          duration_ms: 510,
          egress: { interface: "eth0", ipv4: "198.51.100.2" },
          tun: {
            present: false,
            policy_rule_count: 3,
            hijacks_unicast: false,
            hijacks_multicast: false,
            bound_restores_physical: false,
          },
          router: { discovered: false },
          public_ipv4: { status: "ok", ip: "203.0.113.10", consistent: true },
          nat: {
            type: "unknown",
            has_public_ipv4: false,
            basis: "upnp_unavailable",
            detail: "no igd",
          },
          ipv6: {
            available: false,
            echo: { status: "unavailable", consistent: false },
            egress_matches_local: false,
            prefix_changed: false,
          },
          dns: {
            probe_host: "example.com",
            system_status: "failed",
            system_fakeip_hijacked: false,
            system_error: "lookup example.com: i/o timeout",
            custom_ips: ["203.0.113.20"],
            custom_healthy: true,
          },
          exposure_paths: [],
          recommendations: [
            {
              code: "system_dns_failed",
              severity: "info",
              params: { error: "lookup example.com: i/o timeout" },
            },
          ],
        },
      },
    });

    renderOverview();

    await waitFor(() => {
      expect(screen.getByText("系统 DNS 检测失败")).toBeInTheDocument();
      expect(
        screen.getByText("可达性 / 设备 / 24h 流量 · 数据暂不可用"),
      ).toBeInTheDocument();
    });
    expect(screen.queryByText("系统 DNS 正常")).not.toBeInTheDocument();
  });

  it("renders the 5-cell workbench MetricStrip without redundant summary panels", async () => {
    mockRole("admin");
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "v1.0.0",
        commit: "deadbeef1234",
        build_time: "2026-12-12T10:00:00Z",
      },
    });
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue({
      current_version: "v1.0.0",
      commit: "deadbeef1234",
      build_time: "2026-12-12T10:00:00Z",
      deployment: "systemd",
      update_policy: "manual",
      update_available: false,
    });
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: false,
      items: [],
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [],
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });

    const { container } = renderOverview();

    await waitFor(() => {
      const strip = container.querySelector('[data-slot="metric-strip"]');
      expect(strip).not.toBeNull();
      expect(strip?.children).toHaveLength(5);
      expect(screen.getByText("v1.0.0 · systemd 服务")).toBeInTheDocument();
    });

    expect(screen.queryByText("核心功能入口")).not.toBeInTheDocument();
    expect(screen.queryByText("系统健康与版本")).not.toBeInTheDocument();
  });
});
