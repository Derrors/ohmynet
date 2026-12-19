import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { authApi } from "@/lib/api/auth-api";
import { netdiagApi } from "@/lib/api/netdiag-api";
import { AuthProvider } from "@/lib/auth";
import LinkDiagnosticsPage from "./link-diagnostics-page";

type LinkStatusResponse = Awaited<ReturnType<typeof netdiagApi.linkStatus>>;

function renderLinkPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <LinkDiagnosticsPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

const sampleStatus: LinkStatusResponse = {
  enabled: true,
  proxy_configured: false,
  window_rounds: 6,
  icmp_capability: {
    available: false,
    reason: "unprivileged ICMP ping socket is disallowed by kernel (net.ipv4.ping_group_range)",
  },
  diagnosis: {
    code: "intl_direct_restricted",
    rule: 3,
    alert: false,
    proxy_uncompared: true,
    summary: "RAW ENGLISH SUMMARY SHOULD NOT BE SHOWN DIRECTLY",
    evidence: ["Google 204 (intl/direct): down", "cn direct: 1/1 ok"],
    since: "2026-12-12T08:00:00Z",
  },
  targets: [
    {
      target: {
        id: "t1",
        name: "Google 204",
        kind: "https",
        address: "https://www.google.com/generate_204",
        paths: ["direct", "proxy"],
        region: "intl",
        enabled: true,
        interval_sec: 300,
      },
      direct: {
        path: "direct",
        state: "down",
        window_count: 6,
        window_ok: 0,
        loss_rate: 1,
        latest: {
          at: "2026-12-12T08:05:00Z",
          ok: false,
          error_category: "reset",
          dns_ms: 9.2,
          connect_ms: 25.1,
          tls_ms: 0,
          ttfb_ms: 0,
          total_ms: 62.4,
          http_status: 0,
          remote_ip_family: 4,
        },
      },
      proxy: {
        path: "proxy",
        state: "unconfigured",
        window_count: 0,
        window_ok: 0,
        loss_rate: 0,
      },
    },
    {
      target: {
        id: "t2",
        name: "MyVPS",
        kind: "tcp",
        address: "198.51.100.10:443",
        paths: ["direct"],
        region: "vps",
        frp_server: "frp1",
        enabled: true,
        interval_sec: 300,
      },
      direct: {
        path: "direct",
        state: "ok",
        window_count: 6,
        window_ok: 6,
        loss_rate: 0,
        latest: {
          at: "2026-12-12T08:05:00Z",
          ok: true,
          dns_ms: 0,
          connect_ms: 148.2,
          tls_ms: 0,
          ttfb_ms: 0,
          total_ms: 150.1,
          http_status: 0,
          remote_ip_family: 4,
        },
      },
      frp_status: {
        id: "frp1",
        name: "vps-hk",
        enabled: true,
        state: "running",
      },
    },
  ],
  frp_servers: [{ id: "frp1", name: "vps-hk", enabled: true, state: "running" }],
  updated_at: "2026-12-12T08:05:00Z",
};

describe("LinkDiagnosticsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("renders localized diagnosis banner, frpc status, disabled ICMP option, proxy rule, and port-22 warning", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(netdiagApi, "linkStatus").mockResolvedValue(sampleStatus);
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: ["https://a.example.com", "https://b.example.com", "https://c.example.com"],
        echo_sources_v6: ["https://a6.example.com", "https://b6.example.com"],
        dns_upstreams: ["223.5.5.5"],
        interval_minutes: 30,
        link: {
          enabled: true,
          proxy_url: "",
          window_rounds: 6,
          notify: true,
        },
      },
      warnings: [],
    });
    vi.spyOn(netdiagApi, "linkSamples").mockResolvedValue({
      target: "t1",
      path: "proxy",
      from: "2026-12-11T08:05:00Z",
      to: "2026-12-12T08:05:00Z",
      resolution: "raw",
      truncated: false,
      raw: [
        {
          at: "2026-12-12T08:00:00Z",
          ok: true,
          dns_ms: 0,
          connect_ms: 0.4,
          tls_ms: 210,
          ttfb_ms: 65,
          total_ms: 278,
          http_status: 204,
          remote_ip_family: 0,
        },
      ],
    });

    await i18n.changeLanguage("zh");
    renderLinkPage();

    // 结论按 code + proxy_uncompared 本地化渲染，不直接显示英文 raw summary
    await waitFor(() => {
      expect(
        screen.getByText("正常（国外直连受限 · 未配置代理，无法对比）"),
      ).toBeInTheDocument();
    });
    expect(
      screen.queryByText("RAW ENGLISH SUMMARY SHOULD NOT BE SHOWN DIRECTLY"),
    ).not.toBeInTheDocument();

    // 页面与弹窗显示 ICMP 不可用原因（ping_group_range）
    expect(screen.getByRole("note").textContent).toContain("ping_group_range");
    // 表格展示关联 frpc 状态
    expect(screen.getByText("vps-hk: running")).toBeInTheDocument();

    // 点击目标展开详情，切换至 proxy 路径检查代理 TCP connect_ms 说明提示
    fireEvent.click(screen.getByText("Google 204"));
    await waitFor(() => {
      expect(screen.getByText("经代理")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("经代理"));
    await waitFor(() => {
      expect(
        screen.getByText(/经代理路径的建连耗时（connect_ms）仅反映到本机回环代理端口/),
      ).toBeInTheDocument();
    });

    // 打开「添加目标」弹窗验证 ICMP 选项禁用、tcp 禁用 proxy 路径、22 端口 fail2ban 警告
    fireEvent.click(screen.getByText("添加目标"));
    const kindSelect = (await screen.findByLabelText("探测类型")) as HTMLSelectElement;
    const icmpOption = Array.from(kindSelect.options).find(
      (opt) => opt.value === "icmp",
    );
    expect(icmpOption).toBeDefined();
    expect(icmpOption?.disabled).toBe(true);

    // 切换为 tcp 后，proxy 复选框应禁用，输入 :22 地址应展示 fail2ban 风险提示
    fireEvent.change(kindSelect, { target: { value: "tcp" } });
    expect(
      screen.getByText(/经代理路径仅支持 HTTPS/),
    ).toBeInTheDocument();

    const addrInput = screen.getByLabelText("目标地址");
    fireEvent.change(addrInput, { target: { value: "198.51.100.10:22" } });
    expect(screen.getAllByText(/fail2ban/).length).toBeGreaterThanOrEqual(2);
  });

  it("hides admin mutation buttons for viewer role", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "viewer-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u2",
      email: "viewer@example.com",
      name: "Viewer",
      role: "viewer",
    });
    vi.spyOn(netdiagApi, "linkStatus").mockResolvedValue({
      ...sampleStatus,
      targets: sampleStatus.targets.map((ts) => ({
        ...ts,
        target: { ...ts.target, address: "" },
      })),
    });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: ["https://a.example.com"],
        echo_sources_v6: ["https://a6.example.com"],
        dns_upstreams: ["223.5.5.5"],
        interval_minutes: 30,
        link: {
          enabled: true,
          proxy_url: "",
          window_rounds: 6,
          notify: true,
        },
      },
      warnings: [],
    });

    await i18n.changeLanguage("en");
    renderLinkPage();

    await waitFor(() => {
      expect(screen.getByText("Connectivity Tests")).toBeInTheDocument();
    });
    expect(screen.queryByText("Add Target")).not.toBeInTheDocument();
    expect(screen.queryByText("Probe Now")).not.toBeInTheDocument();
    expect(screen.queryByText("Recommended Targets")).not.toBeInTheDocument();
  });
});
