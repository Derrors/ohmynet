import { describe, expect, it, vi, afterEach } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { authApi } from "@/lib/api/auth-api";
import { APIError } from "@/lib/http-client";
import { netdiagApi } from "@/lib/api/netdiag-api";
import { AuthProvider } from "@/lib/auth";
import { DiagnosticsPage } from "./diagnostics-page";

function renderDiagnostics() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <DiagnosticsPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("DiagnosticsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("renders profile recommendations and third-party echo privacy notice in settings", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    const TEST_SSDP_MULTICAST_V4 = "239.255.255.250";
    const TEST_MIHOMO_FAKE_IP_V4 = "198.18.0.12";

    vi.spyOn(netdiagApi, "latest").mockResolvedValue({
      report: {
        id: "r1",
        created: "2026-12-09T14:00:00Z",
        trigger: "manual",
        duration_ms: 350,
        nat_type: "double_nat",
        has_public_ipv4: false,
        has_ipv6: true,
        profile: {
          generated_at: "2026-12-09T14:00:00Z",
          trigger: "manual",
          duration_ms: 350,
          egress: {
            interface: "eth0",
            ipv4: "192.168.1.10",
            gateway_v4: "192.168.1.1",
          },
          tun: {
            present: true,
            interfaces: ["Meta"],
            policy_rule_count: 3,
            hijacks_unicast: true,
            hijacks_multicast: true,
            bound_restores_physical: true,
            route_checks: [
              {
                target: TEST_SSDP_MULTICAST_V4,
                kind: "multicast",
                unbound_dev: "Meta",
                bound_dev: "eth0",
                hijacked_when_unbound: true,
                restored_when_bound: true,
              },
            ],
          },
          router: {
            discovered: true,
            manufacturer: "ExampleNet",
            model_name: "RouterX",
            wan_ipv4: "192.168.1.2",
          },
          public_ipv4: {
            status: "ok",
            ip: "203.0.113.10",
            consistent: true,
            results: [
              { source: "https://a.example.com", ip: "203.0.113.10", latency_ms: 50 },
            ],
          },
          nat: {
            type: "double_nat",
            has_public_ipv4: false,
            basis: "wan_private_rfc1918",
            detail: "double nat",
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
            system_ips: [TEST_MIHOMO_FAKE_IP_V4],
            system_fakeip_hijacked: true,
            custom_ips: ["203.0.113.10"],
            custom_healthy: true,
          },
          exposure_paths: [
            {
              path: "ipv6_direct",
              available: true,
              reason_code: "ipv6_direct_available",
              reason: "ok",
            },
            {
              path: "frp",
              available: true,
              reason_code: "frp_always_available",
              reason: "ok",
            },
            {
              path: "port_forward",
              available: false,
              reason_code: "port_forward_double_nat",
              reason: "double nat",
            },
          ],
          recommendations: [
            { code: "double_nat_bridge_ont", severity: "action" },
            {
              code: "tun_hijacks_multicast",
              severity: "warn",
              params: { interfaces: "Meta" },
            },
          ],
        },
      },
    });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: [
          "https://a.example.com",
          "https://b.example.com",
          "https://c.example.com",
        ],
        echo_sources_v6: ["https://a6.example.com", "https://b6.example.com"],
        dns_upstreams: ["203.0.113.53:53"],
        interval_minutes: 30,
      },
      warnings: [],
    });

    await i18n.changeLanguage("zh");
    renderDiagnostics();

    await waitFor(() => {
      expect(screen.getAllByText("eth0").length).toBeGreaterThan(0);
    });
    expect(screen.getAllByText("203.0.113.10").length).toBeGreaterThan(0);
    expect(screen.getAllByText("2001:db8:1::/64").length).toBeGreaterThan(0);

    // 切换到设置页签，确认展示第三方回显隐私提示
    fireEvent.click(screen.getByText("诊断设置"));
    await waitFor(() => {
      expect(screen.getByRole("note")).toBeInTheDocument();
    });
    expect(screen.getByRole("note").textContent).toContain("回显服务会看到你的公网 IP");
  });

  it("displays system DNS failed status and non-gateway IGD warning instead of clean status", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({
      report: {
        id: "r2",
        created: "2026-12-10T01:00:00Z",
        trigger: "manual",
        duration_ms: 410,
        nat_type: "unknown",
        has_public_ipv4: false,
        has_ipv6: false,
        profile: {
          generated_at: "2026-12-10T01:00:00Z",
          trigger: "manual",
          duration_ms: 410,
          egress: {
            interface: "eth0",
            ipv4: "192.168.1.2",
            gateway_v4: "192.168.1.1",
          },
          tun: {
            present: false,
            policy_rule_count: 3,
            hijacks_unicast: false,
            hijacks_multicast: false,
            bound_restores_physical: false,
          },
          router: {
            discovered: true,
            sender_ip: "192.168.1.50",
            is_default_gateway: false,
            manufacturer: "RogueBox",
            model_name: "FakeIGD",
            wan_ipv4: "198.51.100.20",
          },
          public_ipv4: {
            status: "ok",
            ip: "203.0.113.10",
            consistent: true,
          },
          nat: {
            type: "unknown",
            has_public_ipv4: false,
            basis: "upnp_not_default_gateway",
            detail: "ignored non-gateway IGD",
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
          exposure_paths: [
            {
              path: "frp",
              available: true,
              reason_code: "frp_always_available",
              reason: "ok",
            },
          ],
          recommendations: [
            {
              code: "system_dns_failed",
              severity: "info",
              params: { error: "lookup example.com: i/o timeout" },
            },
            {
              code: "upnp_not_default_gateway",
              severity: "warn",
              params: { sender: "192.168.1.50" },
            },
          ],
        },
      },
    });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: ["https://a.example.com"],
        echo_sources_v6: ["https://a6.example.com"],
        dns_upstreams: ["203.0.113.53:53"],
        interval_minutes: 30,
      },
      warnings: [],
    });

    await i18n.changeLanguage("zh");
    renderDiagnostics();

    await waitFor(() => {
      expect(screen.getByText("系统 DNS 检测失败")).toBeInTheDocument();
    });
    expect(screen.queryByText("系统 DNS 正常")).not.toBeInTheDocument();
    expect(screen.getByText("系统 DNS 解析器不可用")).toBeInTheDocument();
    expect(screen.getByText("发现的 UPnP IGD 设备不是默认网关")).toBeInTheDocument();
    expect(screen.getByText("非默认网关（已排除 NAT 判定）")).toBeInTheDocument();
  });

  it("displays sanitized echo-source and fallback warnings distinctly without mislabeling as plaintext HTTP", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: [
          "https://a.example.com",
          "https://b.example.com",
          "https://c.example.com",
        ],
        echo_sources_v6: ["https://a6.example.com", "https://b6.example.com"],
        dns_upstreams: ["203.0.113.53:53"],
        interval_minutes: 15,
      },
      warnings: [
        "echo_sources_v4_invalid_stripped",
        "settings_fallback_defaults",
      ],
    });

    await i18n.changeLanguage("zh");
    renderDiagnostics();

    await waitFor(() => {
      expect(screen.getByText("诊断设置")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("诊断设置"));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
    const alertText = screen.getByRole("alert").textContent ?? "";
    expect(alertText).toContain("部分不合规的回显源");
    expect(alertText).toContain("部分已保存的诊断配置项未通过校验");
    expect(alertText).not.toContain("明文 http://");
  });

  it("maintains a single setInterval across a continuous cooldown countdown and cleans up on zero or unmount", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: ["https://a.example.com"],
        echo_sources_v6: ["https://a6.example.com"],
        dns_upstreams: ["203.0.113.53:53"],
        interval_minutes: 30,
      },
      warnings: [],
    });
    vi.spyOn(netdiagApi, "run").mockRejectedValue(
      new APIError("too many requests", 429, 4),
    );

    const setIntervalSpy = vi.spyOn(window, "setInterval");
    const clearIntervalSpy = vi.spyOn(window, "clearInterval");
    const count1sIntervals = () =>
      setIntervalSpy.mock.calls.filter(([, delay]) => delay === 1000).length;

    await i18n.changeLanguage("zh");
    const { unmount } = renderDiagnostics();

    const runBtn = await screen.findByRole("button", { name: "立即诊断" });
    setIntervalSpy.mockClear();
    clearIntervalSpy.mockClear();

    fireEvent.click(runBtn);

    await waitFor(() => {
      expect(screen.getByText(/4s/)).toBeInTheDocument();
    });
    expect(count1sIntervals()).toBe(1);
    const createdTimerId = setIntervalSpy.mock.results.find(
      (_, i) => setIntervalSpy.mock.calls[i]?.[1] === 1000,
    )?.value;

    // Advance through the entire 4s countdown: must NOT tear down & recreate interval each second
    for (let s = 3; s >= 1; s--) {
      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      expect(screen.getByText(new RegExp(`${s}s`))).toBeInTheDocument();
    }
    expect(count1sIntervals()).toBe(1);

    // Final tick reaches 0 and clears the single interval
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "立即诊断" })).toBeEnabled();
    });
    expect(clearIntervalSpy).toHaveBeenCalledWith(createdTimerId);

    // Trigger again and unmount mid-countdown -> clears interval immediately
    setIntervalSpy.mockClear();
    clearIntervalSpy.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "立即诊断" }));
    await waitFor(() => {
      expect(screen.getByText(/4s/)).toBeInTheDocument();
    });
    expect(count1sIntervals()).toBe(1);
    const secondTimerId = setIntervalSpy.mock.results.find(
      (_, i) => setIntervalSpy.mock.calls[i]?.[1] === 1000,
    )?.value;
    unmount();
    expect(clearIntervalSpy).toHaveBeenCalledWith(secondTimerId);
    vi.useRealTimers();
  });

  it("preserves unsaved settings draft when switching to history tab and back", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
    vi.spyOn(netdiagApi, "reports").mockResolvedValue({
      items: [],
      total_items: 0,
      total_pages: 0,
      page: 1,
      per_page: 15,
    });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: ["https://a.example.com"],
        echo_sources_v6: ["https://a6.example.com"],
        dns_upstreams: ["203.0.113.53:53"],
        interval_minutes: 30,
      },
      warnings: [],
    });

    await i18n.changeLanguage("zh");
    renderDiagnostics();

    fireEvent.click(await screen.findByRole("button", { name: "诊断设置" }));
    const intervalInput = (await screen.findByLabelText(
      /诊断周期|间隔/,
    )) as HTMLInputElement;
    await waitFor(() => {
      expect(intervalInput.value).toBe("30");
    });

    fireEvent.change(intervalInput, { target: { value: "45" } });
    expect(intervalInput.value).toBe("45");

    // 切到历史再切回设置，未保存的草稿 45 必须保留
    fireEvent.click(screen.getByRole("button", { name: "历史报告" }));
    fireEvent.click(screen.getByRole("button", { name: "诊断设置" }));

    const intervalAfterReturn = (await screen.findByLabelText(
      /诊断周期|间隔/,
    )) as HTMLInputElement;
    expect(intervalAfterReturn.value).toBe("45");
  });
});
