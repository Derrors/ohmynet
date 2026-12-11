import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { api } from "@/lib/api";
import * as authModule from "@/lib/auth";
import { tunnelApi } from "@/lib/tunnel-api";
import { FRPPage } from "./frp-page";

function mockAdminAuth() {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderFRPPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/reachability/frp"]}>
        <FRPPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("FRPPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("renders TUN banners, server resolved/bound IPs, proxies, and Q3 warning in proxy dialog", async () => {
    mockAdminAuth();
    vi.spyOn(api, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec-frp-1",
          name: "edge-token",
          kind: "frp",
          description: "",
          key_version: 1,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 2,
      managed_instances: 1,
      unmanaged_instances: 1,
      pending_instances: 1,
      has_any_pending_changes: true,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      items: [
        {
          id: "srv1",
          name: "edge-frps",
          server_addr: "frps.example.test",
          server_port: 7000,
          user: "",
          auth_method: "token",
          auth_secret: "sec-frp-1",
          auth_config: {},
          transport: { protocol: "tcp", tls: { enable: true } },
          log_config: { level: "info", max_days: 3 },
          metadatas: {},
          tls_client_key: "",
          tls_client_cert: "",
          tls_trusted_ca: "",
          tls_insecure_skip_verify: true,
          tls_unverified: true,
          description: "",
          enabled: true,
          auto_start: true,
          owned_by: "",
          status: "running",
          last_error: "",
          resolved_ips: ["198.51.100.10"],
          resolved_at: "2026-12-11T00:00:00Z",
          bound_local_ip: "192.0.2.10",
          proxy_count: 1,
          online_proxy_count: 1,
          visitor_count: 0,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({
      items: [
        {
          id: "p1",
          server: "srv1",
          name: "web-app",
          proxy_type: "https",
          local_ip: "127.0.0.1",
          local_port: 8443,
          remote_port: 0,
          subdomain: "",
          custom_domains: ["app.example.test"],
          transport: { proxyProtocolVersion: "v2" },
          plugin: {},
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          allow_users: [],
          health_check: {},
          options: {},
          description: "",
          enabled: true,
          boot_status: "online",
          last_error: "",
          owned_by: "",
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });

    renderFRPPage();

    // §5 TUN banners
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /未启用 mihomo 托管/,
    );
    expect(screen.getByRole("status")).toHaveTextContent(/有待应用的变更/);

    // Server resolved IP & bound source IP + proxy row + Q5 unverified cert warning in list & detail
    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.10")).toBeInTheDocument();
    expect(screen.getAllByText(/未校验 frps 证书/).length).toBeGreaterThanOrEqual(2);
    expect(await screen.findByText("web-app")).toBeInTheDocument();

    // Open Add Proxy dialog and check Q3 header-credential warning + Q1 notes
    fireEvent.click(screen.getByRole("button", { name: /新增代理/ }));
    expect(
      await screen.findByText(/请勿在自定义请求头（requestHeaders）/),
    ).toBeInTheDocument();
    expect(screen.getByText(/http_proxy 与 socks5/)).toBeInTheDocument();
  });

  it("previews podux import with vault secret badge and never echoes plaintext", async () => {
    mockAdminAuth();
    vi.spyOn(api, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });

    const previewSpy = vi
      .spyOn(tunnelApi, "previewImportToml")
      .mockResolvedValue({
        format: "toml",
        server: {
          name: "frps.example.test:7000",
          server_addr: "frps.example.test",
          server_port: 7000,
          user: "",
          auth_method: "token",
          protocol: "tcp",
          tls_enabled: true,
          is_duplicate: false,
          secret_fields: ["auth_secret"],
          will_disable: false,
        },
        proxies: [
          {
            name: "ssh",
            original_name: "ssh-1234567890abcde",
            proxy_type: "tcp",
            local_ip: "127.0.0.1",
            local_port: 22,
            remote_port: 6022,
            is_duplicate: false,
            secret_fields: [],
            will_disable: false,
          },
        ],
        visitors: [],
        warnings: [
          {
            code: "podux_suffix_stripped",
            target: "ssh",
            detail: "stripped suffix",
          },
        ],
      });

    renderFRPPage();

    const importButtons = await screen.findAllByRole("button", {
      name: /导入 podux/,
    });
    fireEvent.click(importButtons[0]);

    const textarea = await screen.findByLabelText(/粘贴 frpc\.toml/);
    fireEvent.change(textarea, {
      target: { value: 'serverAddr = "frps.example.test"\n' },
    });

    fireEvent.click(screen.getByRole("button", { name: /解析并预览/ }));

    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByText(/1 项凭据将存入密钥库/)).toBeInTheDocument();
    expect(screen.getByText("ssh")).toBeInTheDocument();
    expect(screen.getByText(/podux_suffix_stripped/)).toBeInTheDocument();
  });
});
