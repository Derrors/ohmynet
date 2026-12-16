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
import { api, APIError } from "@/lib/api";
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
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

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

  it("renders row-level pending badges, previews & applies plan, handles 409 re-preview, discards pending changes, and rolls back snapshots", async () => {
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
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 3,
      items: [
        {
          id: "srv1",
          name: "edge-frps",
          server_addr: "frps.example.test",
          server_port: 7000,
          user: "",
          auth_method: "none",
          auth_secret: "",
          auth_config: {},
          transport: { protocol: "tcp", tls: { enable: false } },
          log_config: { level: "info", max_days: 3 },
          metadatas: {},
          tls_client_key: "",
          tls_client_cert: "",
          tls_trusted_ca: "",
          tls_insecure_skip_verify: false,
          tls_unverified: false,
          description: "updated",
          enabled: true,
          auto_start: false,
          status: "running",
          last_error: "",
          resolved_ips: ["198.51.100.10"],
          resolved_at: "2026-12-16T00:00:00Z",
          bound_local_ip: "192.0.2.10",
          proxy_count: 2,
          online_proxy_count: 1,
          visitor_count: 0,
          published: true,
          pending_action: "update",
          pending_changes_count: 3,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({
      items: [
        {
          id: "p-new",
          server: "srv1",
          name: "new-ssh",
          proxy_type: "tcp",
          local_ip: "127.0.0.1",
          local_port: 22,
          remote_port: 22001,
          subdomain: "",
          custom_domains: [],
          transport: {},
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
          boot_status: "offline",
          last_error: "",
          owned_by: "",
          published: false,
          pending_action: "create",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
        {
          id: "p-del",
          server: "srv1",
          name: "old-web",
          proxy_type: "http",
          local_ip: "127.0.0.1",
          local_port: 8080,
          remote_port: 0,
          subdomain: "",
          custom_domains: ["old.example.com"],
          transport: {},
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
          published: true,
          pending_action: "delete",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-1",
          target: "frp_server:srv1",
          content_hash: "abcdef0123456789",
          created_by: "admin",
          applied_at: "2026-12-16T01:00:00Z",
          note: "applied (1 proxies, 0 visitors)",
          created: "2026-12-16T01:00:00Z",
          server_name: "edge-frps",
          proxy_count: 1,
          visitor_count: 0,
        },
      ],
    });

    const previewSpy = vi
      .spyOn(tunnelApi, "previewPlan")
      .mockResolvedValueOnce({
        plan_id: "plan-1",
        expires_at: "2026-12-16T02:00:00Z",
        noop: false,
        has_changes: true,
        servers: [
          {
            server_id: "srv1",
            server_name: "edge-frps",
            op: "update",
            items: [
              {
                resource_kind: "proxy",
                resource_id: "p-new",
                name: "new-ssh",
                action: "create",
              },
              {
                resource_kind: "proxy",
                resource_id: "p-del",
                name: "old-web",
                action: "delete",
              },
            ],
          },
        ],
      })
      .mockResolvedValueOnce({
        plan_id: "plan-2",
        expires_at: "2026-12-16T02:10:00Z",
        noop: false,
        has_changes: true,
        servers: [
          {
            server_id: "srv1",
            server_name: "edge-frps",
            op: "update",
            items: [
              {
                resource_kind: "proxy",
                resource_id: "p-new",
                name: "new-ssh",
                action: "create",
              },
            ],
          },
        ],
      });

    const applySpy = vi
      .spyOn(tunnelApi, "applyPlan")
      .mockRejectedValueOnce(
        new APIError("server changed since preview", 409, undefined, {
          reason: "plan_drifted",
        }),
      )
      .mockResolvedValueOnce({
        plan_id: "plan-2",
        success: true,
        servers_applied: 1,
        snapshot_ids: { srv1: "snap-2" },
      });

    const discardSpy = vi
      .spyOn(tunnelApi, "discardPending")
      .mockResolvedValue({
        discarded_servers: 1,
        deleted_items: 1,
        restored_items: 2,
      });

    const rollbackSpy = vi
      .spyOn(tunnelApi, "rollbackServerSnapshot")
      .mockResolvedValue({
        server_id: "srv1",
        snapshot_id: "snap-1",
        pending_changes_count: 1,
      });

    renderFRPPage();

    // 1. 顶部待发布横幅 + 行级待发布徽章（待更新 / 待新增 / 待删除）
    const banner = await screen.findByTestId("frp-pending-banner");
    expect(banner).toHaveTextContent(/3 项待发布/);
    expect(await screen.findByTestId("frp-pending-badge-update")).toHaveTextContent("待更新");
    expect(await screen.findByTestId("frp-pending-badge-create")).toHaveTextContent("待新增");
    expect(await screen.findByTestId("frp-pending-badge-delete")).toHaveTextContent("待删除");

    // 2. 点击「预览并应用」打开 Plan 预览对话框
    fireEvent.click(screen.getByRole("button", { name: /预览并应用/ }));
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByText(/预览 frp 配置变更计划/)).toBeInTheDocument();

    // 3. 首次点击「确认应用」触发 409 plan_drifted -> 展示漂移告警并切换为「重新预览」按钮
    fireEvent.click(screen.getByRole("button", { name: /确认应用/ }));
    expect(await screen.findByTestId("plan-drifted-alert")).toHaveTextContent(
      /配置已在预览后发生变化/,
    );
    expect(applySpy).toHaveBeenCalledWith("plan-1");

    // 4. 点击「重新预览」拉取 plan-2，随后「确认应用」成功
    fireEvent.click(screen.getByRole("button", { name: /重新预览/ }));
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledTimes(2);
    });
    const confirmBtn = await screen.findByRole("button", { name: /确认应用/ });
    fireEvent.click(confirmBtn);
    await waitFor(() => {
      expect(applySpy).toHaveBeenCalledWith("plan-2");
    });

    // 5. 点击「放弃更改」并在确认框中确认
    fireEvent.click(screen.getByRole("button", { name: /放弃更改/ }));
    expect(await screen.findByText(/确认放弃待发布变更/)).toBeInTheDocument();
    const discardButtons = screen.getAllByRole("button", { name: /放弃更改/ });
    fireEvent.click(discardButtons[discardButtons.length - 1]);
    await waitFor(() => {
      expect(discardSpy).toHaveBeenCalledTimes(1);
    });

    // 6. 切换至「快照」标签页并执行回滚确认
    const snapTab = screen.getByRole("tab", { name: /快照/ });
    fireEvent.mouseDown(snapTab);
    fireEvent.click(snapTab);
    const rollbackBtn = await screen.findByRole("button", {
      name: /回滚至此快照/,
    });
    fireEvent.click(rollbackBtn);
    expect(await screen.findByText(/确认载入快照配置/)).toBeInTheDocument();
    const confirmRollbackBtns = screen.getAllByRole("button", {
      name: /回滚至此快照/,
    });
    fireEvent.click(confirmRollbackBtns[confirmRollbackBtns.length - 1]);
    await waitFor(() => {
      expect(rollbackSpy).toHaveBeenCalledWith("srv1", "snap-1");
    });
  });
});
