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
import { toast } from "sonner";
import i18n from "@/i18n";
import { APIError } from "@/lib/http-client";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import {
  tunnelApi,
  type FRPProxyDTO,
  type FRPServerDTO,
  type FRPVisitorDTO,
} from "@/lib/api/tunnel-api";
import { formatTunnelAPIError } from "./frp-dialog-shared";
import FRPPage from "./frp-page";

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

  it("renders TUN banners, server resolved/bound IPs, proxies, and credential warning in proxy dialog", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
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

    // TUN exclude banners
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /未启用 mihomo 托管/,
    );
    expect(screen.getByRole("status")).toHaveTextContent(/有待应用的变更/);

    // Server resolved IP & bound source IP + proxy row + unverified cert warning (badge once on server card, warning banner once in detail)
    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.10")).toBeInTheDocument();
    expect(screen.getAllByText(/未校验 frps 证书/)).toHaveLength(1);
    expect(screen.getByText(/跳过 TLS 证书校验/)).toBeInTheDocument();
    expect(await screen.findByText("web-app")).toBeInTheDocument();

    // Open Add Proxy dialog and check header-credential warning + client plugin notes
    fireEvent.click(screen.getByRole("button", { name: /新增代理/ }));
    expect(
      await screen.findByText(/请勿在自定义请求头（requestHeaders）/),
    ).toBeInTheDocument();
    expect(screen.getByText(/http_proxy 与 socks5/)).toBeInTheDocument();
  });

  it("previews podux import with vault secret badge and never echoes plaintext", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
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

  it("previews and applies plan, closes dialog, refetches servers, and clears pending banner", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });

    const baseServer: FRPServerDTO = {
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
      published_enabled: true,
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
    };

    const listServersSpy = vi
      .spyOn(tunnelApi, "listServers")
      .mockResolvedValueOnce({
        pending_changes_count: 3,
        items: [baseServer],
      })
      .mockResolvedValue({
        pending_changes_count: 0,
        items: [
          {
            ...baseServer,
            pending_action: "",
            pending_changes_count: 0,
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
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

    const previewSpy = vi.spyOn(tunnelApi, "previewPlan").mockResolvedValue({
      plan_id: "plan-clean",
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
          ],
        },
      ],
    });
    const applySpy = vi.spyOn(tunnelApi, "applyPlan").mockResolvedValue({
      plan_id: "plan-clean",
      success: true,
      servers_applied: 1,
      snapshot_ids: { srv1: "snap-2" },
    });

    renderFRPPage();

    const banner = await screen.findByTestId("frp-pending-banner");
    expect(banner).toHaveTextContent(/3 项待发布/);
    expect(
      await screen.findByTestId("frp-pending-badge-update"),
    ).toHaveTextContent("待更新");
    expect(
      await screen.findByTestId("frp-pending-badge-create"),
    ).toHaveTextContent("待新增");
    expect(
      await screen.findByTestId("frp-pending-badge-delete"),
    ).toHaveTextContent("待删除");

    fireEvent.click(screen.getByRole("button", { name: /预览并应用/ }));
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledWith(undefined);
    });
    expect(await screen.findByText(/预览 frp 配置变更计划/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /确认应用/ }));
    await waitFor(() => {
      expect(applySpy).toHaveBeenCalledWith("plan-clean");
    });

    // 应用成功后对话框关闭、重新拉取服务器列表且待发布提示条消失
    await waitFor(() => {
      expect(screen.queryByText(/预览 frp 配置变更计划/)).not.toBeInTheDocument();
      expect(screen.queryByTestId("frp-pending-banner")).not.toBeInTheDocument();
    });
    expect(listServersSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it("handles 409 plan_drifted by re-previewing and displays manual_actions on 500 apply failure", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 1,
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
          description: "",
          enabled: true,
          published_enabled: true,
          auto_start: false,
          status: "stopped",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 0,
          online_proxy_count: 0,
          visitor_count: 0,
          published: true,
          pending_action: "update",
          pending_changes_count: 1,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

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
                resource_kind: "server",
                resource_id: "srv1",
                name: "edge-frps",
                action: "update",
              },
            ],
          },
          {
            server_id: "srv-bad",
            server_name: "broken-frps",
            op: "delete",
            items: [],
            validation_error: "frp server is still referenced by exposure:e1",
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
                resource_kind: "server",
                resource_id: "srv1",
                name: "edge-frps",
                action: "update",
              },
            ],
          },
        ],
      })
      .mockResolvedValueOnce({
        plan_id: "plan-3",
        expires_at: "2026-12-16T02:20:00Z",
        noop: false,
        has_changes: true,
        servers: [
          {
            server_id: "srv1",
            server_name: "edge-frps",
            op: "update",
            items: [
              {
                resource_kind: "server",
                resource_id: "srv1",
                name: "edge-frps",
                action: "update",
              },
            ],
          },
        ],
      });

    const applySpy = vi
      .spyOn(tunnelApi, "applyPlan")
      .mockRejectedValueOnce(
        new APIError("server changed since preview", 409, undefined, {
          code: 409,
          reason: "plan_drifted",
        }),
      )
      .mockRejectedValueOnce(
        new APIError("apply frp configuration changes failed", 500, undefined, {
          code: "tunnel_apply_failed",
          message: "apply frp configuration changes failed",
          error: "apply frp configuration changes failed",
          plan_id: "plan-2",
          success: false,
          servers_applied: 0,
          manual_actions: [
            {
              change: {
                module: "tunnel",
                target: "frp_server:srv1",
                op: "update",
                reversible: true,
              },
              reason: "rollback of failed step failed: disk I/O error",
            },
          ],
          result: {
            plan_id: "plan-2",
            source: "tunnel",
            success: false,
            steps: [
              {
                change: {
                  module: "tunnel",
                  target: "frp_server:srv1",
                  op: "update",
                  reversible: true,
                },
                status: "revert_failed",
                error: "reload failed",
                rollback_error: "disk I/O error",
              },
            ],
            manual_actions: [
              {
                change: {
                  module: "tunnel",
                  target: "frp_server:srv1",
                  op: "update",
                  reversible: true,
                },
                reason: "rollback of failed step failed: disk I/O error",
              },
            ],
          },
        }),
      );

    renderFRPPage();
    await screen.findByTestId("frp-pending-banner");

    const listServersCallsBeforeApply = vi.mocked(tunnelApi.listServers).mock
      .calls.length;

    fireEvent.click(screen.getByRole("button", { name: /预览并应用/ }));
    expect(
      await screen.findByTestId("frp-plan-validation-error-srv-bad"),
    ).toHaveTextContent(/exposure:e1/);
    expect(
      screen.getByTestId("frp-plan-skipped-badge-srv-bad"),
    ).toHaveTextContent(/已跳过/);

    fireEvent.click(screen.getByRole("button", { name: /确认应用/ }));
    expect(await screen.findByTestId("plan-drifted-alert")).toHaveTextContent(
      /配置已在预览后发生变化/,
    );
    expect(applySpy).toHaveBeenCalledWith("plan-1");

    fireEvent.click(screen.getByRole("button", { name: /重新预览/ }));
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledTimes(2);
      expect(previewSpy).toHaveBeenNthCalledWith(2, undefined);
    });

    fireEvent.click(await screen.findByRole("button", { name: /确认应用/ }));
    expect(
      await screen.findByText(/应用失败且存在需要人工介入处理的事项/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/步骤 frp_server:srv1 自动回滚失败：disk I\/O error/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/rollback of failed step failed/),
    ).not.toBeInTheDocument();
    // 500 失败后必须刷新服务端列表并禁止复用已消耗的 plan_id 再次点击「确认应用」
    await waitFor(() => {
      expect(
        vi.mocked(tunnelApi.listServers).mock.calls.length,
      ).toBeGreaterThan(listServersCallsBeforeApply);
    });
    expect(
      screen.queryByRole("button", { name: /确认应用/ }),
    ).not.toBeInTheDocument();
    const rePreviewBtn = screen.getByRole("button", { name: /重新预览/ });
    expect(rePreviewBtn).toBeInTheDocument();

    // 点击「重新预览」生成新计划后，「确认应用」按钮必须恢复可点状态
    fireEvent.click(rePreviewBtn);
    await waitFor(() => {
      expect(previewSpy).toHaveBeenCalledTimes(3);
    });
    const confirmApplyRestored = await screen.findByRole("button", {
      name: /确认应用/,
    });
    expect(confirmApplyRestored).not.toBeDisabled();
  });

  it("discards pending changes with scope param, refetches, and clears banner", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    const listServersSpy = vi
      .spyOn(tunnelApi, "listServers")
      .mockResolvedValueOnce({
        pending_changes_count: 2,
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
            description: "",
            enabled: true,
            published_enabled: true,
            auto_start: false,
            status: "stopped",
            last_error: "",
            resolved_ips: [],
            resolved_at: "",
            bound_local_ip: "",
            proxy_count: 0,
            online_proxy_count: 0,
            visitor_count: 0,
            published: true,
            pending_action: "update",
            pending_changes_count: 2,
            created: "2026-12-16T00:00:00Z",
            updated: "2026-12-16T00:00:00Z",
          },
        ],
      })
      .mockResolvedValue({
        pending_changes_count: 0,
        items: [],
      });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });
    const discardSpy = vi
      .spyOn(tunnelApi, "discardPending")
      .mockResolvedValue({
        discarded_servers: 1,
        deleted_items: 1,
        restored_items: 1,
      });

    renderFRPPage();
    await screen.findByTestId("frp-pending-banner");

    fireEvent.click(screen.getByRole("button", { name: /放弃更改/ }));
    expect(await screen.findByText(/确认放弃待发布变更/)).toBeInTheDocument();
    const discardButtons = screen.getAllByRole("button", { name: /放弃更改/ });
    fireEvent.click(discardButtons[discardButtons.length - 1]);

    await waitFor(() => {
      expect(discardSpy).toHaveBeenCalledWith(undefined);
      expect(screen.queryByTestId("frp-pending-banner")).not.toBeInTheDocument();
    });
    expect(listServersSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it("disables child proxy/visitor add, edit, and delete actions when server is pending delete", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 1,
      items: [
        {
          id: "srv-del",
          name: "closing-edge",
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
          description: "",
          enabled: true,
          published_enabled: true,
          auto_start: false,
          status: "stopped",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 1,
          online_proxy_count: 0,
          visitor_count: 1,
          published: true,
          pending_action: "delete",
          pending_changes_count: 1,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    const proxyRow: FRPProxyDTO = {
      id: "p1",
      server: "srv-del",
      name: "web-1",
      proxy_type: "tcp",
      local_ip: "127.0.0.1",
      local_port: 80,
      remote_port: 20080,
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
      published: true,
      pending_action: "",
      created: "2026-12-16T00:00:00Z",
      updated: "2026-12-16T00:00:00Z",
    };
    const visitorRow: FRPVisitorDTO = {
      id: "v1",
      server: "srv-del",
      name: "vis-1",
      visitor_type: "stcp",
      server_name: "remote-a",
      server_user: "",
      secret_key: "",
      bind_addr: "127.0.0.1",
      bind_port: 16000,
      keep_tunnel_open: false,
      fallback_to: "",
      fallback_timeout_ms: 0,
      transport: {},
      description: "",
      enabled: true,
      published: true,
      pending_action: "",
      created: "2026-12-16T00:00:00Z",
      updated: "2026-12-16T00:00:00Z",
    };
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [proxyRow] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({
      items: [visitorRow],
    });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

    renderFRPPage();

    expect(
      await screen.findByTestId("frp-server-pending-delete-hint"),
    ).toHaveTextContent(/已标记为待删除/);

    const addProxyBtn = screen.getByRole("button", { name: /新增代理/ });
    expect(addProxyBtn).toBeDisabled();
    expect(
      await screen.findByRole("checkbox", { name: "web-1" }),
    ).toBeDisabled();

    // 代理行内的编辑与删除按钮禁用并带原因提示
    const disabledHintBtns = screen.getAllByTitle(
      /所属服务器处于待删除状态/,
    );
    expect(disabledHintBtns.length).toBeGreaterThanOrEqual(3);
    for (const btn of disabledHintBtns) {
      expect(btn).toBeDisabled();
    }

    // 切换到访问者标签页，验证「新增访问者」以及访问者行按钮均禁用
    const visitorsTab = screen.getByRole("tab", { name: /访问者/ });
    fireEvent.mouseDown(visitorsTab);
    fireEvent.click(visitorsTab);
    expect(
      await screen.findByRole("button", { name: /新增访问者/ }),
    ).toBeDisabled();
    expect(
      await screen.findByRole("checkbox", { name: "vis-1" }),
    ).toBeDisabled();
  });

  it("uses published_enabled for server Start button and displays diff hint when desired enabled differs", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 1,
      items: [
        {
          id: "srv-en-diff",
          name: "pending-enable-edge",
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
          description: "",
          enabled: true,
          published_enabled: false,
          auto_start: false,
          status: "stopped",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 0,
          online_proxy_count: 0,
          visitor_count: 0,
          published: true,
          pending_action: "update",
          pending_changes_count: 1,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

    renderFRPPage();
    const hint = await screen.findByTestId(
      "frp-published-enabled-hint-srv-en-diff",
    );
    expect(hint).toHaveTextContent(/当前生效配置仍为禁用/);

    const startBtn = screen.getByTitle(/已发布配置当前为禁用状态/);
    expect(startBtn).toBeDisabled();
  });

  it("renders localized snapshot action/actor and formats owner_conflict error with i18n copy", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 0,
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
          description: "",
          enabled: true,
          published_enabled: true,
          auto_start: false,
          status: "running",
          last_error: "",
          resolved_ips: ["198.51.100.10"],
          resolved_at: "2026-12-16T00:00:00Z",
          bound_local_ip: "192.0.2.10",
          proxy_count: 1,
          online_proxy_count: 1,
          visitor_count: 0,
          published: true,
          pending_action: "",
          pending_changes_count: 0,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-1",
          target: "frp_server:srv1",
          content_hash: "abcdef0123456789",
          created_by: "u1234567890abcd",
          actor_kind: "admin",
          actor_label: "Alice Admin",
          applied_at: "2026-12-16T01:00:00Z",
          note: "raw english note that should not appear",
          action: "applied",
          created: "2026-12-16T01:00:00Z",
          server_name: "edge-frps",
          proxy_count: 1,
          visitor_count: 0,
        },
        {
          id: "snap-2",
          target: "frp_server:srv1",
          content_hash: "1122334455667788",
          created_by: "u99988877766655",
          actor_kind: "deleted_user",
          note: "historical baseline",
          action: "baseline",
          created: "2026-12-15T01:00:00Z",
          server_name: "edge-frps",
          proxy_count: 0,
          visitor_count: 0,
        },
      ],
    });
    const rollbackSpy = vi
      .spyOn(tunnelApi, "rollbackServerSnapshot")
      .mockRejectedValueOnce(
        new APIError("raw backend conflict message", 409, undefined, {
          code: 409,
          reason: "owner_conflict",
          resource: "frp_proxy",
          conflict_name: "web-shared",
          conflict_field: "name",
          conflict_owner: "exposure:exp-9",
          conflict_id: "pxy-9",
        }),
      )
      .mockResolvedValueOnce({
        server_id: "srv1",
        snapshot_id: "snap-1",
        pending_changes_count: 1,
      });
    const toastErrorSpy = vi.spyOn(toast, "error");

    renderFRPPage();
    await screen.findByText("edge-frps");

    const snapTab = screen.getByRole("tab", { name: /快照/ });
    fireEvent.mouseDown(snapTab);
    fireEvent.click(snapTab);

    expect(await screen.findByText("发布快照")).toBeInTheDocument();
    expect(screen.getByText(/Alice Admin/)).toBeInTheDocument();
    expect(screen.getByText(/已删除用户/)).toBeInTheDocument();
    expect(screen.queryByText(/u1234567890abcd/)).not.toBeInTheDocument();
    expect(screen.queryByText(/u99988877766655/)).not.toBeInTheDocument();
    expect(
      screen.queryByText("raw english note that should not appear"),
    ).not.toBeInTheDocument();

    // 首次回滚触发 409 owner_conflict -> toast 应使用快照回滚专属文案并展示具体冲突名而非 frp_proxy
    const rowRollbackBtns = screen.getAllByRole("button", {
      name: /回滚至此快照/,
    });
    fireEvent.click(rowRollbackBtns[0]);
    expect(await screen.findByText(/确认载入快照配置/)).toBeInTheDocument();
    let confirmBtns = screen.getAllByRole("button", { name: /回滚至此快照/ });
    fireEvent.click(confirmBtns[confirmBtns.length - 1]);

    await waitFor(() => {
      expect(rollbackSpy).toHaveBeenCalledWith("srv1", "snap-1");
      expect(toastErrorSpy).toHaveBeenCalledWith(
        expect.stringContaining("web-shared"),
      );
    });
    expect(toastErrorSpy).toHaveBeenCalledWith(
      expect.stringContaining("exposure:exp-9"),
    );
    expect(toastErrorSpy).toHaveBeenCalledWith(
      expect.stringContaining("快照"),
    );
    expect(toastErrorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("frp_proxy"),
    );
    expect(toastErrorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("请修改名称"),
    );
    expect(toastErrorSpy).not.toHaveBeenCalledWith(
      "raw backend conflict message",
    );

    // 二次回滚成功
    fireEvent.click(screen.getAllByRole("button", { name: /回滚至此快照/ })[0]);
    expect(await screen.findByText(/确认载入快照配置/)).toBeInTheDocument();
    confirmBtns = screen.getAllByRole("button", { name: /回滚至此快照/ });
    fireEvent.click(confirmBtns[confirmBtns.length - 1]);
    await waitFor(() => {
      expect(rollbackSpy).toHaveBeenCalledTimes(2);
    });
  });

  it("disables single pending-delete child rows, keeps start enabled for draft unsupported protocol, and prunes batch selection when server becomes pending-delete", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    const baseServer: FRPServerDTO = {
      id: "srv1",
      name: "edge-frps",
      server_addr: "frps.example.test",
      server_port: 7000,
      user: "",
      auth_method: "none",
      auth_secret: "",
      auth_config: {},
      transport: { protocol: "kcp", tls: { enable: false } },
      log_config: { level: "info", max_days: 3 },
      metadatas: {},
      tls_client_key: "",
      tls_client_cert: "",
      tls_trusted_ca: "",
      tls_insecure_skip_verify: false,
      tls_unverified: false,
      description: "",
      enabled: false,
      published_enabled: true,
      auto_start: false,
      status: "stopped",
      last_error: "",
      resolved_ips: ["198.51.100.10"],
      resolved_at: "2026-12-16T00:00:00Z",
      bound_local_ip: "192.0.2.10",
      proxy_count: 2,
      online_proxy_count: 0,
      visitor_count: 2,
      published: true,
      pending_action: "",
      pending_changes_count: 2,
      unsupported_reason: 'transport.protocol "kcp" is disabled at runtime',
      published_unsupported_reason: "",
      created: "2026-12-16T00:00:00Z",
      updated: "2026-12-16T00:00:00Z",
    };
    const listServersSpy = vi
      .spyOn(tunnelApi, "listServers")
      .mockResolvedValue({
        pending_changes_count: 2,
        items: [baseServer],
      });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({
      items: [
        {
          id: "px-ok",
          server: "srv1",
          name: "proxy-active",
          proxy_type: "tcp",
          local_ip: "127.0.0.1",
          local_port: 8080,
          remote_port: 18080,
          subdomain: "",
          custom_domains: [],
          allow_users: [],
          transport: {},
          plugin: {},
          health_check: {},
          options: {},
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          description: "",
          owned_by: "",
          enabled: true,
          boot_status: "offline",
          last_error: "",
          published: true,
          pending_action: "",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
        {
          id: "px-del",
          server: "srv1",
          name: "proxy-removing",
          proxy_type: "tcp",
          local_ip: "127.0.0.1",
          local_port: 8081,
          remote_port: 18081,
          subdomain: "",
          custom_domains: [],
          allow_users: [],
          transport: {},
          plugin: {},
          health_check: {},
          options: {},
          secret_key: "",
          http_password: "",
          plugin_password: "",
          plugin_tls_key: "",
          description: "",
          owned_by: "",
          enabled: true,
          boot_status: "offline",
          last_error: "",
          published: true,
          pending_action: "delete",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({
      items: [
        {
          id: "vis-ok",
          server: "srv1",
          name: "visitor-active",
          visitor_type: "stcp",
          server_name: "remote-a",
          server_user: "",
          secret_key: "sec-1",
          bind_addr: "127.0.0.1",
          bind_port: 16000,
          keep_tunnel_open: false,
          fallback_to: "",
          fallback_timeout_ms: 0,
          transport: {},
          description: "",
          enabled: true,
          published: true,
          pending_action: "",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
        {
          id: "vis-del",
          server: "srv1",
          name: "visitor-removing",
          visitor_type: "stcp",
          server_name: "remote-b",
          server_user: "",
          secret_key: "sec-1",
          bind_addr: "127.0.0.1",
          bind_port: 16001,
          keep_tunnel_open: false,
          fallback_to: "",
          fallback_timeout_ms: 0,
          transport: {},
          description: "",
          enabled: true,
          published: true,
          pending_action: "delete",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "deleteServer").mockResolvedValue(undefined);

    renderFRPPage();
    await screen.findByText("proxy-removing");

    // 1. 已发布 tcp 服务器仅草稿含 kcp，启动按钮必须保持可用（依据 published_unsupported_reason）
    const startBtn = screen.getByTitle("启动");
    expect(startBtn).not.toBeDisabled();

    // 2. 正常服务器下，单条 pending_action="delete" 的代理行：勾选/编辑/删除按钮均禁用，正常兄弟行可用
    const activeProxyCheckbox = screen.getByLabelText("proxy-active");
    const delProxyCheckbox = screen.getByLabelText("proxy-removing");
    expect(activeProxyCheckbox).not.toBeDisabled();
    expect(delProxyCheckbox).toBeDisabled();

    const delProxyRow = delProxyCheckbox.closest("tr")!;
    const delProxyButtons = Array.from(delProxyRow.querySelectorAll("button"));
    expect(delProxyButtons.length).toBeGreaterThanOrEqual(2);
    for (const btn of delProxyButtons) {
      expect(btn).toBeDisabled();
    }
    const activeProxyRow = activeProxyCheckbox.closest("tr")!;
    const activeProxyButtons = Array.from(
      activeProxyRow.querySelectorAll("button"),
    );
    expect(activeProxyButtons.every((b) => !b.disabled)).toBe(true);

    // 勾选 proxy-active 后批量启停按钮出现；随后将服务器标记待删除，批量选择必须自动清空（不再可点击）
    fireEvent.click(activeProxyCheckbox);
    expect(
      screen.getByRole("button", { name: /批量启用 \(1\)/ }),
    ).toBeInTheDocument();

    listServersSpy.mockResolvedValue({
      pending_changes_count: 3,
      items: [{ ...baseServer, pending_action: "delete" }],
    });
    fireEvent.click(screen.getAllByTitle("删除")[0]);
    const confirmDeleteServerBtns = await screen.findAllByRole("button", {
      name: /^删除$/,
    });
    fireEvent.click(
      confirmDeleteServerBtns[confirmDeleteServerBtns.length - 1],
    );
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: /批量启用/ }),
      ).not.toBeInTheDocument();
    });

    // 3. 切到访问者 tab 验证单条 pending_action="delete" 访问者行（勾选/编辑/删除）同样禁用
    listServersSpy.mockResolvedValue({
      pending_changes_count: 2,
      items: [baseServer],
    });
    const visTab = screen.getByRole("tab", { name: /访问者/ });
    fireEvent.mouseDown(visTab);
    fireEvent.click(visTab);
    const delVisCheckbox = await screen.findByLabelText("visitor-removing");
    expect(delVisCheckbox).toBeDisabled();
    const delVisRow = delVisCheckbox.closest("tr")!;
    const delVisButtons = Array.from(delVisRow.querySelectorAll("button"));
    expect(delVisButtons.length).toBeGreaterThanOrEqual(2);
    for (const btn of delVisButtons) {
      expect(btn).toBeDisabled();
    }
  });

  it("formats structured validation conflicts and routes VisitorFormDialog errors through formatTunnelAPIError", async () => {
    await i18n.changeLanguage("zh");
    const t = i18n.t.bind(i18n);

    expect(
      formatTunnelAPIError(
        new APIError("Remote tcp port 8080 is already used by proxy \"web\".", 409, undefined, {
          code: 409,
          field: "remote_port",
          reason: "validation_port_conflict",
          params: { name: "web" },
        }),
        t,
      ),
    ).toContain("远程端口已被代理「web」占用");

    expect(
      formatTunnelAPIError(
        new APIError("Subdomain \"app\" is already used by proxy \"web\".", 409, undefined, {
          code: 409,
          field: "subdomain",
          reason: "validation_domain_conflict",
          params: { name: "web" },
        }),
        t,
      ),
    ).toContain("子域名已被代理「web」占用");

    expect(
      formatTunnelAPIError(
        new APIError("Domain \"app.example.com\" is already used by proxy \"web\".", 409, undefined, {
          code: 409,
          field: "custom_domains",
          reason: "validation_domain_conflict",
          params: { name: "web" },
        }),
        t,
      ),
    ).toContain("自定义域名已被代理「web」占用");

    expect(
      formatTunnelAPIError(
        new APIError("Local port 6000 is already used by visitor \"vis-a\".", 409, undefined, {
          code: 409,
          field: "bind_port",
          reason: "validation_bind_conflict",
          params: { name: "vis-a" },
        }),
        t,
      ),
    ).toContain("本地监听端口已被访问者「vis-a」占用");

    // 验证编辑冲突场景下 owner_conflict 展示具体冲突名（不展示 frp_proxy）
    const editOwnerMsg = formatTunnelAPIError(
      new APIError("raw", 409, undefined, {
        code: 409,
        reason: "owner_conflict",
        resource: "frp_proxy",
        conflict_name: "app.example.com",
        conflict_field: "custom_domains",
        conflict_owner: "exposure:exp-2",
        conflict_id: "pxy-2",
      }),
      t,
    );
    expect(editOwnerMsg).toContain("app.example.com");
    expect(editOwnerMsg).toContain("exposure:exp-2");
    expect(editOwnerMsg).not.toContain("frp_proxy");

    // 端到端验证 VisitorFormDialog 保存遇 409 validation_bind_conflict 时渲染本地化文案而非后端英文原文
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 0,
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
          description: "",
          enabled: true,
          published_enabled: true,
          auto_start: false,
          status: "stopped",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 0,
          online_proxy_count: 0,
          visitor_count: 0,
          published: true,
          pending_action: "",
          pending_changes_count: 0,
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "createVisitor").mockRejectedValueOnce(
      new APIError(
        'Local port 6000 is already used by visitor "vis-existing".',
        409,
        undefined,
        {
          code: 409,
          field: "bind_port",
          reason: "validation_bind_conflict",
          params: { name: "vis-existing" },
        },
      ),
    );

    renderFRPPage();
    await screen.findByText("edge-frps");

    const visTab = screen.getByRole("tab", { name: /访问者/ });
    fireEvent.mouseDown(visTab);
    fireEvent.click(visTab);
    fireEvent.click(await screen.findByRole("button", { name: /新增访问者/ }));

    fireEvent.change(await screen.findByLabelText("名称"), {
      target: { value: "vis-new" },
    });
    fireEvent.change(screen.getByLabelText(/目标代理名/), {
      target: { value: "remote-svc" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^保存$/ }));

    expect(
      await screen.findByText(/本地监听端口已被访问者「vis-existing」占用/),
    ).toBeInTheDocument();
  });

  it("displays published_unsupported_reason in server card body when desired draft is supported", async () => {
    mockAdminAuth();
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 1,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      pending_changes_count: 1,
      items: [
        {
          id: "srv-pub-unsup",
          name: "edge-quic-published",
          server_addr: "198.51.100.30",
          server_port: 7000,
          user: "",
          auth_method: "none",
          auth_secret: "",
          auth_config: {},
          transport: { protocol: "tcp" },
          log_config: {},
          metadatas: {},
          tls_client_key: "",
          tls_client_cert: "",
          tls_trusted_ca: "",
          tls_insecure_skip_verify: false,
          tls_unverified: false,
          description: "",
          enabled: true,
          published_enabled: true,
          auto_start: true,
          status: "stopped",
          last_error: "",
          resolved_ips: [],
          resolved_at: "",
          bound_local_ip: "",
          proxy_count: 0,
          online_proxy_count: 0,
          visitor_count: 0,
          published: true,
          pending_action: "update",
          unsupported_reason: "",
          published_unsupported_reason:
            "transport protocol quic is not supported at runtime",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:00:00Z",
        },
      ],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });

    renderFRPPage();
    expect(
      await screen.findByText(
        "transport protocol quic is not supported at runtime",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByTitle("transport protocol quic is not supported at runtime"),
    ).toBeDisabled();
  });
});
