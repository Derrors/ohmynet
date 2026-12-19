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
import * as authModule from "@/lib/auth";
import { tunnelApi, type FRPServerDTO } from "@/lib/api/tunnel-api";
import {
  ddnsApi,
  type DNSProviderDTO,
  type IPSourceDTO,
  type PlanPreview,
} from "@/lib/api/ddns-api";
import { secretsApi } from "@/lib/api/secrets-api";
import { agentApi } from "@/lib/api/agent-api";
import { trafficApi } from "@/lib/api/traffic-api";
import { ServerFormDialog } from "./frp-server-dialog";
import { ProxyFormDialog } from "./frp-proxy-dialog";
import FRPPage from "./frp-page";
import { DDNSProviderDialog } from "./ddns-provider-dialog";
import {
  DDNSPlanPreviewDialog,
  DDNSRecordFormDialog,
} from "./ddns-record-dialogs";

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_SERVER: FRPServerDTO = {
  id: "srv-1",
  name: "edge-frps",
  server_addr: "203.0.113.10",
  server_port: 7000,
  user: "",
  auth_method: "token",
  auth_secret: "",
  auth_config: {},
  transport: { protocol: "tcp", tls: { enable: true } },
  log_config: {},
  metadatas: {},
  tls_client_key: "",
  tls_client_cert: "",
  tls_trusted_ca: "",
  tls_insecure_skip_verify: false,
  tls_unverified: false,
  description: "",
  enabled: true,
  auto_start: false,
  status: "stopped",
  last_error: "",
  resolved_ips: ["203.0.113.10"],
  resolved_at: "2026-12-19T00:00:00Z",
  bound_local_ip: "",
  proxy_count: 0,
  online_proxy_count: 0,
  visitor_count: 0,
  created: "2026-12-19T00:00:00Z",
  updated: "2026-12-19T00:00:00Z",
};

const SAMPLE_PROVIDERS: DNSProviderDTO[] = [
  {
    id: "prov-cf",
    name: "cloudflare-main",
    type: "cloudflare",
    credential: "sec-cf",
    credential_name: "cf-token",
    enabled: true,
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
];

const SAMPLE_SOURCES: IPSourceDTO[] = [
  {
    id: "src-v4",
    name: "wan-ipv4",
    family: 4,
    kind: "http_echo",
    params: { iface: "eth0" },
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
  {
    id: "src-v6",
    name: "wan-ipv6",
    family: 6,
    kind: "interface",
    params: { iface: "eth0" },
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
];

describe("FRP and DDNS subforms, validation, scope, and zero-write guards", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("validates FRP ServerFormDialog fields, stays zero-write on cancel, and creates only on valid confirm", async () => {
    const createSpy = vi
      .spyOn(tunnelApi, "createServer")
      .mockResolvedValue({ ...SAMPLE_SERVER, id: "srv-new" });
    const onOpenChange = vi.fn();
    const onSaved = vi.fn();

    renderWithQuery(
      <ServerFormDialog
        open
        onOpenChange={onOpenChange}
        editing={null}
        frpSecrets={[]}
        agents={[]}
        onSaved={onSaved}
      />,
    );

    // Invalid submission (missing serverAddr + invalid port) triggers validation message and zero writes
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.name")), {
      target: { value: "edge-1" },
    });
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.serverPort")), {
      target: { value: "70000" },
    });
    fireEvent.submit(
      screen.getByRole("button", { name: i18n.t("common.save") }).closest("form")!,
    );
    expect(
      await screen.findByText(i18n.t("tunnel.serverInvalidFields")),
    ).toBeTruthy();
    expect(createSpy).not.toHaveBeenCalled();

    // Cancel triggers zero writes
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("common.cancel") }),
    );
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(createSpy).not.toHaveBeenCalled();

    // Valid submit calls createServer once
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.serverAddr")), {
      target: { value: "frps.example.com" },
    });
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.serverPort")), {
      target: { value: "7000" },
    });
    fireEvent.click(screen.getByRole("button", { name: i18n.t("common.save") }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledTimes(1);
    });
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "edge-1",
        server_addr: "frps.example.com",
        server_port: 7000,
      }),
    );
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it("keeps FRP ProxyFormDialog zero-write on cancel and calls createProxy only on confirm", async () => {
    const createProxySpy = vi
      .spyOn(tunnelApi, "createProxy")
      .mockResolvedValue({
        id: "px-1",
        server: "srv-1",
        name: "web-1",
        proxy_type: "tcp",
        local_ip: "127.0.0.1",
        local_port: 8080,
        remote_port: 18080,
        subdomain: "",
        custom_domains: [],
        transport: {},
        plugin: {},
        options: {},
        secret_key: "",
        http_password: "",
        plugin_password: "",
        plugin_tls_key: "",
        allow_users: [],
        health_check: {},
        description: "",
        enabled: true,
        boot_status: "offline",
        last_error: "",
        owned_by: "",
        created: "2026-12-19T00:00:00Z",
        updated: "2026-12-19T00:00:00Z",
      });
    const onOpenChange = vi.fn();
    const onSaved = vi.fn();

    renderWithQuery(
      <ProxyFormDialog
        open
        onOpenChange={onOpenChange}
        serverId="srv-1"
        editing={null}
        frpSecrets={[]}
        onSaved={onSaved}
      />,
    );

    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.name")), {
      target: { value: "web-1" },
    });
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.localPort")), {
      target: { value: "8080" },
    });
    fireEvent.change(screen.getByLabelText(i18n.t("tunnel.remotePort")), {
      target: { value: "18080" },
    });

    // Cancel performs zero writes
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("common.cancel") }),
    );
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(createProxySpy).not.toHaveBeenCalled();

    // Confirm calls createProxy with parsed ports
    fireEvent.click(screen.getByRole("button", { name: i18n.t("common.save") }));
    await waitFor(() => {
      expect(createProxySpy).toHaveBeenCalledTimes(1);
    });
    expect(createProxySpy).toHaveBeenCalledWith(
      "srv-1",
      expect.objectContaining({
        name: "web-1",
        proxy_type: "tcp",
        local_ip: "127.0.0.1",
        local_port: 8080,
        remote_port: 18080,
      }),
    );
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it("enforces viewer read-only mode on FRPPage with zero admin prefetches and zero write buttons", async () => {
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u-viewer",
        email: "viewer@example.com",
        name: "Viewer",
        role: "viewer",
      },
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({
      items: [SAMPLE_SERVER],
    });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 0,
      managed_instances: 0,
      unmanaged_instances: 0,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(tunnelApi, "listProxies").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listVisitors").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServerSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(trafficApi, "getInboundTunnels").mockResolvedValue({
      granularity: "hourly",
      start: "2026-12-18T00:00:00Z",
      end: "2026-12-19T00:00:00Z",
      total: 0,
      items: [],
      retention_hourly_days: 30,
    });
    const secretsSpy = vi
      .spyOn(secretsApi, "listSecrets")
      .mockResolvedValue({ items: [] });
    const agentsSpy = vi
      .spyOn(agentApi, "list")
      .mockResolvedValue({ items: [] });
    const createServerSpy = vi.spyOn(tunnelApi, "createServer");
    const previewSpy = vi.spyOn(tunnelApi, "previewPlan");

    renderWithQuery(<FRPPage />);

    expect((await screen.findAllByText("edge-frps")).length).toBeGreaterThan(0);
    expect(secretsSpy).not.toHaveBeenCalled();
    expect(agentsSpy).not.toHaveBeenCalled();
    expect(createServerSpy).not.toHaveBeenCalled();
    expect(previewSpy).not.toHaveBeenCalled();
    expect(
      screen.queryByRole("button", { name: i18n.t("tunnel.addServer") }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: i18n.t("tunnel.addProxy") }),
    ).toBeNull();
  });

  it("guards DDNSProviderDialog empty name and cancel, and calls createProvider only on confirm", async () => {
    const createProvSpy = vi
      .spyOn(ddnsApi, "createProvider")
      .mockResolvedValue(SAMPLE_PROVIDERS[0]);
    const onOpenChange = vi.fn();

    renderWithQuery(
      <DDNSProviderDialog
        open
        onOpenChange={onOpenChange}
        editing={null}
        providerTypes={["cloudflare", "aliyun"]}
        secrets={[
          {
            id: "sec-cf",
            name: "cf-token",
            kind: "cloudflare",
            description: "",
            key_version: 1,
            created: "2026-12-19T00:00:00Z",
            updated: "2026-12-19T00:00:00Z",
          },
        ]}
      />,
    );

    const saveBtn = screen.getByRole("button", {
      name: i18n.t("settings.secrets.save"),
    });
    expect(saveBtn).toBeDisabled();
    fireEvent.click(saveBtn);
    expect(createProvSpy).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(i18n.t("ddns.providers.name")), {
      target: { value: "cf-primary" },
    });
    expect(saveBtn).not.toBeDisabled();

    // Cancel performs zero writes
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.secrets.cancel") }),
    );
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(createProvSpy).not.toHaveBeenCalled();

    // Confirm submits createProvider
    fireEvent.click(saveBtn);
    await waitFor(() => {
      expect(createProvSpy).toHaveBeenCalledTimes(1);
    });
    expect(createProvSpy).toHaveBeenCalledWith({
      name: "cf-primary",
      type: "cloudflare",
      credential: "sec-cf",
      enabled: true,
    });
  });

  it("filters DDNSRecordFormDialog IP sources by A/AAAA family scope and checks preview/apply confirm gates", async () => {
    const onPreviewDraft = vi.fn();
    const onOpenChange = vi.fn();

    renderWithQuery(
      <DDNSRecordFormDialog
        open
        onOpenChange={onOpenChange}
        editing={null}
        providers={SAMPLE_PROVIDERS}
        sources={SAMPLE_SOURCES}
        previewPending={false}
        onPreviewDraft={onPreviewDraft}
      />,
    );

    // Defaults to AAAA -> only IPv6 source is offered
    const sourceSelect = screen.getByLabelText(
      i18n.t("ddns.records.sourceLabel"),
    ) as HTMLSelectElement;
    expect(
      Array.from(sourceSelect.options).map((o) => o.value),
    ).toEqual(["src-v6"]);

    // Switching to A -> only IPv4 source is offered
    fireEvent.change(screen.getByLabelText(i18n.t("ddns.records.typeLabel")), {
      target: { value: "A" },
    });
    expect(
      Array.from(sourceSelect.options).map((o) => o.value),
    ).toEqual(["src-v4"]);
    expect(sourceSelect.value).toBe("src-v4");

    // Empty zone/name keeps preview button disabled
    const previewBtn = screen.getByRole("button", {
      name: i18n.t("ddns.records.previewBtn"),
    });
    expect(previewBtn).toBeDisabled();

    // Cancel calls onOpenChange(false) with zero preview draft calls
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.secrets.cancel") }),
    );
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(onPreviewDraft).not.toHaveBeenCalled();

    // Filling zone + name enables preview and submits filtered A/IPv4 draft
    fireEvent.change(screen.getByLabelText(i18n.t("ddns.records.zoneLabel")), {
      target: { value: "example.com" },
    });
    fireEvent.change(screen.getByLabelText(i18n.t("ddns.records.nameLabel")), {
      target: { value: "home.example.com" },
    });
    fireEvent.click(previewBtn);

    expect(onPreviewDraft).toHaveBeenCalledTimes(1);
    expect(onPreviewDraft).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: "prov-cf",
        zone: "example.com",
        name: "home.example.com",
        type: "A",
        source: "src-v4",
      }),
      null,
    );

    cleanup();

    // DDNSPlanPreviewDialog: Cancel -> zero apply; Confirm -> calls onApply with plan_id
    const onClose = vi.fn();
    const onApply = vi.fn();
    const preview: PlanPreview = {
      plan_id: "plan-ddns-1",
      action: "create",
      expires_at: "2026-12-19T01:00:00Z",
      desired_ip: "198.51.100.20",
      overwrite_existing: false,
      plan: {
        id: "plan-ddns-1",
        source: "ddns",
        changes: [
          {
            module: "ddns",
            op: "create",
            target: "home.example.com A",
            reversible: true,
            after: { value: "198.51.100.20" },
          },
        ],
        warns: [],
      },
    };

    renderWithQuery(
      <DDNSPlanPreviewDialog
        preview={preview}
        planDrifted={false}
        manualActions={[]}
        canRepreview={false}
        previewPending={false}
        applyPending={false}
        locale="zh-CN"
        onClose={onClose}
        onRepreview={vi.fn()}
        onApply={onApply}
      />,
    );

    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("ddns.plan.cancel") }),
    );
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onApply).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("ddns.plan.confirmApply") }),
    );
    expect(onApply).toHaveBeenCalledTimes(1);
    expect(onApply).toHaveBeenCalledWith("plan-ddns-1");
  });
});
