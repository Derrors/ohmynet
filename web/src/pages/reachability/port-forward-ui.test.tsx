import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { ddnsApi } from "@/lib/api/ddns-api";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import { deviceApi } from "@/lib/api/device-api";
import {
  exposureApi,
  type ExposureDTO,
  type ServiceDTO,
} from "@/lib/api/exposure-api";
import { acmeApi } from "@/lib/api/acme-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import { ExposureWizardDialog } from "./exposure-wizard-dialog";
import { ExposureDetailDialog } from "./exposure-detail-dialog";
import DiscoverySettingsPage from "@/pages/settings/discovery-settings-page";

function mockAdminAuth() {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: "u-admin",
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

function renderWithProviders(ui: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_SERVICE: ServiceDTO = {
  id: "svc-pf",
  name: "nas-photos",
  scheme: "http",
  host: "192.168.1.20",
  port: 2283,
  upstream_tls_skip_verify: false,
  note: "",
  exposure_count: 0,
  created: "2026-12-12T00:00:00Z",
  updated: "2026-12-12T00:00:00Z",
};

describe("port_forward UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("disables port_forward with double-NAT reason and bridge link when unavailable", async () => {
    await i18n.changeLanguage("zh");
    mockAdminAuth();

    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov1",
          name: "fake-dns",
          type: "fake",
          credential: "",
          zones: ["example.com"],
          enabled: true,
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      items: [],
      export_enabled: false,
    });
    vi.spyOn(exposureApi, "getPortForwardAvailability").mockResolvedValue({
      available: false,
      switch_enabled: false,
      nat_type: "double_nat",
      reason_code: "port_forward_double_nat",
      reason: "Double NAT detected: router WAN has a private address behind the upstream ONT",
      checks: [
        { key: "profile", ok: true },
        {
          key: "nat",
          ok: false,
          reason_code: "port_forward_double_nat",
        },
        { key: "switch", ok: false, reason_code: "port_mapping_disabled" },
      ],
    });

    const user = userEvent.setup();
    renderWithProviders(
      <ExposureWizardDialog
        open
        onOpenChange={vi.fn()}
        editing={null}
        services={[SAMPLE_SERVICE]}
      />,
    );

    // Step 0 -> Step 1
    await user.click(screen.getByTestId("wizard-next-btn"));

    // Fill Step 1 (Hostname + DNS Provider) -> Step 2 (Strategy)
    await user.type(
      screen.getByTestId("wizard-hostname-input"),
      "photos.example.com",
    );
    await user.click(screen.getByTestId("wizard-dns-provider-select"));
    await user.click(await screen.findByText(/fake-dns/));
    await user.click(screen.getByTestId("wizard-next-btn"));

    // Assert double-NAT unavailable notice and bridge guide link to /diagnostics
    const notice = await screen.findByTestId("port-forward-unavailable-notice");
    expect(notice).toHaveTextContent(
      "双重 NAT：路由器 WAN 是私网地址，位于光猫之后",
    );
    const bridgeLink = screen.getByRole("link", {
      name: /光猫改桥接/,
    });
    expect(bridgeLink).toHaveAttribute("href", "/diagnostics");

    // Open strategy dropdown and verify port_forward option is disabled
    await user.click(screen.getByTestId("wizard-strategy-select"));
    const pfOption = await screen.findByTestId(
      "wizard-strategy-port-forward-option",
    );
    expect(pfOption).toHaveAttribute("data-disabled");
  });

  it("shows external port input and ISP 80/443 hint when port_forward is available", async () => {
    await i18n.changeLanguage("zh");
    mockAdminAuth();

    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov1",
          name: "fake-dns",
          type: "fake",
          credential: "",
          zones: ["example.com"],
          enabled: true,
          created: "2026-12-12T00:00:00Z",
          updated: "2026-12-12T00:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      items: [],
      export_enabled: false,
    });
    vi.spyOn(exposureApi, "getPortForwardAvailability").mockResolvedValue({
      available: true,
      switch_enabled: true,
      nat_type: "public",
      reason_code: "port_forward_available",
      checks: [
        { key: "profile", ok: true },
        { key: "nat", ok: true },
        { key: "public_ipv4", ok: true },
        { key: "gateway_igd", ok: true },
        { key: "switch", ok: true },
      ],
    });

    const user = userEvent.setup();
    renderWithProviders(
      <ExposureWizardDialog
        open
        onOpenChange={vi.fn()}
        editing={null}
        services={[SAMPLE_SERVICE]}
      />,
    );

    await user.click(screen.getByTestId("wizard-next-btn"));
    await user.type(
      screen.getByTestId("wizard-hostname-input"),
      "pf.example.com",
    );
    await user.click(screen.getByTestId("wizard-dns-provider-select"));
    await user.click(await screen.findByText(/fake-dns/));
    await user.click(screen.getByTestId("wizard-next-btn"));

    await user.click(screen.getByTestId("wizard-strategy-select"));
    const pfOption = await screen.findByTestId(
      "wizard-strategy-port-forward-option",
    );
    expect(pfOption).not.toHaveAttribute("data-disabled");
    await user.click(pfOption);

    expect(
      await screen.findByTestId("wizard-pf-external-port"),
    ).toBeInTheDocument();
    expect(screen.getByText(/部分运营商封锁 80\/443 入站/)).toBeInTheDocument();
  });

  it("renders port_mapping detail card with permanent-lease warning", async () => {
    await i18n.changeLanguage("zh");
    mockAdminAuth();

    const pfExposure: ExposureDTO = {
      id: "exp-pf-1",
      service: "svc-pf",
      service_name: "nas-photos",
      service_upstream: "http://192.168.1.20:2283",
      hostname: "photos.example.com",
      strategy: "port_forward",
      resolved_strategy: "port_forward",
      tls_mode: "acme",
      access: "public",
      allow_admin_ui: false,
      frp_agent_linked: false,
      frp_enable_ipv6: false,
      pf_external_port: 18443,
      pf_internal_port: 8443,
      dns_provider: "prov1",
      dns_zone: "example.com",
      dns_ttl: 300,
      dns_proxied: false,
      mihomo_link: true,
      enabled: true,
      status: "active",
      status_detail: {
        certificate: { status: "ok" },
        ingress: { status: "ok" },
        dns: { status: "ok" },
        port_mapping: {
          status: "ok",
          object_id: "pm-1",
          igd_location_host: "192.168.1.1",
          external_port: 18443,
          internal_client: "192.168.1.10",
          internal_port: 8443,
          protocol: "TCP",
          lease_seconds: 0,
          permanent_lease: true,
          last_renewed_at: "2026-12-12T10:00:00Z",
        },
      },
      visitor_urls: ["https://photos.example.com:18443"],
      created: "2026-12-12T00:00:00Z",
      updated: "2026-12-12T00:00:00Z",
    };

    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(pfExposure);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({ items: [] });

    renderWithProviders(
      <ExposureDetailDialog
        exposureId="exp-pf-1"
        open
        isAdmin
        onOpenChange={vi.fn()}
        onEdit={vi.fn()}
      />,
    );

    const card = await screen.findByTestId("exposure-port-mapping-card");
    expect(card).toHaveTextContent("18443/TCP → 192.168.1.10:8443");
    expect(card).toHaveTextContent("2026-12-12T10:00:00Z");

    const warning = screen.getByTestId("permanent-lease-warning");
    expect(warning).toHaveTextContent(
      "路由器只支持永久映射，ohmynet 停止运行后映射不会自动消失",
    );
  });

  it("requires two-step confirmation dialog before enabling UPnP port mapping switch", async () => {
    await i18n.changeLanguage("zh");
    mockAdminAuth();

    vi.spyOn(deviceApi, "getDiscoveryStatus").mockResolvedValue({
      settings: {
        enabled: false,
        neighbor_enabled: true,
        mdns_enabled: true,
        ssdp_enabled: true,
        traffic_enabled: true,
        neighbor_interval_sec: 60,
        active_interval_sec: 300,
        ipv4_ttl_hours: 24,
        ipv6_ttl_hours: 2,
        interface: "",
      },
      running: false,
      total_rejected_ssdp_locations: 0,
      total_runs: 0,
      total_active_rounds: 0,
      available_interfaces: ["eth0"],
      default_egress_interface: "eth0",
    });
    vi.spyOn(deviceApi, "getPortMappingSettings").mockResolvedValue({
      enabled: false,
      lease_seconds: 3600,
    });
    vi.spyOn(deviceApi, "listPortMappings").mockResolvedValue({
      items: [],
      router_orphans: [],
    });
    const updateSpy = vi
      .spyOn(deviceApi, "updatePortMappingSettings")
      .mockResolvedValue({
        enabled: true,
        lease_seconds: 3600,
      });

    const user = userEvent.setup();
    renderWithProviders(<DiscoverySettingsPage />);

    const sw = await screen.findByTestId("port-mapping-switch");
    expect(sw).toHaveAttribute("aria-checked", "false");

    // 1. Toggle ON opens confirmation dialog; Cancel does NOT call API
    await user.click(sw);
    const dialog = await screen.findByTestId("port-mapping-confirm-dialog");
    expect(dialog).toHaveTextContent(
      "ohmynet 会在路由器上打开端口，把它暴露到公网",
    );
    await user.click(screen.getByTestId("port-mapping-confirm-cancel"));
    expect(updateSpy).not.toHaveBeenCalled();

    // 2. Toggle ON and confirm calls API with confirm: true
    await user.click(sw);
    await screen.findByTestId("port-mapping-confirm-dialog");
    await user.click(screen.getByTestId("port-mapping-confirm-ok"));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        enabled: true,
        lease_seconds: 3600,
        confirm: true,
      });
    });
  });
});
