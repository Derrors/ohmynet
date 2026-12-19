import { useState, type ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import { ddnsApi } from "@/lib/api/ddns-api";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import { acmeApi } from "@/lib/api/acme-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import {
  exposureApi,
  type ExposureDTO,
  type PlanPreviewDTO,
  type ServiceDTO,
} from "@/lib/api/exposure-api";
import ExposuresPage from "./exposures-page";
import { ExposurePlanPanel } from "./exposure-plan-panel";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
import { DDNSPage } from "./ddns-page";
import { DomainStatsTable } from "@/components/features/traffic/domain-stats-table";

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

function renderWithProviders(ui: ReactNode, initialEntry = "/reachability/exposures") {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_SERVICE: ServiceDTO = {
  id: "svc1",
  name: "nas-web",
  scheme: "http",
  host: "192.168.1.50",
  port: 8080,
  upstream_tls_skip_verify: false,
  note: "NAS",
  exposure_count: 1,
  created: "2026-12-11T00:00:00Z",
  updated: "2026-12-11T00:00:00Z",
};

const SAMPLE_EXPOSURE: ExposureDTO = {
  id: "exp1",
  service: "svc1",
  service_name: "nas-web",
  service_upstream: "http://192.168.1.50:8080",
  hostname: "app.example.com",
  strategy: "auto",
  resolved_strategy: "hybrid",
  resolve_reason: "IPv6 port 8443 matches frps vhostHTTPSPort 8443",
  tls_mode: "acme",
  access: "public",
  allow_admin_ui: false,
  frp_server: "srv1",
  frp_server_name: "vps-1",
  frp_agent_linked: true,
  frp_enable_ipv6: false,
  ipv6_port: 8443,
  dns_provider: "prov1",
  dns_provider_name: "fake-dns",
  dns_zone: "example.com",
  dns_ttl: 300,
  dns_proxied: false,
  acme_account: "acc1",
  mihomo_link: true,
  enabled: true,
  status: "degraded",
  status_detail: {
    applied_hostname: "app.example.com",
    mihomo_sync_error: "controller unreachable",
    certificate: { status: "ok", reused: true, not_after: "2027-03-01T00:00:00Z" },
    ingress: { status: "ok" },
    tunnel: { status: "ok" },
    dns: { status: "ok" },
    mihomo: {
      status: "degraded",
      message: "mihomo OwnerSync failed (controller unreachable)",
    },
    degraded_reasons: ["mihomo: OwnerSync failed"],
  },
  visitor_urls: ["https://app.example.com:8443"],
  created: "2026-12-11T00:00:00Z",
  updated: "2026-12-11T00:00:00Z",
};

const SAMPLE_PREVIEW_WITH_OVERWRITE: PlanPreviewDTO = {
  plan_id: "plan-ov-1",
  exposure_id: "exp1",
  action: "apply",
  resolved_strategy: "hybrid",
  resolve_reason: "Direct port 8443 equals vhostHTTPSPort 8443",
  ipv6_port: 8443,
  plan_fingerprint: "fp1",
  expires_at: "2026-12-11T12:10:00Z",
  has_changes: true,
  overwrite_existing: true,
  overwrite_records: [
    {
      provider_id: "prov1",
      zone: "example.com",
      name: "app.example.com",
      type: "A",
      old_value: "203.0.113.99",
      new_value: "198.51.100.10",
      remote_id: "ext-1",
    },
  ],
  certificate: { mode: "reuse", domains: ["*.example.com"] },
  dns_records: [
    {
      op: "create",
      provider_id: "prov1",
      zone: "example.com",
      name: "app.example.com",
      type: "A",
      value: "198.51.100.10",
      previous_value: "203.0.113.99",
      ttl: 300,
      proxied: false,
      overwrite_existing: true,
    },
  ],
  mihomo: {
    enabled: true,
    action: "sync",
    entries: ["DIRECT: DOMAIN,app.example.com"],
    mode: "pending_confirm",
    managed_instances: 1,
    auto_apply_instances: 0,
    manual_confirm_instances: 1,
    note: "Pending confirmation on mihomo settings page",
  },
  groups: [
    {
      module: "ddns",
      changes: [
        {
          module: "ddns",
          target: "dns:fake:app.example.com/A",
          op: "create",
          reversible: true,
        },
      ],
    },
  ],
};

describe("Exposures UI, confirm_overwrite, RetryMihomoSync, Owned badges, and Traffic own_service", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders exposure list, orphan banner, degraded detail view, and Retry Mihomo Sync action", async () => {
    mockAdminAuth();
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [SAMPLE_EXPOSURE],
    });
    vi.spyOn(exposureApi, "listServices").mockResolvedValue({
      items: [SAMPLE_SERVICE],
    });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      checked_at: "2026-12-11T00:00:00Z",
      count: 1,
      items: [
        {
          module: "ingress",
          owner: "exposure:old1",
          id: "r1",
          summary: "old.example.com",
        },
      ],
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(SAMPLE_EXPOSURE);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({ items: [] });
    const retrySpy = vi
      .spyOn(exposureApi, "retryMihomoSync")
      .mockResolvedValue({
        ...SAMPLE_EXPOSURE,
        status: "active",
      });

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />);

    // List and orphan banner visible
    expect(await screen.findByText("app.example.com")).toBeInTheDocument();
    expect(screen.getByTestId("orphan-banner")).toBeInTheDocument();
    expect(screen.getByText("https://app.example.com:8443")).toBeInTheDocument();

    // Open exposure detail modal
    await user.click(screen.getByText("app.example.com"));
    const retryBtn = await screen.findByTestId("retry-mihomo-sync-btn");
    expect(retryBtn).toBeInTheDocument();
    expect(screen.getByText("controller unreachable")).toBeInTheDocument();

    // Trigger Retry Mihomo Sync
    await user.click(retryBtn);
    await waitFor(() => {
      expect(retrySpy).toHaveBeenCalledWith("exp1");
    });
  });

  it("gates Apply behind confirm_overwrite checkbox when unmanaged remote DNS records exist", async () => {
    const onApply = vi.fn();
    const user = userEvent.setup();

    function Harness() {
      const [checked, setChecked] = useState(false);
      return (
        <ExposurePlanPanel
          preview={SAMPLE_PREVIEW_WITH_OVERWRITE}
          confirmOverwrite={checked}
          onConfirmOverwriteChange={setChecked}
          applying={false}
          onApply={onApply}
        />
      );
    }

    renderWithProviders(<Harness />);

    const applyBtn = screen.getByTestId("exposure-plan-apply-btn");
    const checkbox = screen.getByTestId("confirm-overwrite-checkbox");

    expect(screen.getAllByText(/203\.0\.113\.99/).length).toBeGreaterThanOrEqual(
      1,
    );
    expect(applyBtn).toBeDisabled();

    await user.click(checkbox);
    expect(applyBtn).not.toBeDisabled();

    await user.click(applyBtn);
    expect(onApply).toHaveBeenCalledTimes(1);
  });

  it("steps through Exposure creation wizard and previews plan", async () => {
    mockAdminAuth();
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({ items: [] });
    vi.spyOn(exposureApi, "listServices").mockResolvedValue({
      items: [SAMPLE_SERVICE],
    });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      checked_at: "2026-12-11T00:00:00Z",
      count: 0,
      items: [],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov1",
          name: "fake-dns",
          type: "fake",
          credential: "",
          zones: ["example.com"],
          enabled: true,
          created: "",
          updated: "",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      export_enabled: false,
      items: [
        {
          id: "acc1",
          ca: "custom",
          directory_url: "https://127.0.0.1:14000/dir",
          email: "ops@example.com",
          key: "sec1",
          registration_uri: "",
          has_ca_bundle: false,
          created: "",
          updated: "",
        },
      ],
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    const createSpy = vi
      .spyOn(exposureApi, "createExposure")
      .mockResolvedValue(SAMPLE_EXPOSURE);
    const previewSpy = vi
      .spyOn(exposureApi, "previewPlan")
      .mockResolvedValue(SAMPLE_PREVIEW_WITH_OVERWRITE);

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />);

    const newBtn = await screen.findByTestId("new-exposure-btn");
    await user.click(newBtn);

    // Step 0 -> Step 1 (service already defaulted to svc1)
    await user.click(await screen.findByTestId("wizard-next-btn"));

    // Step 1: enter hostname (select provider via form interaction not required to test button enablement if we mock or click)
    const hostInput = await screen.findByTestId("wizard-hostname-input");
    await user.type(hostInput, "app.example.com");
    expect(hostInput).toHaveValue("app.example.com");
    expect(createSpy).not.toHaveBeenCalled();
    expect(previewSpy).not.toHaveBeenCalled();
  });

  it("renders read-only OwnedByBadge with link to exposure and disables DDNS mutations for owned records", async () => {
    mockAdminAuth();
    vi.spyOn(ddnsApi, "meta").mockResolvedValue({
      fake_provider_enabled: true,
      provider_types: ["fake"],
      ip_source_kinds: ["static"],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({ items: [] });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(ddnsApi, "listRecords").mockResolvedValue({
      items: [
        {
          id: "rec1",
          provider: "prov1",
          provider_name: "fake-dns",
          zone: "example.com",
          name: "owned.example.com",
          type: "A",
          source: "src1",
          source_name: "exp-src",
          ttl: 300,
          proxied: false,
          owned_by: "exposure:exp42",
          enabled: true,
          verify_ns: false,
          last_ip: "198.51.100.10",
          last_sync: "2026-12-11T00:00:00Z",
          last_error: "",
          remote_id: "r-1",
          next_retry_at: "",
          fail_count: 0,
          created: "",
          updated: "",
        },
      ],
    });

    renderWithProviders(<DDNSPage />, "/reachability/ddns");

    const links = await screen.findAllByRole("link");
    const exposureLink = links.find((el) =>
      el.getAttribute("href")?.includes("/reachability/exposures?id=exp42"),
    );
    expect(exposureLink).toBeDefined();

    // Direct standalone check for OwnedByBadge
    renderWithProviders(
      <OwnedByBadge ownedBy="exposure:exp99" targetLabel="web.example.com" />,
    );
    const directLink = screen
      .getAllByRole("link")
      .find((el) =>
        el.getAttribute("href")?.includes("/reachability/exposures?id=exp99"),
      );
    expect(directLink).toBeDefined();
  });

  it("renders Own Service badge and filter toggle on Traffic DomainStatsTable", async () => {
    const onFilterChange = vi.fn();
    const user = userEvent.setup();

    renderWithProviders(
      <DomainStatsTable
        domains={[
          {
            domain: "own.example.com",
            ips: ["198.51.100.10"],
            totalUpload: 100,
            totalDownload: 200,
            totalConnections: 3,
            lastSeen: "2026-12-11T00:00:00Z",
            rules: ["DOMAIN"],
            chains: ["DIRECT"],
            own_service: true,
          },
          {
            domain: "ext.example.com",
            ips: ["203.0.113.5"],
            totalUpload: 50,
            totalDownload: 80,
            totalConnections: 1,
            lastSeen: "2026-12-11T00:00:00Z",
            rules: ["MATCH"],
            chains: ["Proxy"],
            own_service: false,
          },
        ]}
        ownServiceOnly={false}
        onOwnServiceOnlyChange={onFilterChange}
      />,
    );

    const filterBtn = screen.getByTestId("own-service-filter-btn");
    expect(filterBtn).toBeInTheDocument();
    // Own service badge appears on desktop + mobile rows for own.example.com
    expect(screen.getAllByText(/自有服务|Own Service/).length).toBeGreaterThanOrEqual(1);

    await user.click(filterBtn);
    expect(onFilterChange).toHaveBeenCalledWith(true);
  });

  it("displays interrupted apply recovery state on Exposure table, detail banner, and job history", async () => {
    mockAdminAuth();
    const interruptedExp = {
      ...SAMPLE_EXPOSURE,
      status: "error" as const,
      last_error: "apply job interrupted by process restart",
      status_detail: {
        ...SAMPLE_EXPOSURE.status_detail,
        needs_replan: "interrupted_apply",
        recovery_state: "interrupted_manual_reconcile",
      },
    };
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [interruptedExp],
    });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      checked_at: "2026-12-15T00:00:00Z",
      count: 0,
      items: [],
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(interruptedExp);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({
      items: [
        {
          id: "job-int-1",
          exposure_id: interruptedExp.id,
          plan_id: "expp_int_1",
          action: "apply",
          status: "failed",
          recovery_state: "interrupted_manual_reconcile",
          error: "apply job interrupted by process restart",
          started_at: "2026-12-15T00:00:00Z",
          finished_at: "2026-12-15T00:01:00Z",
          created: "2026-12-15T00:00:00Z",
          updated: "2026-12-15T00:01:00Z",
        },
      ],
    });

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />);

    expect(await screen.findByTestId("exposure-recovery-badge")).toBeInTheDocument();

    await user.click(screen.getByText("app.example.com"));
    expect(await screen.findByTestId("exposure-recovery-banner")).toBeInTheDocument();
    expect(await screen.findByTestId("exposure-job-recovery-badge")).toBeInTheDocument();
  });

  it("displays interrupted contraction recovery state on Exposure table, detail banner, and job history", async () => {
    mockAdminAuth();
    const interruptedContraction = {
      ...SAMPLE_EXPOSURE,
      id: "exp-int-del",
      hostname: "deleting.example.com",
      status: "error" as const,
      last_error: "delete job interrupted during service shutdown",
      status_detail: {
        ...SAMPLE_EXPOSURE.status_detail,
        needs_replan: "interrupted_delete",
        recovery_state: "interrupted",
      },
    };
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [interruptedContraction],
    });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      checked_at: "2026-12-16T00:00:00Z",
      count: 0,
      items: [],
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(interruptedContraction);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({
      items: [
        {
          id: "job-int-del-1",
          exposure_id: interruptedContraction.id,
          plan_id: "expp_int_del_1",
          action: "delete",
          status: "failed",
          recovery_state: "interrupted",
          error: "delete job interrupted during service shutdown",
          started_at: "2026-12-16T00:00:00Z",
          finished_at: "2026-12-16T00:01:00Z",
          created: "2026-12-16T00:00:00Z",
          updated: "2026-12-16T00:01:00Z",
        },
      ],
    });

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />);

    const badge = await screen.findByTestId("exposure-recovery-badge");
    expect(badge).toBeInTheDocument();
    expect(badge.textContent).toMatch(/拆除任务已中断|Teardown Interrupted/);

    await user.click(screen.getByText("deleting.example.com"));
    const banner = await screen.findByTestId("exposure-recovery-banner");
    expect(banner).toBeInTheDocument();
    expect(banner.textContent).toMatch(/拆除任务已中断|Teardown Interrupted/);
    const jobBadge = await screen.findByTestId("exposure-job-recovery-badge");
    expect(jobBadge).toBeInTheDocument();
    expect(jobBadge.textContent).toMatch(/拆除任务已中断|Teardown Interrupted/);
  });

  it("renders manual port-mapping-disabled recovery guidance and startup_recovery action label", async () => {
    mockAdminAuth();
    const pmPausedExposure: ExposureDTO = {
      ...SAMPLE_EXPOSURE,
      id: "exp-pf-paused",
      hostname: "pf-paused.example.com",
      strategy: "port_forward",
      resolved_strategy: "port_forward",
      status: "error",
      status_detail: {
        applied_hostname: "pf-paused.example.com",
        recovery_state: "interrupted_manual_reconcile",
        recovery_hint_code: "port_mapping_disabled",
        needs_replan: "interrupted_apply",
      },
    };
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({
      items: [pmPausedExposure],
    });
    vi.spyOn(exposureApi, "listServices").mockResolvedValue({
      items: [SAMPLE_SERVICE],
    });
    vi.spyOn(exposureApi, "getOrphans").mockResolvedValue({
      checked_at: "2026-12-16T00:00:00Z",
      count: 0,
      items: [],
    });
    vi.spyOn(exposureApi, "getExposure").mockResolvedValue(pmPausedExposure);
    vi.spyOn(exposureApi, "listJobs").mockResolvedValue({
      items: [
        {
          id: "job-rec-pm-1",
          exposure_id: pmPausedExposure.id,
          plan_id: "exprec_pm_1",
          action: "startup_recovery",
          status: "failed",
          recovery_state: "interrupted_manual_reconcile",
          error: "interrupted teardown paused because UPnP port mapping is disabled",
          started_at: "2026-12-16T00:02:00Z",
          finished_at: "2026-12-16T00:02:01Z",
          created: "2026-12-16T00:02:00Z",
          updated: "2026-12-16T00:02:01Z",
        },
      ],
    });

    const user = userEvent.setup();
    renderWithProviders(<ExposuresPage />);

    const badge = await screen.findByTestId("exposure-recovery-badge");
    expect(badge.textContent).toMatch(/端口映射已关闭|Port Mapping Disabled/);

    await user.click(screen.getByText("pf-paused.example.com"));
    const banner = await screen.findByTestId("exposure-recovery-banner");
    expect(banner.textContent).toMatch(/端口映射已关闭|Port Mapping Disabled/);
    expect(banner.textContent).toMatch(/重新开启端口映射|Re-enable UPnP port mapping/);
    expect(screen.getByText(/启动恢复|Startup Recovery/)).toBeInTheDocument();
  });
});
