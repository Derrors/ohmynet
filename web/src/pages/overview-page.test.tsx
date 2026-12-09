import { describe, expect, it, vi, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "@/i18n";
import { api } from "@/lib/api";
import { OverviewPage } from "./overview-page";

describe("OverviewPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders health KPIs and latest network environment summary card", async () => {
    vi.spyOn(api, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.2.0-m1",
        commit: "deadbeef",
        build_time: "2026-12-09T14:00:00Z",
      },
    });
    vi.spyOn(api, "netdiagLatest").mockResolvedValue({
      report: {
        id: "rep1",
        created: "2026-12-09T14:05:00Z",
        trigger: "manual",
        duration_ms: 420,
        nat_type: "double_nat",
        has_public_ipv4: false,
        has_ipv6: true,
        profile: {
          generated_at: "2026-12-09T14:05:00Z",
          trigger: "manual",
          duration_ms: 420,
          egress: { interface: "eth0", ipv4: "192.168.1.10" },
          tun: {
            present: true,
            interfaces: ["Meta"],
            policy_rule_count: 3,
            hijacks_unicast: true,
            hijacks_multicast: true,
            bound_restores_physical: true,
          },
          router: { discovered: true, wan_ipv4: "192.168.100.2" },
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
          ],
        },
      },
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <MemoryRouter>
        <QueryClientProvider client={qc}>
          <OverviewPage />
        </QueryClientProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("0.2.0-m1")).toBeInTheDocument();
    });
    expect(screen.getByText("deadbeef")).toBeInTheDocument();
    expect(screen.getByText("eth0")).toBeInTheDocument();
    expect(screen.getByText("2001:db8:1::/64")).toBeInTheDocument();
  });
});
