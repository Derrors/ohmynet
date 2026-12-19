import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import DevicesPage from "./devices-page";

describe("DevicesPage linked subscriptions", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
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
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-phone-1",
          name: "Phone-A",
          kind: "client",
          ips: ["192.168.1.50"],
          mac: "",
          notes: "daily phone",
          created: "2026-12-11T08:00:00Z",
          updated: "2026-12-11T08:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([
      {
        id: "sub-linked-1",
        instance: "inst-1",
        instance_name: "nas-mihomo",
        name: "Phone-A-Sub",
        token_prefix: "p12345",
        enabled: true,
        format: "mihomo_profile",
        last_fetched_at: "2026-12-11T09:00:00Z",
        fetch_count: 7,
      },
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders linked device subscriptions with token prefix and link to subscriptions page", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText("Phone-A");
    const subLink = await screen.findByRole("link", { name: /Phone-A-Sub/ });
    expect(subLink).toHaveAttribute(
      "href",
      "/proxy/subscriptions?instance=inst-1",
    );
    expect(screen.getByText("p12345…")).toBeInTheDocument();
  });
});
