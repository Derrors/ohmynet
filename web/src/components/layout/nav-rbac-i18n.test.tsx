import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import { systemApi } from "@/lib/api/system-api";
import * as authModule from "@/lib/auth";
import { deviceApi } from "@/lib/api/device-api";
import * as proxyApi from "@/lib/api/proxy-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import { trafficApi } from "@/lib/api/traffic-api";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { AppShell } from "./app-shell";
import ProxyLayout from "@/pages/proxy/proxy-layout";
import ProxySubscriptionsPage from "@/pages/proxy/proxy-subscriptions-page";
import DiscoverySettingsPage from "@/pages/settings/discovery-settings-page";

const SAMPLE_INSTANCE: MihomoInstanceDTO = {
  id: "inst-1",
  name: "edge-main",
  controller_url: "http://127.0.0.1:9090",
  secret: "",
  config_path: "/data/mihomo/config.yaml",
  reload_path: "",
  manage_config: true,
  auto_apply_owned: false,
  collect_traffic: true,
  enabled: true,
  created: "2026-12-11T08:00:00Z",
  updated: "2026-12-11T08:00:00Z",
};

function mockUserRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: role === "admin" ? "u-admin" : "u-viewer",
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderAppRoute(initialPath: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={[initialPath]}>
          <Routes>
            <Route path="/" element={<AppShell />}>
              <Route path="proxy" element={<ProxyLayout />}>
                <Route path="console" element={<div data-testid="proxy-console-stub" />} />
                <Route path="subscriptions" element={<ProxySubscriptionsPage />} />
              </Route>
              <Route path="settings/discovery" element={<DiscoverySettingsPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

describe("Navigation bilingual accessible names and admin-only route boundaries", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "ok",
      data: { version: "v1.0.0", commit: "abc", build_time: "2026-12-19T00:00:00Z" },
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [SAMPLE_INSTANCE],
    });
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "edge-main",
      manage_config: true,
      proxy_mode: "full",
      auto_apply_subscriptions: false,
      effective_speedtest_url: "http://example.com/generate_204",
      last_proxy_apply_sha256: "abc",
      current_config_sha256: "abc",
      externally_modified: false,
      can_enable_full: true,
      latest_import_id: "imp-1",
      latest_import_at: "2026-12-11T09:00:00Z",
      latest_round_trip_ok: true,
      counts: {
        manual_nodes: 0,
        sources: 0,
        groups: 0,
        rule_providers: 0,
        rules: 0,
        managed_rules: 0,
      },
      has_pending_changes: false,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("localizes header menu and desktop/mobile navigation aria labels on language switch", async () => {
    mockUserRole("admin");
    renderAppRoute("/proxy/console");

    // Chinese accessible names
    expect(screen.getByRole("button", { name: "菜单" })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "主导航" })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "移动端导航" })).toBeInTheDocument();

    // Switch to English -> accessible names switch immediately
    await i18n.changeLanguage("en");
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Menu" })).toBeInTheDocument();
      expect(screen.getByRole("navigation", { name: "Main Navigation" })).toBeInTheDocument();
      expect(screen.getByRole("navigation", { name: "Mobile Navigation" })).toBeInTheDocument();
    });
  });

  it("hides /proxy/subscriptions in sidebar and proxy tabs for viewer, shows AdminOnlyGuard on direct access with zero admin API calls", async () => {
    mockUserRole("viewer");
    const listSubsSpy = vi.spyOn(proxySubApi, "listDeviceSubscriptions");
    const listDevicesSpy = vi.spyOn(trafficApi, "listManagedDevices");

    renderAppRoute("/proxy/console");

    await waitFor(() => {
      expect(screen.getByTestId("proxy-console-stub")).toBeInTheDocument();
    });
    // Neither sidebar children nor proxy tabs expose /proxy/subscriptions to viewer
    expect(screen.queryByRole("link", { name: "设备订阅" })).not.toBeInTheDocument();

    cleanup();

    // Direct navigation to /proxy/subscriptions renders unified AdminOnlyGuard with zero admin requests
    renderAppRoute("/proxy/subscriptions");
    await waitFor(() => {
      expect(screen.getByText("权限不足（403）")).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: "返回概览" })).toBeInTheDocument();
    expect(listSubsSpy).not.toHaveBeenCalled();
    expect(listDevicesSpy).not.toHaveBeenCalled();
  });

  it("shows /proxy/subscriptions navigation entries for admin", async () => {
    mockUserRole("admin");
    renderAppRoute("/proxy/console");

    await waitFor(() => {
      expect(screen.getByTestId("proxy-console-stub")).toBeInTheDocument();
    });
    // Both desktop sidebar sub-link and proxy page tab are visible for admin
    const subLinks = screen.getAllByRole("link", { name: "设备订阅" });
    expect(subLinks.length).toBeGreaterThanOrEqual(2);
  });

  it("renders unified AdminOnlyGuard on /settings/discovery for viewer with zero admin API calls", async () => {
    mockUserRole("viewer");
    const statusSpy = vi.spyOn(deviceApi, "getDiscoveryStatus");
    const pmSettingsSpy = vi.spyOn(deviceApi, "getPortMappingSettings");
    const pmListSpy = vi.spyOn(deviceApi, "listPortMappings");

    renderAppRoute("/settings/discovery");

    await waitFor(() => {
      expect(screen.getByText("权限不足（403）")).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: "返回概览" })).toBeInTheDocument();
    expect(statusSpy).not.toHaveBeenCalled();
    expect(pmSettingsSpy).not.toHaveBeenCalled();
    expect(pmListSpy).not.toHaveBeenCalled();
  });
});
