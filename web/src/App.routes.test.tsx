import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import i18n from "@/i18n";
import { APIError, setStoredToken } from "@/lib/http-client";
import { authApi } from "@/lib/api/auth-api";
import { acmeApi } from "@/lib/api/acme-api";
import { systemApi } from "@/lib/api/system-api";
import { exposureApi } from "@/lib/api/exposure-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import { netdiagApi } from "@/lib/api/netdiag-api";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxyApi from "@/lib/api/proxy-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import App from "./App";

function stubSharedBackgroundApis() {
  vi.spyOn(systemApi, "health").mockResolvedValue({
    code: 0,
    message: "ok",
    data: {
      version: "0.1.0-test",
      commit: "abcdef0",
      build_time: "2026-12-19T00:00:00Z",
    },
  });
  vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue({
    current_version: "0.1.0-test",
    commit: "abcdef0",
    build_time: "2026-12-19T00:00:00Z",
    deployment: "container",
    update_policy: "manual",
    update_available: false,
  });
  vi.spyOn(exposureApi, "listExposures").mockResolvedValue({ items: [] });
  vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
  vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
    items: [],
    export_enabled: false,
  });
  vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
    items: [
      {
        id: "mihomo-1",
        name: "home-gateway",
        controller_url: "http://192.168.1.2:9090",
        secret: "",
        config_path: "/etc/mihomo/config.yaml",
        enabled: true,
        collect_traffic: true,
        sample_interval_ms: 1000,
        created: "2026-12-19T00:00:00Z",
        updated: "2026-12-19T00:00:00Z",
      },
    ],
  });
  vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
    items: [],
    allowed_kinds: ["ont", "router", "switch", "host", "client"],
  });
  vi.spyOn(trafficApi, "getSummary").mockResolvedValue({
    totalConnections: 0,
    totalUpload: 0,
    totalDownload: 0,
    totalDomains: 0,
    totalIPs: 0,
    totalProxies: 0,
    topDomains: [],
    topIPs: [],
    proxyStats: [],
    ruleStats: [],
    countryStats: [],
  });
  vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
  vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
    instance_id: "mihomo-1",
    instance_name: "home-gateway",
    manage_config: true,
    proxy_mode: "full",
    auto_apply_subscriptions: false,
    externally_modified: false,
    can_enable_full: true,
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
}

describe("App route guards with real AuthProvider", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    setStoredToken(null);
    window.localStorage.removeItem("ohmynet-traffic-instance");
    window.history.pushState({}, "", "/");
    stubSharedBackgroundApis();
  });

  afterEach(async () => {
    cleanup();
    setStoredToken(null);
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
    await i18n.changeLanguage("zh");
  });

  it("shows loading state on ProtectedRoute while auth status is pending and triggers zero protected API calls", async () => {
    vi.spyOn(authApi, "authStatus").mockReturnValue(new Promise(() => {}));
    const listAccountsSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({ items: [], export_enabled: false });

    window.history.pushState({}, "", "/settings/acme");
    const { container } = render(<App />);

    expect(container.querySelector(".animate-spin")).toBeTruthy();
    expect(window.location.pathname).toBe("/settings/acme");
    expect(listAccountsSpy).not.toHaveBeenCalled();
  });

  it("redirects ProtectedRoute to /setup when backend is uninitialized", async () => {
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: false });
    const listAccountsSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({ items: [], export_enabled: false });

    window.history.pushState({}, "", "/settings/acme");
    render(<App />);

    await waitFor(() => {
      expect(window.location.pathname).toBe("/setup");
    });
    expect(await screen.findByText(i18n.t("auth.setupTitle"))).toBeTruthy();
    expect(listAccountsSpy).not.toHaveBeenCalled();
  });

  it("redirects unauthenticated user on ProtectedRoute to /login and clears stale token on 401", async () => {
    setStoredToken("expired-token");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockRejectedValue(
      new APIError("unauthorized", 401),
    );
    const listAccountsSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({ items: [], export_enabled: false });

    window.history.pushState({}, "", "/settings/acme");
    render(<App />);

    await waitFor(() => {
      expect(window.location.pathname).toBe("/login");
    });
    expect(await screen.findByText(i18n.t("auth.loginTitle"))).toBeTruthy();
    expect(listAccountsSpy).not.toHaveBeenCalled();
  });

  it("blocks direct access to admin-only routes for authenticated viewer with zero admin API calls", async () => {
    setStoredToken("viewer-token");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u-viewer",
      email: "viewer@example.com",
      name: "Viewer",
      role: "viewer",
    });
    const listAccountsSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({ items: [], export_enabled: false });
    const listSubsSpy = vi
      .spyOn(proxySubApi, "listDeviceSubscriptions")
      .mockResolvedValue({
        items: [],
        proxy_mode: "full",
        has_deployed_artifact: false,
        deployed_groups: [],
        default_template: "",
        forbidden_template_keys: [],
      });

    window.history.pushState({}, "", "/settings/acme");
    render(<App />);

    expect(
      await screen.findByText(i18n.t("settings.forbidden.title")),
    ).toBeTruthy();
    expect(window.location.pathname).toBe("/settings/acme");
    expect(listAccountsSpy).not.toHaveBeenCalled();

    cleanup();
    window.history.pushState({}, "", "/proxy/subscriptions");
    render(<App />);

    expect(
      await screen.findByText(i18n.t("settings.forbidden.title")),
    ).toBeTruthy();
    expect(window.location.pathname).toBe("/proxy/subscriptions");
    expect(listSubsSpy).not.toHaveBeenCalled();
  });

  it("redirects authenticated admin from LoginRoute to / and allows direct access to /settings/acme", async () => {
    setStoredToken("admin-token");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u-admin",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    const listAccountsSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({
        items: [
          {
            id: "acc-1",
            ca: "letsencrypt",
            directory_url: "https://acme.example.com/dir",
            email: "ops@example.com",
            key: "sec-acme-1",
            registration_uri: "https://acme.example.com/acct/1",
            has_ca_bundle: false,
            created: "2026-12-19T00:00:00Z",
            updated: "2026-12-19T00:00:00Z",
          },
        ],
        export_enabled: false,
      });

    window.history.pushState({}, "", "/login");
    render(<App />);

    await waitFor(() => {
      expect(window.location.pathname).toBe("/");
    });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: i18n.t("overview.title"),
      }),
    ).toBeTruthy();

    cleanup();
    window.history.pushState({}, "", "/settings/acme");
    render(<App />);

    expect(await screen.findByText("ops@example.com")).toBeTruthy();
    expect(listAccountsSpy).toHaveBeenCalledTimes(1);
  });
});
