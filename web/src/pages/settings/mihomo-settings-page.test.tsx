import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { api } from "@/lib/api";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/traffic-api";
import { tunnelApi } from "@/lib/tunnel-api";
import { MihomoSettingsPage } from "./mihomo-settings-page";

describe("MihomoSettingsPage controller_url_needs_resave notice (M4b B1)", () => {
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
    vi.spyOn(api, "listSecrets").mockResolvedValue({
      items: [],
    });
    vi.spyOn(trafficApi, "getTrafficStatus").mockResolvedValue({
      instances: [],
      writer: {
        flush_count: 0,
        failed_flushes: 0,
        slow_flush_count: 0,
        last_duration_ms: 0,
        p95_duration_ms: 0,
        max_duration_ms: 0,
        last_lock_wait_ms: 0,
        p95_lock_wait_ms: 0,
        max_lock_wait_ms: 0,
      },
      geoip: {
        configured_mode: "local",
        effective_mode: "local",
        mmdb_dir: "",
        local_mmdb_ready: false,
        missing_mmdb_files: [],
        online_api_url: "",
        auto_download: false,
      },
      ws_clients: 0,
    });
    vi.spyOn(tunnelApi, "getManagedStatus").mockResolvedValue({
      total_instances: 1,
      managed_instances: 0,
      unmanaged_instances: 1,
      pending_instances: 0,
      has_any_pending_changes: false,
      instances: [],
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [
        {
          id: "inst-legacy",
          name: "legacy-nas",
          controller_url: "http://192.168.1.2:9090/configs?x=1",
          controller_url_needs_resave: true,
          secret: "",
          config_path: "",
          enabled: true,
          collect_traffic: false,
          created: "2026-12-11T08:00:00Z",
          updated: "2026-12-11T08:00:00Z",
        },
      ],
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("displays controller_url_needs_resave warning and blocks query/fragment on re-save", async () => {
    const updateSpy = vi.spyOn(trafficApi, "updateMihomoInstance");
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <MihomoSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText("legacy-nas");
    expect(screen.getByText("controller 地址需重新保存")).toBeInTheDocument();
    expect(
      screen.getByText(/当前保存的 controller 地址包含查询参数或片段/),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "立即重新保存" }));
    await screen.findByDisplayValue("http://192.168.1.2:9090/configs?x=1");

    // Submitting with query still present is rejected client-side
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByText("controller 地址不得包含查询参数（?）或片段（#）");
    expect(updateSpy).not.toHaveBeenCalled();
  });
});
