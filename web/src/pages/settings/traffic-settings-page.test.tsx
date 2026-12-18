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
import { api } from "@/lib/api";
import { trafficApi } from "@/lib/traffic-api";
import * as authModule from "@/lib/auth";
import {
  clearFaviconMemoryCache,
  getFaviconCacheStats,
  useDomainFavicon,
} from "@/lib/use-favicon";
import type {
  TrafficSettingsResponse,
  TrafficStatusResponse,
} from "@/lib/traffic-types";
import { TrafficSettingsPage } from "./traffic-settings-page";

function makeSettingsResponse(
  overrides: Partial<TrafficSettingsResponse> = {},
): TrafficSettingsResponse {
  return {
    retention_minute_days: 7,
    retention_hourly_days: 30,
    retention_cumulative_days: 90,
    auto_cleanup: true,
    geoip_mode: "local",
    geoip_mmdb_dir: "/data/geoip",
    geoip_online_api_url: "",
    geoip_auto_download: false,
    geoip_download_source: "maxmind",
    geoip_maxmind_account_id: "",
    geoip_maxmind_license_secret: "",
    geoip_custom_city_url: "",
    geoip_custom_asn_url: "",
    geoip_custom_country_url: "",
    favicon_provider: "off",
    favicon_cache_clear_pending: false,
    geoip_status: {
      configured_mode: "local",
      effective_mode: "local",
      mmdb_dir: "/data/geoip",
      local_mmdb_ready: true,
      missing_mmdb_files: [],
      online_api_url: "",
      auto_download: false,
    },
    ...overrides,
  };
}

const EMPTY_STATUS: TrafficStatusResponse = {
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
    mmdb_dir: "/data/geoip",
    local_mmdb_ready: true,
    missing_mmdb_files: [],
    online_api_url: "",
    auto_download: false,
  },
  ws_clients: 0,
};

function mockAdminAuth() {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: "u-admin",
      email: "admin@example.com",
      name: "admin",
      role: "admin",
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderTrafficSettingsPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return {
    qc,
    ...render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/settings/traffic"]}>
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    ),
  };
}

describe("TrafficSettingsPage favicon cache clear pending feedback", () => {
  beforeEach(() => {
    mockAdminAuth();
    vi.spyOn(trafficApi, "getTrafficStatus").mockResolvedValue(EMPTY_STATUS);
    vi.spyOn(api, "listSecrets").mockResolvedValue({ items: [] });
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("shows localized pending alert on save and subsequent GET, then clears once recovery completes", async () => {
    await i18n.changeLanguage("zh");

    let currentServer = makeSettingsResponse({
      favicon_provider: "faviconim",
      favicon_cache_clear_pending: false,
    });
    const getSpy = vi
      .spyOn(trafficApi, "getTrafficSettings")
      .mockImplementation(async () => ({ ...currentServer }));
    const updateSpy = vi
      .spyOn(trafficApi, "updateTrafficSettings")
      .mockImplementation(async (body) => {
        currentServer = makeSettingsResponse({
          ...currentServer,
          ...body,
          favicon_provider: "off",
          favicon_cache_clear_pending: true,
        });
        return { ...currentServer };
      });
    const warnToast = vi.spyOn(toast, "warning").mockImplementation(() => "");
    const successToast = vi
      .spyOn(toast, "success")
      .mockImplementation(() => "");

    const { qc } = renderTrafficSettingsPage();

    const saveBtn = await screen.findByRole("button", { name: /保存设置/ });
    expect(getSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("favicon-clear-pending-alert")).toBeNull();

    // 选择关闭并保存：服务端返回 favicon_cache_clear_pending=true，应弹出告警 toast 而非普通成功提示，并展示待清理告警。
    fireEvent.click(screen.getByText(/关闭（默认/));
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledTimes(1);
    });
    await waitFor(() => {
      expect(
        screen.getByTestId("favicon-clear-pending-alert"),
      ).toHaveTextContent("网站图标缓存清理待完成");
    });
    expect(warnToast).toHaveBeenCalledTimes(1);
    expect(successToast).not.toHaveBeenCalled();

    // 切换英文后同一待清理状态应展示英文文案。
    await i18n.changeLanguage("en");
    await waitFor(() => {
      expect(
        screen.getByTestId("favicon-clear-pending-alert"),
      ).toHaveTextContent("Favicon Cache Clear Pending");
    });

    // 后台恢复完成，后续 GET 返回 favicon_cache_clear_pending=false，页面应自动退警。
    currentServer = makeSettingsResponse({
      favicon_provider: "off",
      favicon_cache_clear_pending: false,
    });
    await qc.invalidateQueries({ queryKey: ["traffic", "settings"] });

    await waitFor(() => {
      expect(screen.queryByTestId("favicon-clear-pending-alert")).toBeNull();
    });
  });

  it("displays pending alert immediately when initial GET already reports favicon_cache_clear_pending=true", async () => {
    await i18n.changeLanguage("en");

    let pending = true;
    vi.spyOn(trafficApi, "getTrafficSettings").mockImplementation(async () =>
      makeSettingsResponse({
        favicon_provider: "faviconim",
        favicon_cache_clear_pending: pending,
      }),
    );

    const { qc } = renderTrafficSettingsPage();

    await waitFor(() => {
      const alert = screen.getByTestId("favicon-clear-pending-alert");
      expect(alert).toHaveAttribute("role", "alert");
      expect(alert).toHaveTextContent("Favicon Cache Clear Pending");
    });

    // 确认后台恢复完成且后续 GET 返回 pending=false 时自动退警并保留已提交的 faviconim 配置。
    pending = false;
    await qc.invalidateQueries({ queryKey: ["traffic", "settings"] });

    await waitFor(() => {
      expect(screen.queryByTestId("favicon-clear-pending-alert")).toBeNull();
    });
  });

  it("does not invalidate in-flight same-provider favicon requests when saving unrelated traffic settings", async () => {
    clearFaviconMemoryCache();
    await i18n.changeLanguage("zh");

    let currentServer = makeSettingsResponse({
      favicon_provider: "faviconim",
      favicon_cache_clear_pending: false,
      retention_minute_days: 7,
    });
    vi.spyOn(trafficApi, "getTrafficSettings").mockImplementation(async () => ({
      ...currentServer,
    }));
    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(async () => ({
      enabled: currentServer.favicon_provider !== "off",
      provider: currentServer.favicon_provider,
      cache_clear_pending: currentServer.favicon_cache_clear_pending,
    }));
    const updateSpy = vi
      .spyOn(trafficApi, "updateTrafficSettings")
      .mockImplementation(async (body) => {
        currentServer = makeSettingsResponse({
          ...currentServer,
          ...body,
          favicon_provider: "faviconim",
          favicon_cache_clear_pending: false,
        });
        return { ...currentServer };
      });
    vi.spyOn(toast, "success").mockImplementation(() => "");

    let resolveIcon!: (res: Response) => void;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          resolveIcon = resolve;
        }),
    );

    function MountedIconProbe() {
      const { dataUrl } = useDomainFavicon("same-provider-save.example.com");
      return <span data-testid="mounted-icon-url">{dataUrl ?? "none"}</span>;
    }

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <MountedIconProbe />
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // 1. 等待同 provider（faviconim）在途图标请求发出并挂起。
    const saveBtn = await screen.findByRole("button", { name: /保存设置/ });
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    // 2. 仅保存无关设置（保持同一已启用 favicon_provider="faviconim" 且非 pending）：绝不得作废在途图标请求。
    fireEvent.click(saveBtn);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledTimes(1);
    });

    // 3. 放行原在途响应：应成功缓存并渲染，且全程仅发起 1 次图标请求（不留占位图、不无谓重拉）。
    resolveIcon(
      new Response(new Blob(["same-provider-png"], { type: "image/png" }), {
        status: 200,
        headers: { "Content-Type": "image/png" },
      }),
    );

    await waitFor(() => {
      expect(screen.getByTestId("mounted-icon-url").textContent).toMatch(
        /^data:image\/png;base64,/,
      );
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(getFaviconCacheStats().entries).toBe(1);
    clearFaviconMemoryCache();
  });
});
