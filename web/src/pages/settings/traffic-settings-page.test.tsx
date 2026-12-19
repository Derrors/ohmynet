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
import { secretsApi } from "@/lib/api/secrets-api";
import { trafficApi } from "@/lib/api/traffic-api";
import * as authModule from "@/lib/auth";
import {
  clearFaviconMemoryCache,
  FAVICON_CONFIG_QUERY_KEY,
  fetchFaviconDataURL,
  useDomainFavicon,
  useFaviconConfig,
} from "@/lib/hooks/use-favicon";
import type {
  FaviconConfigView,
  TrafficSettingsResponse,
  TrafficStatusResponse,
} from "@/lib/api/traffic-types";
import TrafficSettingsPage from "./traffic-settings-page";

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
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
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

    // 2. 实际修改无关设置（累计保留天数 90 → 91）并保存，保持同一已启用 favicon_provider="faviconim" 且非 pending：
    //    断言 PUT 实际携带变更字段且 provider 未变，同时绝不作废在途图标请求。
    const cumulativeInput = document.getElementById(
      "retention-cumulative-days",
    ) as HTMLInputElement | null;
    expect(cumulativeInput).not.toBeNull();
    expect(cumulativeInput!.value).toBe("90");
    fireEvent.change(cumulativeInput!, { target: { value: "91" } });
    expect(cumulativeInput!.value).toBe("91");

    fireEvent.click(saveBtn);
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledTimes(1);
    });
    expect(updateSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        retention_cumulative_days: 91,
        favicon_provider: "faviconim",
      }),
    );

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
    // 再次读取同域名图标应直接命中内存缓存（零新增 HTTP 请求）。
    expect(
      await fetchFaviconDataURL("faviconim", "same-provider-save.example.com"),
    ).toMatch(/^data:image\/png;base64,/);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    clearFaviconMemoryCache();
  });

  it("publishes switched provider before epoch reload, clears old icon immediately while slow, and bypasses stale 24h browser HTTP cache", async () => {
    clearFaviconMemoryCache();
    let currentServer = makeSettingsResponse({
      favicon_provider: "faviconim",
      favicon_cache_clear_pending: false,
    });
    let holdConfigGet = false;
    const delayedConfigResolvers: Array<(cfg: FaviconConfigView) => void> = [];

    vi.spyOn(trafficApi, "getTrafficSettings").mockImplementation(async () => ({
      ...currentServer,
    }));
    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(() => {
      if (holdConfigGet) {
        return new Promise<FaviconConfigView>((resolve) => {
          delayedConfigResolvers.push(resolve);
        });
      }
      return Promise.resolve({
        enabled:
          !currentServer.favicon_cache_clear_pending &&
          currentServer.favicon_provider !== "off",
        provider: currentServer.favicon_cache_clear_pending
          ? "off"
          : currentServer.favicon_provider,
        cache_clear_pending: currentServer.favicon_cache_clear_pending,
      });
    });
    vi.spyOn(trafficApi, "updateTrafficSettings").mockImplementation(
      async (body) => {
        currentServer = makeSettingsResponse({
          ...currentServer,
          ...body,
          favicon_cache_clear_pending: false,
        });
        return { ...currentServer };
      },
    );
    vi.spyOn(toast, "success").mockImplementation(() => "");

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });

    // 模拟带 24h 私有 HTTP 缓存的浏览器 fetch：
    // 若 URL 已在浏览器缓存且未携带 cache: "reload"，则直接返回旧服务商的陈旧字节而不访问后端。
    const browserHttpCache = new Map<string, string>();
    let putCompleted = false;
    const postPutProvidersAtFetch: string[] = [];
    const postPutCacheModes: Array<RequestCache | undefined> = [];
    let holdGoogleBackendResponse = false;
    let resolveGoogleBackend!: (res: Response) => void;

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const cacheMode = init?.cache;
        const activeCfg = qc.getQueryData<FaviconConfigView>(
          FAVICON_CONFIG_QUERY_KEY,
        );
        if (putCompleted) {
          postPutProvidersAtFetch.push(activeCfg?.provider ?? "missing");
          postPutCacheModes.push(cacheMode);
        }

        if (cacheMode !== "reload" && browserHttpCache.has(url)) {
          const stalePayload = browserHttpCache.get(url)!;
          return new Response(stalePayload, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "Cache-Control": "private, max-age=86400",
            },
          });
        }

        const backendPayload =
          currentServer.favicon_provider === "google"
            ? "google-fresh-png"
            : "faviconim-old-png";

        if (holdGoogleBackendResponse && currentServer.favicon_provider === "google") {
          return new Promise<Response>((resolve) => {
            resolveGoogleBackend = (res) => {
              browserHttpCache.set(url, backendPayload);
              resolve(res);
            };
          });
        }

        browserHttpCache.set(url, backendPayload);
        return new Response(backendPayload, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    function MountedFaviconProbe() {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon("switch-probe.example.com");
      return (
        <div>
          <span data-testid="probe-provider">{cfg.provider}</span>
          <span data-testid="probe-icon-url">{dataUrl ?? "none"}</span>
        </div>
      );
    }

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <MountedFaviconProbe />
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const oldDataUrl = `data:image/png;base64,${btoa("faviconim-old-png")}`;
    const newDataUrl = `data:image/png;base64,${btoa("google-fresh-png")}`;

    // 1. 初始在 faviconim 下加载完成，旧字节同时进入 JS 缓存与模拟浏览器 24h HTTP 缓存。
    await waitFor(() => {
      expect(screen.getByTestId("probe-icon-url").textContent).toBe(oldDataUrl);
    });
    expect(screen.getByTestId("probe-provider").textContent).toBe("faviconim");
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // 2. 挂起后续配置 GET 与新服务商后端图标响应，模拟“PUT 成功但配置 GET 延迟 + 新图慢响应”窗口。
    holdConfigGet = true;
    holdGoogleBackendResponse = true;

    // 3. 在真实设置页点选 Google、确认隐私提示并保存。
    const googleRadio = document.getElementById("favicon-google");
    expect(googleRadio).not.toBeNull();
    fireEvent.click(googleRadio!);
    const confirmBtn = await screen.findByRole("button", {
      name: /了解风险并开启/,
    });
    fireEvent.click(confirmBtn);

    const saveBtn = await screen.findByRole("button", { name: /保存设置/ });
    putCompleted = true;
    fireEvent.click(saveBtn);

    // 4. 在新配置 GET 尚未返回、Google 图标响应尚未返回前：
    //    - 共享配置已发布为 google（零旧 provider "faviconim" 归属请求）；
    //    - 页面立即清掉旧 faviconim 图标回退占位（"none"），不得在慢响应期间继续显示旧图；
    //    - 重拉请求携带 cache: "reload" 绕过浏览器 24h 陈旧缓存命中后端。
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
    expect(
      postPutProvidersAtFetch.filter((p) => p === "faviconim"),
    ).toEqual([]);
    expect(postPutProvidersAtFetch).toEqual(["google"]);
    expect(postPutCacheModes).toEqual(["reload"]);
    expect(screen.getByTestId("probe-provider").textContent).toBe("google");
    expect(screen.getByTestId("probe-icon-url").textContent).toBe("none");

    // 5. 放行 Google 后端慢响应：展示新服务商图标（绝非旧缓存字节）。
    resolveGoogleBackend(
      new Response("google-fresh-png", {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": "private, max-age=86400",
        },
      }),
    );
    await waitFor(() => {
      expect(screen.getByTestId("probe-icon-url").textContent).toBe(newDataUrl);
    });

    // 6. 放行延迟的配置 GET（返回一致的 google）：不得触发多余重拉。
    for (const resolve of delayedConfigResolvers) {
      resolve({
        enabled: true,
        provider: "google",
        cache_clear_pending: false,
      });
    }
    await new Promise((r) => setTimeout(r, 20));
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("probe-icon-url").textContent).toBe(newDataUrl);
    clearFaviconMemoryCache();
  });

  it("emits zero icon requests on disable or pending-save during delayed config GET and never spoofs enabled while pending", async () => {
    clearFaviconMemoryCache();
    let currentServer = makeSettingsResponse({
      favicon_provider: "faviconim",
      favicon_cache_clear_pending: false,
    });
    let holdConfigGet = false;
    const delayedConfigResolvers: Array<(cfg: FaviconConfigView) => void> = [];
    let nextSaveResponse: TrafficSettingsResponse | null = null;

    vi.spyOn(trafficApi, "getTrafficSettings").mockImplementation(async () => ({
      ...currentServer,
    }));
    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(() => {
      if (holdConfigGet) {
        return new Promise<FaviconConfigView>((resolve) => {
          delayedConfigResolvers.push(resolve);
        });
      }
      return Promise.resolve({
        enabled:
          !currentServer.favicon_cache_clear_pending &&
          currentServer.favicon_provider !== "off",
        provider: currentServer.favicon_cache_clear_pending
          ? "off"
          : currentServer.favicon_provider,
        cache_clear_pending: currentServer.favicon_cache_clear_pending,
      });
    });
    vi.spyOn(trafficApi, "updateTrafficSettings").mockImplementation(
      async (body) => {
        if (nextSaveResponse) {
          currentServer = nextSaveResponse;
          nextSaveResponse = null;
          return { ...currentServer };
        }
        currentServer = makeSettingsResponse({
          ...currentServer,
          ...body,
          favicon_cache_clear_pending: false,
        });
        return { ...currentServer };
      },
    );
    vi.spyOn(toast, "success").mockImplementation(() => "");
    vi.spyOn(toast, "warning").mockImplementation(() => "");

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(new Blob(["initial-png"], { type: "image/png" }), {
        status: 200,
        headers: { "Content-Type": "image/png" },
      });
    });

    function MountedFaviconProbe() {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon("disable-or-pending.example.com");
      return (
        <div>
          <span data-testid="probe-enabled">{String(cfg.enabled)}</span>
          <span data-testid="probe-provider">{cfg.provider}</span>
          <span data-testid="probe-pending">
            {String(Boolean(cfg.cache_clear_pending))}
          </span>
          <span data-testid="probe-icon-url">{dataUrl ?? "none"}</span>
        </div>
      );
    }

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <MountedFaviconProbe />
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("probe-icon-url").textContent).toMatch(
        /^data:image\/png;base64,/,
      );
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // 场景 A：关闭（off）且配置 GET 延迟——立即隐藏旧图且零额外 /api/traffic/favicon 请求（不发过期的 403 请求）。
    holdConfigGet = true;
    const offRadio = document.getElementById("favicon-off");
    expect(offRadio).not.toBeNull();
    fireEvent.click(offRadio!);
    const saveBtn = await screen.findByRole("button", { name: /保存设置/ });
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(screen.getByTestId("probe-provider").textContent).toBe("off");
      expect(screen.getByTestId("probe-enabled").textContent).toBe("false");
      expect(screen.getByTestId("probe-icon-url").textContent).toBe("none");
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // 场景 B：PUT 返回启用值 google 但同时 favicon_cache_clear_pending=true（暂挂态）：
    // 绝不得用保存的启用值冒充生效值，必须发布 enabled=false/provider=off/pending=true 且保持零图标请求。
    nextSaveResponse = makeSettingsResponse({
      favicon_provider: "google",
      favicon_cache_clear_pending: true,
    });
    const googleRadio = document.getElementById("favicon-google");
    fireEvent.click(googleRadio!);
    const confirmBtn = await screen.findByRole("button", {
      name: /了解风险并开启/,
    });
    fireEvent.click(confirmBtn);
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(screen.getByTestId("probe-pending").textContent).toBe("true");
    });
    expect(screen.getByTestId("probe-enabled").textContent).toBe("false");
    expect(screen.getByTestId("probe-provider").textContent).toBe("off");
    expect(screen.getByTestId("probe-icon-url").textContent).toBe("none");
    await new Promise((r) => setTimeout(r, 20));
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    for (const resolve of delayedConfigResolvers) {
      resolve({
        enabled: false,
        provider: "off",
        cache_clear_pending: true,
      });
    }
    clearFaviconMemoryCache();
  });
});
