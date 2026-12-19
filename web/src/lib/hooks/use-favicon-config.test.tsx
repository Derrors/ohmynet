import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { trafficApi } from "../api/traffic-api";
import type { FaviconConfigView } from "../api/traffic-types";
import {
  clearFaviconMemoryCache,
  FAVICON_CONFIG_QUERY_KEY,
  fetchFaviconDataURL,
  syncFaviconConfigFromSettings,
  useDomainFavicon,
  useFaviconConfig,
} from "./use-favicon";
import type { TrafficSettingsResponse } from "../api/traffic-types";

const FAVICON_FAILURE_TTL_MS = 60_000;

function ReadonlyViewerFaviconProbe({ domain }: { domain: string }) {
  const cfg = useFaviconConfig(true);
  const { dataUrl, enabled } = useDomainFavicon(domain);
  return (
    <div>
      <span data-testid="cfg-enabled">{String(cfg.enabled)}</span>
      <span data-testid="cfg-provider">{cfg.provider}</span>
      <span data-testid="cfg-pending">{String(Boolean(cfg.cache_clear_pending))}</span>
      <span data-testid="domain-enabled">{String(enabled)}</span>
      <span data-testid="domain-url">{dataUrl ?? "none"}</span>
    </div>
  );
}

function renderViewerProbe(domain = "viewer.example.com") {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
    },
  });
  const result = render(
    <QueryClientProvider client={qc}>
      <ReadonlyViewerFaviconProbe domain={domain} />
    </QueryClientProvider>,
  );
  return { ...result, qc };
}

describe("useFaviconConfig automatic revalidation while cache_clear_pending is true", () => {
  beforeEach(() => {
    clearFaviconMemoryCache();
    vi.useFakeTimers();
  });

  afterEach(() => {
    clearFaviconMemoryCache();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("revalidates automatically for a readonly viewer without opening settings, resumes icon fetch, then stops polling", async () => {
    let serverConfig: FaviconConfigView = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    const configSpy = vi
      .spyOn(trafficApi, "getFaviconConfig")
      .mockImplementation(async () => ({ ...serverConfig }));

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => {
        const blob = new Blob(["png-ok"], { type: "image/png" });
        return new Response(blob, {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      });

    renderViewerProbe("viewer-recover.example.com");

    // 初始加载返回 cache_clear_pending=true：暂不发 /api/traffic/favicon 请求。
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(configSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("cfg-enabled")).toHaveTextContent("false");
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("true");
    expect(fetchSpy).not.toHaveBeenCalled();

    // 仍在待恢复期间：到达 5s 轮询间隔应自动重新请求配置，依然不触发图标代理请求。
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy).not.toHaveBeenCalled();

    // 后端恢复完成，返回已启用 provider 且 pending=false：下一次自动重新验证后启用图标拉取并停止轮询。
    serverConfig = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(3);
    expect(screen.getByTestId("cfg-enabled")).toHaveTextContent("true");
    expect(screen.getByTestId("cfg-provider")).toHaveTextContent("faviconim");
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("false");
    expect(screen.getByTestId("domain-enabled")).toHaveTextContent("true");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(String(fetchSpy.mock.calls[0]?.[0] ?? "")).toContain(
      "/api/traffic/favicon?domain=viewer-recover.example.com",
    );

    // 收敛为 pending=false 后彻底停止轮询：再推进 30s 不得新增配置查询。
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(3);
  });

  it("stops polling with zero favicon fetches once pending clear settles to off", async () => {
    let serverConfig: FaviconConfigView = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    const configSpy = vi
      .spyOn(trafficApi, "getFaviconConfig")
      .mockImplementation(async () => ({ ...serverConfig }));
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    renderViewerProbe("viewer-off.example.com");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(configSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("true");

    // 后台清空收敛为正式 off（pending=false）：下一次轮询感知后立刻停止轮询且全程零图标抓取。
    serverConfig = {
      enabled: false,
      provider: "off",
      cache_clear_pending: false,
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("cfg-enabled")).toHaveTextContent("false");
    expect(screen.getByTestId("cfg-provider")).toHaveTextContent("off");
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("false");
    expect(fetchSpy).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(configSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("clears pause-period 403 negative cache after observing pending and recovering to the same provider", async () => {
    let serverConfig: FaviconConfigView = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    const configSpy = vi
      .spyOn(trafficApi, "getFaviconConfig")
      .mockImplementation(async () => ({ ...serverConfig }));

    let faviconMode: "pause403" | "ok" = "pause403";
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => {
        if (faviconMode === "pause403") {
          return new Response(JSON.stringify({ error: "favicon disabled" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
        }
        const blob = new Blob(["png-recovered"], { type: "image/png" });
        return new Response(blob, {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      });

    const { qc } = renderViewerProbe("paused-403.example.com");

    // 1. viewer 持有旧已启用配置（faviconim），期间后端进入启动暂停，图标 GET 返回 403 并进入 60s 负缓存。
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("domain-url")).toHaveTextContent("none");

    // 2. 共享只读配置实际观测到 cache_clear_pending=true：停止发图标请求并开启 5s 轮询。
    serverConfig = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["traffic", "favicon-config"] });
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("true");
    expect(screen.getByTestId("cfg-enabled")).toHaveTextContent("false");
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // 3. 5s 后后端恢复回同一 provider（faviconim，pending=false）：必须清除暂停期 403 负缓存并重新抓取，而非永久留空。
    faviconMode = "ok";
    serverConfig = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(3);
    expect(screen.getByTestId("cfg-enabled")).toHaveTextContent("true");
    expect(screen.getByTestId("cfg-provider")).toHaveTextContent("faviconim");
    expect(screen.getByTestId("cfg-pending")).toHaveTextContent("false");
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    // 收敛后彻底停止轮询（推进 30s 零新增配置请求）。
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(configSpy).toHaveBeenCalledTimes(3);

    // 恢复后的正常 404 依然保持 60s 负缓存边界（重复请求不重复打后端）。
    fetchSpy.mockResolvedValueOnce(new Response("not found", { status: 404 }));
    expect(
      await fetchFaviconDataURL("faviconim", "normal-missing.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(3);
    expect(
      await fetchFaviconDataURL("faviconim", "normal-missing.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("never reuses stale epoch after clearFaviconMemoryCache so in-flight 403 or 200 cannot repopulate caches", async () => {
    vi.useRealTimers();
    let resolve403!: (res: Response) => void;
    let resolve200!: (res: Response) => void;
    const pending403 = new Promise<Response>((r) => {
      resolve403 = r;
    });
    const pending200 = new Promise<Response>((r) => {
      resolve200 = r;
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("inflight-403.example.com")) {
        return pending403;
      }
      return pending200;
    });

    const p403 = fetchFaviconDataURL("faviconim", "inflight-403.example.com");
    const p200 = fetchFaviconDataURL("faviconim", "inflight-200.example.com");

    // 模拟设置保存清空内存缓存：绝不得把代次重置回旧在途请求的同代号。
    clearFaviconMemoryCache();

    resolve403(
      new Response(JSON.stringify({ error: "favicon disabled" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }),
    );
    resolve200(
      new Response(new Blob(["stale-png"], { type: "image/png" }), {
        status: 200,
        headers: { "Content-Type": "image/png" },
      }),
    );

    expect(await p403).toBeNull();
    expect(await p200).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    // 验证旧代 403 与 200 均未污染新代正/负缓存：立即重拉两域名都会发起新 HTTP 请求并返回新图。
    const freshBytes = "fresh-epoch-png";
    const expectedFresh = `data:image/png;base64,${btoa(freshBytes)}`;
    fetchSpy.mockImplementation(
      async () =>
        new Response(freshBytes, {
          status: 200,
          headers: { "Content-Type": "image/png" },
        }),
    );
    expect(
      await fetchFaviconDataURL("faviconim", "inflight-403.example.com"),
    ).toBe(expectedFresh);
    expect(
      await fetchFaviconDataURL("faviconim", "inflight-200.example.com"),
    ).toBe(expectedFresh);
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it("preserves pre-existing normal 404 negative cache across pending->resume while clearing pause 403", async () => {
    let serverConfig: FaviconConfigView = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(async () => ({
      ...serverConfig,
    }));

    let pausedMode = true;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("pre-pause-404.example.com")) {
          return new Response("not found", { status: 404 });
        }
        if (pausedMode) {
          return new Response(JSON.stringify({ error: "favicon disabled" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(new Blob(["png-ok"], { type: "image/png" }), {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      });

    // 1. 暂停观测之前已有一条正常 404 负缓存（必须保留至完整 60s TTL）。
    expect(
      await fetchFaviconDataURL("faviconim", "pre-pause-404.example.com"),
    ).toBeNull();
    const callsAfterPre404 = fetchSpy.mock.calls.length;
    expect(
      await fetchFaviconDataURL("faviconim", "pre-pause-404.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404);

    // 2. viewer 持有旧已启用配置时，另一域名在暂停期收到 403 负缓存。
    const { qc } = renderViewerProbe("paused-retry.example.com");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 1);
    expect(
      await fetchFaviconDataURL("faviconim", "paused-retry.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 1);

    // 3. 共享配置观测到 pending=true 后 5s 恢复回同一 provider（faviconim）。
    serverConfig = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["traffic", "favicon-config"] });
      await vi.advanceTimersByTimeAsync(1);
    });

    pausedMode = false;
    serverConfig = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });

    // 暂停期 403 必须被清除并重新抓取（+1 次），而恢复前已存在的正常 404 必须仍在负缓存中且不得重复请求后端。
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 2);
    expect(
      await fetchFaviconDataURL("faviconim", "pre-pause-404.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 2);

    // 超过 60s TTL 后正常 404 才允许重新尝试。
    vi.advanceTimersByTime(FAVICON_FAILURE_TTL_MS + 1_000);
    expect(
      await fetchFaviconDataURL("faviconim", "pre-pause-404.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 3);
  });

  it("clears pause-period transient transport errors after observing pending->resume while keeping pre-pause 404", async () => {
    let serverConfig: FaviconConfigView = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(async () => ({
      ...serverConfig,
    }));

    let transientFault = true;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("pre-404-transient.example.com")) {
          return new Response("not found", { status: 404 });
        }
        if (transientFault) {
          throw new TypeError("Failed to fetch");
        }
        return new Response(new Blob(["png-recovered"], { type: "image/png" }), {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      });

    // 1. 暂停之前已存在正常 404 负缓存。
    expect(
      await fetchFaviconDataURL("faviconim", "pre-404-transient.example.com"),
    ).toBeNull();
    const baseCalls = fetchSpy.mock.calls.length;
    expect(
      await fetchFaviconDataURL("faviconim", "pre-404-transient.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls);

    // 2. 暂停期 viewer 发出的图标 GET 抛出临时传输异常 TypeError。
    const { qc } = renderViewerProbe("paused-neterr.example.com");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 1);
    expect(
      await fetchFaviconDataURL("faviconim", "paused-neterr.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 1);

    // 3. 共享只读配置实际观测到 cache_clear_pending=true，5s 后恢复至同一 provider。
    serverConfig = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["traffic", "favicon-config"] });
      await vi.advanceTimersByTimeAsync(1);
    });

    transientFault = false;
    serverConfig = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });

    // 暂停期临时传输失败必须被清除并重新抓取（+1 次），同时恢复前的正常 404 仍留在负缓存中。
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 2);
    expect(
      await fetchFaviconDataURL("faviconim", "pre-404-transient.example.com"),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 2);
  });

  it("refetches cleanly for a mounted same-provider consumer when an explicit clear invalidates its in-flight fetch", async () => {
    vi.useRealTimers();
    vi.spyOn(trafficApi, "getFaviconConfig").mockResolvedValue({
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const resolvers: Array<(res: Response) => void> = [];
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          resolvers.push(resolve);
        }),
    );

    renderViewerProbe("mounted-clear-refetch.example.com");

    // 1. 等待第 1 次在途请求发出并挂起。
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    // 2. 在途期间发生显式缓存清空（推进 epoch）：已挂载同 provider 消费者应发起一次有界新代重拉。
    act(() => {
      clearFaviconMemoryCache();
    });

    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });

    // 3. 放行旧代 403（绝不得写入新代负缓存），再放行新代 200（应渲染出 data: URI）。
    resolvers[0](
      new Response(JSON.stringify({ error: "favicon disabled" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }),
    );
    await new Promise((r) => setTimeout(r, 10));

    resolvers[1](
      new Response(new Blob(["fresh-png"], { type: "image/png" }), {
        status: 200,
        headers: { "Content-Type": "image/png" },
      }),
    );

    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toMatch(
        /^data:image\/png;base64,/,
      );
    });
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    // 验证新代 200 已写入正缓存且旧代 403 未写负缓存：再次读取直接命中缓存且零新增请求。
    expect(
      await fetchFaviconDataURL(
        "faviconim",
        "mounted-clear-refetch.example.com",
      ),
    ).toMatch(/^data:image\/png;base64,/);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("clears displayed old icon immediately on epoch change while refetch is pending and uses reload only once per invalidated domain", async () => {
    vi.useRealTimers();
    vi.spyOn(trafficApi, "getFaviconConfig").mockResolvedValue({
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const seenCacheModes: Array<RequestCache | undefined> = [];
    const resolvers: Array<(res: Response) => void> = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation((_input, init) => {
        seenCacheModes.push(init?.cache);
        return new Promise<Response>((resolve) => {
          resolvers.push(resolve);
        });
      });

    renderViewerProbe("epoch-clear-state.example.com");

    // 1. 首次加载并显示第一代图片。
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });
    const firstUrl = `data:image/png;base64,${btoa("gen1-png")}`;
    const secondUrl = `data:image/png;base64,${btoa("gen2-png")}`;
    resolvers[0](
      new Response("gen1-png", {
        status: 200,
        headers: { "Content-Type": "image/png" },
      }),
    );
    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toBe(firstUrl);
    });

    // 2. 清空缓存推进 epoch，且新请求保持挂起：页面必须立即清空旧图（"none"），不得在慢响应期间残留旧图，且本次重拉携带 cache: "reload"。
    act(() => {
      clearFaviconMemoryCache();
    });
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
    expect(screen.getByTestId("domain-url").textContent).toBe("none");
    expect(seenCacheModes[1]).toBe("reload");

    // 3. 放行新代响应后显示新图。
    resolvers[1](
      new Response("gen2-png", {
        status: 200,
        headers: { "Content-Type": "image/png" },
      }),
    );
    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toBe(secondUrl);
    });

    // 4. 同一代次同一服务商下若 JS LRU 命中则零 fetch；若同代内该域名已被 reload 刷新过，后续未跨代请求恢复默认浏览器缓存策略（不重复强制 reload）。
    expect(
      await fetchFaviconDataURL("faviconim", "epoch-clear-state.example.com"),
    ).toBe(secondUrl);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("never lets real trafficApi.getFaviconConfig URL dedup inherit a pre-publish GET on off or provider switch", async () => {
    vi.useRealTimers();

    const makeSettings = (
      provider: "off" | "faviconim" | "google",
    ): TrafficSettingsResponse => ({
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
      favicon_provider: provider,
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
    });

    for (const target of ["off", "google"] as const) {
      clearFaviconMemoryCache();
      const configResolvers: Array<(res: Response) => void> = [];
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation((input) => {
          const url = String(input);
          if (url.includes("/api/traffic/favicon/config")) {
            return new Promise<Response>((resolve) => {
              configResolvers.push(resolve);
            });
          }
          return Promise.resolve(
            new Response("icon-bytes", {
              status: 200,
              headers: { "Content-Type": "image/png" },
            }),
          );
        });

      const { qc, unmount } = renderViewerProbe(`real-dedup-${target}.example.com`);

      // 1. 真实 trafficApi.getFaviconConfig 发出第 1 次旧配置 GET 并保持挂起（未走任何 getFaviconConfig 手工 mock）。
      await vi.waitFor(() => {
        expect(configResolvers.length).toBe(1);
      });

      // 2. 在旧 HTTP GET 尚未返回前，同步发布新配置（off 或 google）并触发真实 QueryClient invalidation。
      act(() => {
        syncFaviconConfigFromSettings(
          qc,
          makeSettings("faviconim"),
          makeSettings(target),
        );
      });
      const invalidatePromise = qc.invalidateQueries({
        queryKey: FAVICON_CONFIG_QUERY_KEY,
      });

      // 3. 重新验证必须发起独立的新 HTTP 请求（configResolvers.length === 2），绝不得复用旧 GET 的 URL 去重 promise。
      await vi.waitFor(() => {
        expect(configResolvers.length).toBe(2);
      });

      // 4. 先放行保存前启动的旧 GET（携带陈旧 faviconim）：绝不得覆写已发布的 off/google 配置。
      configResolvers[0](
        new Response(
          JSON.stringify({
            enabled: true,
            provider: "faviconim",
            cache_clear_pending: false,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await new Promise((r) => setTimeout(r, 15));
      expect(
        qc.getQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY),
      ).toEqual({
        enabled: target !== "off",
        provider: target,
        cache_clear_pending: false,
      });

      // 5. 再放行合法的新 GET（返回服务端最新状态）：重新验证正常完成且缓存保持正确生效配置。
      configResolvers[1](
        new Response(
          JSON.stringify({
            enabled: target !== "off",
            provider: target,
            cache_clear_pending: false,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await invalidatePromise;
      expect(
        qc.getQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY),
      ).toEqual({
        enabled: target !== "off",
        provider: target,
        cache_clear_pending: false,
      });

      unmount();
      fetchSpy.mockRestore();
    }
  });

  it("isolates browser HTTP cache by provider for fresh mounts and clears positive JS cache across observed pending->same-provider recovery while preserving normal 404 TTL", async () => {
    vi.useRealTimers();

    // 模拟浏览器 24h 私有 HTTP 缓存（按完整 URL 分区；无 cache: "reload" 时直接命中陈旧字节）。
    const browserHttpCache = new Map<string, string>();
    let backendVersion = "faviconim-v1";
    let serverConfig: FaviconConfigView = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };

    vi.spyOn(trafficApi, "getFaviconConfig").mockImplementation(async () => ({
      ...serverConfig,
    }));

    const seenIconUrls: string[] = [];
    const seenCacheModes: Array<RequestCache | undefined> = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (url.includes("stable-404.example.com")) {
          return new Response("not found", { status: 404 });
        }
        seenIconUrls.push(url);
        seenCacheModes.push(init?.cache);
        if (init?.cache !== "reload" && browserHttpCache.has(url)) {
          return new Response(browserHttpCache.get(url)!, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "Cache-Control": "private, max-age=86400",
            },
          });
        }
        browserHttpCache.set(url, backendVersion);
        return new Response(backendVersion, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    const v1DataUrl = `data:image/png;base64,${btoa("faviconim-v1")}`;
    const v2DataUrl = `data:image/png;base64,${btoa("faviconim-v2-post-clear")}`;
    const googleDataUrl = `data:image/png;base64,${btoa("google-fresh")}`;

    // 1. 预先写入一条正常 404 负缓存，并挂载 viewer 预热同一服务商正内存缓存与浏览器 24h HTTP 缓存。
    expect(
      await fetchFaviconDataURL("faviconim", "stable-404.example.com"),
    ).toBeNull();
    const { qc, unmount } = renderViewerProbe("pending-same-provider.example.com");
    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toBe(v1DataUrl);
    });
    expect(seenIconUrls.length).toBe(1);

    // 2. viewer 观测到 cache_clear_pending=true（期间管理员完成 off 物理清空并重新启用同一服务商 faviconim）。
    serverConfig = {
      enabled: false,
      provider: "off",
      cache_clear_pending: true,
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: FAVICON_CONFIG_QUERY_KEY });
    });
    await vi.waitFor(() => {
      expect(screen.getByTestId("cfg-pending").textContent).toBe("true");
      expect(screen.getByTestId("domain-url").textContent).toBe("none");
    });

    // 3. 恢复为同一 provider "faviconim" 且后端已有新字节：不得被旧正内存缓存短路，必须重新拉取并绕过 24h 旧 HTTP 缓存。
    backendVersion = "faviconim-v2-post-clear";
    serverConfig = {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    };
    await act(async () => {
      await qc.invalidateQueries({ queryKey: FAVICON_CONFIG_QUERY_KEY });
    });
    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toBe(v2DataUrl);
    });
    expect(seenIconUrls.length).toBe(2);
    expect(seenCacheModes[1]).toBe("reload");

    // 恢复前已存在的正常 404 负缓存必须仍保留（调用不新增 fetch）。
    const callsBefore404 = fetchSpy.mock.calls.length;
    expect(
      await fetchFaviconDataURL("faviconim", "stable-404.example.com"),
    ).toBeNull();
    expect(fetchSpy.mock.calls.length).toBe(callsBefore404);
    unmount();

    // 4. 模拟新标签页/刷新后首次挂载且一开始就获知新服务商 google：
    //    即使未在当前会话经历过 epoch 切换，按有效 provider 分区的请求 URL 也绝不得命中 faviconim 的 24h 浏览器缓存。
    const faviconImUrl = seenIconUrls[0];
    backendVersion = "google-fresh";
    serverConfig = {
      enabled: true,
      provider: "google",
      cache_clear_pending: false,
    };
    // 模拟未触发 cache: "reload" 的浏览器冷命中路径：直接校验 google 的请求 URL 独立于 faviconim 且拿到 google 字节。
    const freshRender = renderViewerProbe("pending-same-provider.example.com");
    await vi.waitFor(() => {
      expect(screen.getByTestId("domain-url").textContent).toBe(googleDataUrl);
    });
    const googleUrl = seenIconUrls[seenIconUrls.length - 1];
    expect(googleUrl).not.toBe(faviconImUrl);
    expect(googleUrl).toContain("provider=google");
    expect(browserHttpCache.get(faviconImUrl)).toBe("faviconim-v2-post-clear");
    expect(browserHttpCache.get(googleUrl)).toBe("google-fresh");
    freshRender.unmount();
  });

  it("coalesces one authoritative config revalidation across multiple rows on 409 favicon_provider_mismatch and recovers to B", async () => {
    vi.useRealTimers();

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 0 } },
    });
    // 预置已缓存的稳定 A 配置（staleTime=60s，不主动触发配置 GET，也无 pending 轮询）。
    qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const configSpy = vi
      .spyOn(trafficApi, "getFaviconConfig")
      .mockResolvedValue({
        enabled: true,
        provider: "google",
        cache_clear_pending: false,
      });

    const googleBytes = "google-after-409";
    const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
    const iconUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      iconUrls.push(url);
      if (url.includes("provider=faviconim")) {
        return new Response(
          JSON.stringify({
            error: "favicon provider mismatch",
            code: "favicon_provider_mismatch",
            provider: "google",
          }),
          {
            status: 409,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
            },
          },
        );
      }
      return new Response(googleBytes, {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "X-Favicon-Provider": "google",
          "Cache-Control": "private, max-age=86400",
        },
      });
    });

    function MultiRowProbe() {
      const cfg = useFaviconConfig(true);
      const r1 = useDomainFavicon("row1.example.com");
      const r2 = useDomainFavicon("row2.example.com");
      const r3 = useDomainFavicon("row3.example.com");
      return (
        <div>
          <span data-testid="multi-provider">{cfg.provider}</span>
          <span data-testid="row-1">{r1.dataUrl ?? "none"}</span>
          <span data-testid="row-2">{r2.dataUrl ?? "none"}</span>
          <span data-testid="row-3">{r3.dataUrl ?? "none"}</span>
        </div>
      );
    }

    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <MultiRowProbe />
      </QueryClientProvider>,
    );

    // 3 行同时收到 409：合并只发起 1 次权威 GET /favicon/config，随后自动切至 google 并显示新图。
    await vi.waitFor(() => {
      expect(screen.getByTestId("multi-provider").textContent).toBe("google");
      expect(screen.getByTestId("row-1").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-2").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-3").textContent).toBe(googleDataUrl);
    });
    expect(configSpy).toHaveBeenCalledTimes(1);
    expect(iconUrls.filter((u) => u.includes("provider=faviconim")).length).toBe(3);
    expect(iconUrls.filter((u) => u.includes("provider=google")).length).toBe(3);
    // 验证 google 图标已命中正缓存且 409 的 faviconim 未写负缓存
    expect(await fetchFaviconDataURL("google", "row1.example.com")).toBe(
      googleDataUrl,
    );
    expect(iconUrls.filter((u) => u.includes("provider=google")).length).toBe(3);
    expect(await fetchFaviconDataURL("faviconim", "row1.example.com")).toBeNull();
    expect(iconUrls.filter((u) => u.includes("provider=faviconim")).length).toBe(4);
    unmount();
  });

  it("handles 409 conflict without trusting error body provider, without looping on unchanged or failed revalidation, and ignores late old-epoch 409", async () => {
    vi.useRealTimers();

    // 子场景 A：错误体声称 provider=google，但权威配置 GET 返回 off -> 必须收敛到 off 且零 google 图标请求。
    {
      clearFaviconMemoryCache();
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 0 } },
      });
      qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
        enabled: true,
        provider: "faviconim",
        cache_clear_pending: false,
      });
      const configSpy = vi
        .spyOn(trafficApi, "getFaviconConfig")
        .mockResolvedValue({
          enabled: false,
          provider: "off",
          cache_clear_pending: false,
        });
      const seenUrls: string[] = [];
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(async (input) => {
          seenUrls.push(String(input));
          return new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          );
        });

      const { unmount } = render(
        <QueryClientProvider client={qc}>
          <ReadonlyViewerFaviconProbe domain="conflict-to-off.example.com" />
        </QueryClientProvider>,
      );

      await vi.waitFor(() => {
        expect(screen.getByTestId("cfg-provider").textContent).toBe("off");
        expect(screen.getByTestId("cfg-enabled").textContent).toBe("false");
      });
      expect(configSpy).toHaveBeenCalledTimes(1);
      expect(seenUrls.some((u) => u.includes("provider=google"))).toBe(false);
      expect(seenUrls.length).toBe(1);
      unmount();
      configSpy.mockRestore();
      fetchSpy.mockRestore();
    }

    // 子场景 B & C：权威配置重验返回未变或失败 -> 同代再次遇到 409 绝不循环发更多配置 GET。
    for (const outcome of ["unchanged", "error"] as const) {
      clearFaviconMemoryCache();
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 0 } },
      });
      qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
        enabled: true,
        provider: "faviconim",
        cache_clear_pending: false,
      });
      const configSpy = vi
        .spyOn(trafficApi, "getFaviconConfig")
        .mockImplementation(async () => {
          if (outcome === "error") {
            throw new Error("simulated config 500");
          }
          return {
            enabled: true,
            provider: "faviconim",
            cache_clear_pending: false,
          };
        });
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
        async () =>
          new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          ),
      );

      const { rerender, unmount } = render(
        <QueryClientProvider client={qc}>
          <ReadonlyViewerFaviconProbe domain={`loop-a-${outcome}.example.com`} />
        </QueryClientProvider>,
      );

      await vi.waitFor(() => {
        expect(configSpy).toHaveBeenCalledTimes(1);
      });
      // 同代内挂载/切换另一域名再次遭遇 409：不得再触发新的配置 GET。
      rerender(
        <QueryClientProvider client={qc}>
          <ReadonlyViewerFaviconProbe domain={`loop-b-${outcome}.example.com`} />
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(fetchSpy).toHaveBeenCalledTimes(2);
      });
      await new Promise((r) => setTimeout(r, 20));
      expect(configSpy).toHaveBeenCalledTimes(1);
      unmount();
      configSpy.mockRestore();
      fetchSpy.mockRestore();
    }

    // 子场景 D：旧代迟到的 409 绝不得触发新代配置重验，也不得破坏新代已加载图标。
    {
      clearFaviconMemoryCache();
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 0 } },
      });
      qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
        enabled: true,
        provider: "faviconim",
        cache_clear_pending: false,
      });
      const configSpy = vi
        .spyOn(trafficApi, "getFaviconConfig")
        .mockResolvedValue({
          enabled: true,
          provider: "google",
          cache_clear_pending: false,
        });

      let resolveOldFetch!: (res: Response) => void;
      const googleBytes = "late-409-google-png";
      const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation((input) => {
          const url = String(input);
          if (url.includes("provider=faviconim")) {
            return new Promise<Response>((resolve) => {
              resolveOldFetch = resolve;
            });
          }
          return Promise.resolve(
            new Response(googleBytes, {
              status: 200,
              headers: {
                "Content-Type": "image/png",
                "X-Favicon-Provider": "google",
                "Cache-Control": "private, max-age=86400",
              },
            }),
          );
        });

      const { unmount } = render(
        <QueryClientProvider client={qc}>
          <ReadonlyViewerFaviconProbe domain="late-409.example.com" />
        </QueryClientProvider>,
      );

      await vi.waitFor(() => {
        expect(fetchSpy).toHaveBeenCalledTimes(1);
      });

      // 切至新代 google（推进 epoch），让新代加载成功。
      act(() => {
        qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
          enabled: true,
          provider: "google",
          cache_clear_pending: false,
        });
        clearFaviconMemoryCache();
      });
      await vi.waitFor(() => {
        expect(screen.getByTestId("domain-url").textContent).toBe(googleDataUrl);
      });
      const configCallsBeforeLate409 = configSpy.mock.calls.length;

      // 放行旧代迟到的 409：不得触发配置重验，且新代图标保持不变。
      resolveOldFetch(
        new Response(
          JSON.stringify({
            error: "favicon provider mismatch",
            code: "favicon_provider_mismatch",
            provider: "google",
          }),
          {
            status: 409,
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": "no-store",
            },
          },
        ),
      );
      await new Promise((r) => setTimeout(r, 20));
      expect(configSpy).toHaveBeenCalledTimes(configCallsBeforeLate409);
      expect(screen.getByTestId("domain-url").textContent).toBe(googleDataUrl);
      unmount();
      configSpy.mockRestore();
      fetchSpy.mockRestore();
    }
  });

  it("suppresses per-row mount config refetches during bounded cooldown after a failed 409 conflict revalidation and recovers after cooldown", async () => {
    vi.useRealTimers();

    let nowMs = 1_760_000_000_000;
    let monoMs = 10_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => nowMs);
    const monoSpy = vi
      .spyOn(performance, "now")
      .mockImplementation(() => monoMs);
    const advanceBoth = (deltaMs: number) => {
      nowMs += deltaMs;
      monoMs += deltaMs;
    };

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
    });
    // 预置刚刷新的稳定 A 配置（经真实 trafficApi -> httpRequest -> fetch 链路，不绕过网络封装）。
    qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const cachedABytes = "cached-a-png-bytes";
    const cachedADataUrl = `data:image/png;base64,${btoa(cachedABytes)}`;
    const googleBytes = "recovered-google-png-bytes";
    const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;

    let configEndpointMode: "error" | "google" = "error";
    let configGetCount = 0;
    const conflictIconFetches: string[] = [];

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("/api/traffic/favicon/config")) {
          configGetCount += 1;
          if (configEndpointMode === "error") {
            return new Response(
              JSON.stringify({ error: "temporary backend failure" }),
              {
                status: 500,
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          return new Response(
            JSON.stringify({
              enabled: true,
              provider: "google",
              cache_clear_pending: false,
            }),
            {
              status: 200,
              headers: { "Content-Type": "application/json" },
            },
          );
        }
        if (url.includes("domain=cached-ok.example.com") && url.includes("provider=faviconim")) {
          return new Response(cachedABytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "X-Favicon-Provider": "faviconim",
              "Cache-Control": "private, max-age=86400",
            },
          });
        }
        if (url.includes("provider=faviconim")) {
          conflictIconFetches.push(url);
          return new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          );
        }
        return new Response(googleBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "google",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const { dataUrl } = useDomainFavicon(domain);
      return <span data-testid={`row-${id}`}>{dataUrl ?? "none"}</span>;
    }

    function DynamicRowList({
      rows,
    }: {
      rows: Array<{ id: string; domain: string }>;
    }) {
      return (
        <div>
          {rows.map((r) => (
            <RowObserver key={r.id} id={r.id} domain={r.domain} />
          ))}
        </div>
      );
    }

    // 1. 先挂载一行已命中的域名，确认正缓存可用且零配置 GET。
    const { rerender, unmount } = render(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[{ id: "cached", domain: "cached-ok.example.com" }]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(screen.getByTestId("row-cached").textContent).toBe(cachedADataUrl);
    });
    expect(configGetCount).toBe(0);

    // 2. 挂载第一行冲突域名：收到 409 后触发 1 次权威配置 GET 并返回 500 收尾。
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(1);
      expect(configGetCount).toBe(1);
      const st = qc.getQueryState(FAVICON_CONFIG_QUERY_KEY);
      expect(st?.status).toBe("error");
      expect(st?.fetchStatus).toBe("idle");
    });
    // 已有正缓存图标继续可用。
    expect(screen.getByTestId("row-cached").textContent).toBe(cachedADataUrl);

    // 3. 在 60s 新鲜期与冷却窗口内，保留第一行并依次以不同 React key 挂载两个新行：
    //    新增观察者不得绕过合并按行重复发起配置 GET。
    advanceBoth(5_000);
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(2);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });

    advanceBoth(5_000);
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
            { id: "c3", domain: "conflict-3.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(3);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(conflictIconFetches.length).toBe(3);
    expect(configGetCount).toBe(1);

    // 同冷却窗口内新挂载命中既有正缓存的独立 key 行，继续复用缓存且零配置 GET。
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
            { id: "c3", domain: "conflict-3.example.com" },
            { id: "cached-dup", domain: "cached-ok.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    expect(screen.getByTestId("row-cached-dup").textContent).toBe(
      cachedADataUrl,
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(1);

    // 4. 冷却期满（>60s）若后端仍返回 500：新挂载行最多探测 1 次并重新进入有界冷却，后续同窗新行依然不放大。
    advanceBoth(61_000);
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
            { id: "c3", domain: "conflict-3.example.com" },
            { id: "cached-dup", domain: "cached-ok.example.com" },
            { id: "c4", domain: "conflict-4.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(2);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    advanceBoth(5_000);
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
            { id: "c3", domain: "conflict-3.example.com" },
            { id: "cached-dup", domain: "cached-ok.example.com" },
            { id: "c4", domain: "conflict-4.example.com" },
            { id: "c5", domain: "conflict-5.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(5);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(2);

    // 5. 冷却期满（>60s）且后端恢复返回 B：后续正常挂载行应自动触发重验并收敛全部已挂载行至 B。
    advanceBoth(61_000);
    configEndpointMode = "google";
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-ok.example.com" },
            { id: "c1", domain: "conflict-1.example.com" },
            { id: "c2", domain: "conflict-2.example.com" },
            { id: "c3", domain: "conflict-3.example.com" },
            { id: "cached-dup", domain: "cached-ok.example.com" },
            { id: "c4", domain: "conflict-4.example.com" },
            { id: "c5", domain: "conflict-5.example.com" },
            { id: "c6", domain: "conflict-6.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(3);
      expect(screen.getByTestId("row-cached").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c1").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c2").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c3").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c4").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c5").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("row-c6").textContent).toBe(googleDataUrl);
    });

    unmount();
    fetchSpy.mockRestore();
    monoSpy.mockRestore();
    nowSpy.mockRestore();
  });

  it("preserves normal initial-load refetch on error and clears conflict cooldown immediately on local settings publish", async () => {
    vi.useRealTimers();

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon(domain);
      return (
        <div>
          <span data-testid={`prov-${id}`}>{cfg.provider}</span>
          <span data-testid={`url-${id}`}>{dataUrl ?? "none"}</span>
        </div>
      );
    }

    // 子场景 A：无缓存数据的正常首次加载 500 失败后，后续新挂载观察者仍可正常发起加载并恢复。
    {
      clearFaviconMemoryCache();
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
      });
      let initConfigCalls = 0;
      const googleBytes = "init-recover-google";
      const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(async (input) => {
          const url = String(input);
          if (url.includes("/api/traffic/favicon/config")) {
            initConfigCalls += 1;
            if (initConfigCalls === 1) {
              return new Response(JSON.stringify({ error: "boot error" }), {
                status: 500,
                headers: { "Content-Type": "application/json" },
              });
            }
            return new Response(
              JSON.stringify({
                enabled: true,
                provider: "google",
                cache_clear_pending: false,
              }),
              {
                status: 200,
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          return new Response(googleBytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "X-Favicon-Provider": "google",
            },
          });
        });

      const { rerender, unmount } = render(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver key="init-1" id="init-1" domain="init-1.example.com" />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(initConfigCalls).toBe(1);
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe(
          "error",
        );
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
          "idle",
        );
      });

      rerender(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver key="init-1" id="init-1" domain="init-1.example.com" />
            <RowObserver key="init-2" id="init-2" domain="init-2.example.com" />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(initConfigCalls).toBe(2);
        expect(screen.getByTestId("prov-init-2").textContent).toBe("google");
        expect(screen.getByTestId("url-init-2").textContent).toBe(
          googleDataUrl,
        );
      });
      unmount();
      fetchSpy.mockRestore();
    }

    // 子场景 B：处于 409→500 冷却窗口内时，本地设置页同步发布新配置立即解除冷却并切换服务商。
    {
      clearFaviconMemoryCache();
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
      });
      qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
        enabled: true,
        provider: "faviconim",
        cache_clear_pending: false,
      });
      let mode: "error" | "google" = "error";
      let cfgCalls = 0;
      const googleBytes = "settings-publish-google";
      const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(async (input) => {
          const url = String(input);
          if (url.includes("/api/traffic/favicon/config")) {
            cfgCalls += 1;
            if (mode === "error") {
              return new Response(JSON.stringify({ error: "temp 500" }), {
                status: 500,
                headers: { "Content-Type": "application/json" },
              });
            }
            return new Response(
              JSON.stringify({
                enabled: true,
                provider: "google",
                cache_clear_pending: false,
              }),
              {
                status: 200,
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          if (url.includes("provider=faviconim")) {
            return new Response(
              JSON.stringify({
                error: "favicon provider mismatch",
                code: "favicon_provider_mismatch",
                provider: "google",
              }),
              {
                status: 409,
                headers: {
                  "Content-Type": "application/json",
                  "Cache-Control": "no-store",
                },
              },
            );
          }
          return new Response(googleBytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "X-Favicon-Provider": "google",
            },
          });
        });

      const { rerender, unmount } = render(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver key="s-1" id="s-1" domain="settings-1.example.com" />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(cfgCalls).toBe(1);
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe(
          "error",
        );
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
          "idle",
        );
      });

      // 仍在冷却期内新增独立 key 行：不触发额外配置 GET。
      rerender(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver key="s-1" id="s-1" domain="settings-1.example.com" />
            <RowObserver
              key="s-cool"
              id="s-cool"
              domain="settings-cool.example.com"
            />
          </div>
        </QueryClientProvider>,
      );
      await new Promise((r) => setTimeout(r, 20));
      expect(cfgCalls).toBe(1);

      // 本地设置发布切换为 google 并失效重验：立即解除旧代冷却并切至新服务商。
      mode = "google";
      const prevSettings: TrafficSettingsResponse = {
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
        favicon_provider: "faviconim",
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
      };
      const nextSettings: TrafficSettingsResponse = {
        ...prevSettings,
        favicon_provider: "google",
      };
      act(() => {
        syncFaviconConfigFromSettings(qc, prevSettings, nextSettings);
        void qc.invalidateQueries({ queryKey: FAVICON_CONFIG_QUERY_KEY });
      });

      rerender(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver key="s-1" id="s-1" domain="settings-1.example.com" />
            <RowObserver
              key="s-cool"
              id="s-cool"
              domain="settings-cool.example.com"
            />
            <RowObserver key="s-2" id="s-2" domain="settings-2.example.com" />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(cfgCalls).toBe(2);
        expect(screen.getByTestId("prov-s-1").textContent).toBe("google");
        expect(screen.getByTestId("prov-s-cool").textContent).toBe("google");
        expect(screen.getByTestId("prov-s-2").textContent).toBe("google");
        expect(screen.getByTestId("url-s-1").textContent).toBe(googleDataUrl);
        expect(screen.getByTestId("url-s-cool").textContent).toBe(
          googleDataUrl,
        );
        expect(screen.getByTestId("url-s-2").textContent).toBe(googleDataUrl);
      });
      unmount();
      fetchSpy.mockRestore();
    }
  });

  it("does not suppress ordinary stale refetch recovery after a prior conflict revalidation succeeded with unchanged provider", async () => {
    vi.useRealTimers();

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon(domain);
      return (
        <div>
          <span data-testid={`prov-${id}`}>{cfg.provider}</span>
          <span data-testid={`url-${id}`}>{dataUrl ?? "none"}</span>
        </div>
      );
    }

    const okBytes = "ordinary-ok-png-bytes";
    const okDataUrl = `data:image/png;base64,${btoa(okBytes)}`;

    // 同一测试对比：无历史冲突（阴性对照）与“历史 409 重验已成功确认仍为 A”（阳性对照），
    // 二者在 61s 自然过期后遇到普通 500 再恢复时，均应在下一行挂载时立即完成 2 次普通 GET（失败 1 + 恢复 1）。
    for (const withPriorSucceededConflict of [false, true]) {
      clearFaviconMemoryCache();
      let nowMs = 1_760_000_000_000;
      let monoMs = 20_000;
      const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => nowMs);
      const monoSpy = vi
        .spyOn(performance, "now")
        .mockImplementation(() => monoMs);

      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
      });
      qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
        enabled: true,
        provider: "faviconim",
        cache_clear_pending: false,
      });

      let configMode: "same-a" | "error-500" | "recovered-a" = "same-a";
      let totalConfigGets = 0;
      let ordinaryConfigGets = 0;
      let inOrdinaryPhase = false;
      let conflictIconCalls = 0;

      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockImplementation(async (input) => {
          const url = String(input);
          if (url.includes("/api/traffic/favicon/config")) {
            totalConfigGets += 1;
            if (inOrdinaryPhase) {
              ordinaryConfigGets += 1;
            }
            if (configMode === "error-500") {
              return new Response(
                JSON.stringify({ error: "transient ordinary 500" }),
                {
                  status: 500,
                  headers: { "Content-Type": "application/json" },
                },
              );
            }
            return new Response(
              JSON.stringify({
                enabled: true,
                provider: "faviconim",
                cache_clear_pending: false,
              }),
              {
                status: 200,
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          if (
            withPriorSucceededConflict &&
            !inOrdinaryPhase &&
            url.includes("conflict-")
          ) {
            conflictIconCalls += 1;
            return new Response(
              JSON.stringify({
                error: "favicon provider mismatch",
                code: "favicon_provider_mismatch",
                provider: "google",
              }),
              {
                status: 409,
                headers: {
                  "Content-Type": "application/json",
                  "Cache-Control": "no-store",
                },
              },
            );
          }
          return new Response(okBytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "X-Favicon-Provider": "faviconim",
              "Cache-Control": "private, max-age=86400",
            },
          });
        });

      const { rerender, unmount } = render(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver
              key="base"
              id="base"
              domain={
                withPriorSucceededConflict
                  ? "conflict-initial.example.com"
                  : "healthy-initial.example.com"
              }
            />
          </div>
        </QueryClientProvider>,
      );

      if (withPriorSucceededConflict) {
        // 历史 409 触发一次权威配置 GET，后端成功确认仍为 A（provider 未变，epoch 不递增）。
        await vi.waitFor(() => {
          expect(conflictIconCalls).toBe(1);
          expect(totalConfigGets).toBe(1);
          expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe(
            "success",
          );
          expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
            "idle",
          );
        });
        // 同代再次遇到 409 仍维持去重，不进入循环。
        rerender(
          <QueryClientProvider client={qc}>
            <div>
              <RowObserver
                key="base"
                id="base"
                domain="conflict-initial.example.com"
              />
              <RowObserver
                key="dup-conflict"
                id="dup-conflict"
                domain="conflict-second.example.com"
              />
            </div>
          </QueryClientProvider>,
        );
        await vi.waitFor(() => {
          expect(conflictIconCalls).toBe(2);
        });
        await new Promise((r) => setTimeout(r, 20));
        expect(totalConfigGets).toBe(1);
      } else {
        await vi.waitFor(() => {
          expect(screen.getByTestId("url-base").textContent).toBe(okDataUrl);
        });
        expect(totalConfigGets).toBe(0);
      }

      // 进入普通生命周期阶段：自然前进 61s 使缓存过期，后续图标全部有效 200（无新的 409）。
      inOrdinaryPhase = true;
      nowMs += 61_000;
      monoMs += 61_000;
      configMode = "error-500";

      rerender(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver
              key="base"
              id="base"
              domain={
                withPriorSucceededConflict
                  ? "conflict-initial.example.com"
                  : "healthy-initial.example.com"
              }
            />
            <RowObserver
              key="stale-fail"
              id="stale-fail"
              domain="ordinary-1.example.com"
            />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(ordinaryConfigGets).toBe(1);
        expect(screen.getByTestId("url-stale-fail").textContent).toBe(
          okDataUrl,
        );
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe(
          "error",
        );
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
          "idle",
        );
      });

      // 后端迅速恢复为 200（仅过去 1s，远小于 60s），新挂载一行应正常发起第 2 次普通 GET 并恢复 success。
      nowMs += 1_000;
      monoMs += 1_000;
      configMode = "recovered-a";
      rerender(
        <QueryClientProvider client={qc}>
          <div>
            <RowObserver
              key="base"
              id="base"
              domain={
                withPriorSucceededConflict
                  ? "conflict-initial.example.com"
                  : "healthy-initial.example.com"
              }
            />
            <RowObserver
              key="stale-fail"
              id="stale-fail"
              domain="ordinary-1.example.com"
            />
            <RowObserver
              key="recover"
              id="recover"
              domain="ordinary-2.example.com"
            />
          </div>
        </QueryClientProvider>,
      );
      await vi.waitFor(() => {
        expect(ordinaryConfigGets).toBe(2);
        expect(screen.getByTestId("url-recover").textContent).toBe(okDataUrl);
        expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe(
          "success",
        );
      });

      unmount();
      fetchSpy.mockRestore();
      monoSpy.mockRestore();
      nowSpy.mockRestore();
    }
  });

  it("treats empty 204 and malformed favicon config responses during conflict revalidation as failures without amplifying mount refetches", async () => {
    vi.useRealTimers();

    let nowMs = 1_760_000_000_000;
    let monoMs = 30_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => nowMs);
    const monoSpy = vi
      .spyOn(performance, "now")
      .mockImplementation(() => monoMs);

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
    });
    qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const cachedABytes = "cached-a-for-204-test";
    const cachedADataUrl = `data:image/png;base64,${btoa(cachedABytes)}`;
    const googleBytes = "recovered-google-after-204";
    const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;

    let configMode: "empty-204" | "empty-200" | "malformed-json" | "google" =
      "empty-204";
    let configGetCount = 0;
    const conflictIconFetches: string[] = [];

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("/api/traffic/favicon/config")) {
          configGetCount += 1;
          if (configMode === "empty-204") {
            return new Response(null, { status: 204 });
          }
          if (configMode === "empty-200") {
            return new Response("", {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          if (configMode === "malformed-json") {
            return new Response(JSON.stringify({ ok: true }), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              enabled: true,
              provider: "google",
              cache_clear_pending: false,
            }),
            {
              status: 200,
              headers: { "Content-Type": "application/json" },
            },
          );
        }
        if (
          url.includes("domain=cached-204.example.com") &&
          url.includes("provider=faviconim")
        ) {
          return new Response(cachedABytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "X-Favicon-Provider": "faviconim",
              "Cache-Control": "private, max-age=86400",
            },
          });
        }
        if (url.includes("provider=faviconim")) {
          conflictIconFetches.push(url);
          return new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          );
        }
        return new Response(googleBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "google",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon(domain);
      return (
        <div>
          <span data-testid={`prov-${id}`}>{cfg.provider}</span>
          <span data-testid={`url-${id}`}>{dataUrl ?? "none"}</span>
        </div>
      );
    }

    function DynamicRowList({
      rows,
    }: {
      rows: Array<{ id: string; domain: string }>;
    }) {
      return (
        <div>
          {rows.map((r) => (
            <RowObserver key={r.id} id={r.id} domain={r.domain} />
          ))}
        </div>
      );
    }

    // 1. 预热已缓存图标。
    const { rerender, unmount } = render(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[{ id: "cached", domain: "cached-204.example.com" }]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(screen.getByTestId("url-cached").textContent).toBe(cachedADataUrl);
    });

    // 2. 第一行收到 409，冲突重验返回空 204（httpRequest 返回 undefined）：
    //    不得把空响应误当成功或 off，必须保留缓存 A 并计入冲突重验失败冷却。
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(1);
      expect(configGetCount).toBe(1);
      const st = qc.getQueryState(FAVICON_CONFIG_QUERY_KEY);
      expect(st?.status).toBe("error");
      expect(st?.fetchStatus).toBe("idle");
    });
    expect(screen.getByTestId("prov-cached").textContent).toBe("faviconim");
    expect(screen.getByTestId("url-cached").textContent).toBe(cachedADataUrl);

    // 3. 冷却期内依次挂载两行不同 key 的观察者：配置 GET 必须维持 1 次而非 3 次。
    nowMs += 5_000;
    monoMs += 5_000;
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(2);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });

    nowMs += 5_000;
    monoMs += 5_000;
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(3);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(1);

    // 4. 冷却期满（>60s）探针遇到空 200 同样按失败处理并重新武装冷却。
    nowMs += 61_000;
    monoMs += 61_000;
    configMode = "empty-200";
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
            { id: "c4", domain: "empty-conflict-4.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(2);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    nowMs += 5_000;
    monoMs += 5_000;
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
            { id: "c4", domain: "empty-conflict-4.example.com" },
            { id: "c5", domain: "empty-conflict-5.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(5);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(2);

    // 5. 冷却期满探针遇到缺少合法字段的 200 JSON 同样视为失败：保留缓存 A 不误判为 off，并重新武装冷却。
    nowMs += 61_000;
    monoMs += 61_000;
    configMode = "malformed-json";
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
            { id: "c4", domain: "empty-conflict-4.example.com" },
            { id: "c5", domain: "empty-conflict-5.example.com" },
            { id: "c6", domain: "empty-conflict-6.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(3);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe("error");
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    expect(screen.getByTestId("prov-cached").textContent).toBe("faviconim");
    nowMs += 5_000;
    monoMs += 5_000;
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
            { id: "c4", domain: "empty-conflict-4.example.com" },
            { id: "c5", domain: "empty-conflict-5.example.com" },
            { id: "c6", domain: "empty-conflict-6.example.com" },
            { id: "c7", domain: "empty-conflict-7.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(conflictIconFetches.length).toBe(7);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(3);

    // 6. 冷却期满后端恢复返回合法 google 配置：单次探针成功收敛。
    nowMs += 61_000;
    monoMs += 61_000;
    configMode = "google";
    rerender(
      <QueryClientProvider client={qc}>
        <DynamicRowList
          rows={[
            { id: "cached", domain: "cached-204.example.com" },
            { id: "c1", domain: "empty-conflict-1.example.com" },
            { id: "c2", domain: "empty-conflict-2.example.com" },
            { id: "c3", domain: "empty-conflict-3.example.com" },
            { id: "c4", domain: "empty-conflict-4.example.com" },
            { id: "c5", domain: "empty-conflict-5.example.com" },
            { id: "c6", domain: "empty-conflict-6.example.com" },
            { id: "c7", domain: "empty-conflict-7.example.com" },
            { id: "c8", domain: "empty-conflict-8.example.com" },
          ]}
        />
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(4);
      expect(screen.getByTestId("prov-cached").textContent).toBe("google");
      expect(screen.getByTestId("url-cached").textContent).toBe(googleDataUrl);
      expect(screen.getByTestId("url-c8").textContent).toBe(googleDataUrl);
    });

    unmount();
    fetchSpy.mockRestore();
    monoSpy.mockRestore();
    nowSpy.mockRestore();
  });

  it("allows single probe after 60s monotonic elapsed even when wall clock rolls back by one hour", async () => {
    vi.useRealTimers();

    const initialWallMs = 1_760_000_000_000;
    let wallMs = initialWallMs;
    let monoMs = 50_000;
    const wallSpy = vi.spyOn(Date, "now").mockImplementation(() => wallMs);
    const monoSpy = vi
      .spyOn(performance, "now")
      .mockImplementation(() => monoMs);

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
    });
    qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const googleBytes = "rollback-recovered-google";
    const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
    let configMode: "error-500" | "google" = "error-500";
    let configGetCount = 0;

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("/api/traffic/favicon/config")) {
          configGetCount += 1;
          if (configMode === "error-500") {
            return new Response(JSON.stringify({ error: "temporary 500" }), {
              status: 500,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              enabled: true,
              provider: "google",
              cache_clear_pending: false,
            }),
            {
              status: 200,
              headers: { "Content-Type": "application/json" },
            },
          );
        }
        if (url.includes("provider=faviconim")) {
          return new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          );
        }
        return new Response(googleBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "google",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon(domain);
      return (
        <div>
          <span data-testid={`prov-${id}`}>{cfg.provider}</span>
          <span data-testid={`url-${id}`}>{dataUrl ?? "none"}</span>
        </div>
      );
    }

    const { rerender, unmount } = render(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="rb1" id="rb1" domain="rollback-1.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(1);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe("error");
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });

    // 单调时间前进 61s（超过 60s 冷却），同时墙钟向后回拨 1 小时，后端恢复为 google：
    // 新挂载行应立即触发唯一一次探针（configGetCount 1 -> 2）并收敛所有行。
    monoMs += 61_000;
    wallMs = initialWallMs - 3_600_000;
    configMode = "google";
    rerender(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="rb1" id="rb1" domain="rollback-1.example.com" />
          <RowObserver key="rb2" id="rb2" domain="rollback-2.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(2);
      expect(screen.getByTestId("prov-rb1").textContent).toBe("google");
      expect(screen.getByTestId("prov-rb2").textContent).toBe("google");
      expect(screen.getByTestId("url-rb2").textContent).toBe(googleDataUrl);
    });

    // 收敛后再挂载一行不会多发配置 GET。
    rerender(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="rb1" id="rb1" domain="rollback-1.example.com" />
          <RowObserver key="rb2" id="rb2" domain="rollback-2.example.com" />
          <RowObserver key="rb3" id="rb3" domain="rollback-3.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(screen.getByTestId("url-rb3").textContent).toBe(googleDataUrl);
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(2);

    unmount();
    fetchSpy.mockRestore();
    monoSpy.mockRestore();
    wallSpy.mockRestore();
  });

  it("keeps conflict cooldown active before 60s monotonic elapsed even when wall clock jumps forward by one hour", async () => {
    vi.useRealTimers();

    const initialWallMs = 1_760_000_000_000;
    let wallMs = initialWallMs;
    let monoMs = 80_000;
    const wallSpy = vi.spyOn(Date, "now").mockImplementation(() => wallMs);
    const monoSpy = vi
      .spyOn(performance, "now")
      .mockImplementation(() => monoMs);

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, gcTime: 5 * 60_000 } },
    });
    qc.setQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY, {
      enabled: true,
      provider: "faviconim",
      cache_clear_pending: false,
    });

    const googleBytes = "forward-recovered-google";
    const googleDataUrl = `data:image/png;base64,${btoa(googleBytes)}`;
    let configMode: "error-500" | "google" = "error-500";
    let configGetCount = 0;
    const iconFetches: string[] = [];

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url.includes("/api/traffic/favicon/config")) {
          configGetCount += 1;
          if (configMode === "error-500") {
            return new Response(JSON.stringify({ error: "temporary 500" }), {
              status: 500,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(
            JSON.stringify({
              enabled: true,
              provider: "google",
              cache_clear_pending: false,
            }),
            {
              status: 200,
              headers: { "Content-Type": "application/json" },
            },
          );
        }
        iconFetches.push(url);
        if (url.includes("provider=faviconim")) {
          return new Response(
            JSON.stringify({
              error: "favicon provider mismatch",
              code: "favicon_provider_mismatch",
              provider: "google",
            }),
            {
              status: 409,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            },
          );
        }
        return new Response(googleBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "google",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

    function RowObserver({ id, domain }: { id: string; domain: string }) {
      const cfg = useFaviconConfig(true);
      const { dataUrl } = useDomainFavicon(domain);
      return (
        <div>
          <span data-testid={`prov-${id}`}>{cfg.provider}</span>
          <span data-testid={`url-${id}`}>{dataUrl ?? "none"}</span>
        </div>
      );
    }

    const { rerender, unmount } = render(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="fw1" id="fw1" domain="forward-1.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(1);
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.status).toBe("error");
      expect(qc.getQueryState(FAVICON_CONFIG_QUERY_KEY)?.fetchStatus).toBe(
        "idle",
      );
    });

    // 单调时间仅前进 10s（未满 60s），即使墙钟向前跳变 1 小时且后端已恢复，仍不得提前放行挂载重拉。
    monoMs += 10_000;
    wallMs = initialWallMs + 3_600_000;
    configMode = "google";
    rerender(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="fw1" id="fw1" domain="forward-1.example.com" />
          <RowObserver key="fw2" id="fw2" domain="forward-2.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(iconFetches.length).toBe(2);
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(configGetCount).toBe(1);
    expect(screen.getByTestId("prov-fw2").textContent).toBe("faviconim");

    // 单调时间再前进 51s（累计 61s > 60s）：新挂载一行仅探测 1 次并收敛至 google。
    monoMs += 51_000;
    rerender(
      <QueryClientProvider client={qc}>
        <div>
          <RowObserver key="fw1" id="fw1" domain="forward-1.example.com" />
          <RowObserver key="fw2" id="fw2" domain="forward-2.example.com" />
          <RowObserver key="fw3" id="fw3" domain="forward-3.example.com" />
        </div>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => {
      expect(configGetCount).toBe(2);
      expect(screen.getByTestId("prov-fw1").textContent).toBe("google");
      expect(screen.getByTestId("prov-fw2").textContent).toBe("google");
      expect(screen.getByTestId("prov-fw3").textContent).toBe("google");
      expect(screen.getByTestId("url-fw3").textContent).toBe(googleDataUrl);
    });

    unmount();
    fetchSpy.mockRestore();
    monoSpy.mockRestore();
    wallSpy.mockRestore();
  });
});
