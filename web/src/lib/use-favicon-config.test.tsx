import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { trafficApi } from "./traffic-api";
import type { FaviconConfigView } from "./traffic-types";
import {
  clearFaviconMemoryCache,
  FAVICON_FAILURE_TTL_MS,
  fetchFaviconDataURL,
  getFaviconCacheStats,
  useDomainFavicon,
  useFaviconConfig,
} from "./use-favicon";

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
    expect(getFaviconCacheStats().failureEntries).toBe(1);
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

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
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
    expect(getFaviconCacheStats().entries).toBe(0);
    expect(getFaviconCacheStats().failureEntries).toBe(0);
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
    expect(getFaviconCacheStats().failureEntries).toBe(1);
    const callsAfterPre404 = fetchSpy.mock.calls.length;

    // 2. viewer 持有旧已启用配置时，另一域名在暂停期收到 403 负缓存。
    const { qc } = renderViewerProbe("paused-retry.example.com");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(fetchSpy).toHaveBeenCalledTimes(callsAfterPre404 + 1);
    expect(getFaviconCacheStats().failureEntries).toBe(2);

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
    expect(getFaviconCacheStats().failureEntries).toBe(1);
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
    expect(getFaviconCacheStats().failureEntries).toBe(1);
    const baseCalls = fetchSpy.mock.calls.length;

    // 2. 暂停期 viewer 发出的图标 GET 抛出临时传输异常 TypeError。
    const { qc } = renderViewerProbe("paused-neterr.example.com");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 1);
    expect(getFaviconCacheStats().failureEntries).toBe(2);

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

    // 暂停期临时传输失败必须被清除并重新抓取（+1 次），同时恢复前的正常 404 仍留在负缓存中（failureEntries === 1）。
    expect(fetchSpy).toHaveBeenCalledTimes(baseCalls + 2);
    expect(getFaviconCacheStats().failureEntries).toBe(1);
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
    expect(getFaviconCacheStats().failureEntries).toBe(0);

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
    expect(getFaviconCacheStats().entries).toBe(1);
    expect(getFaviconCacheStats().failureEntries).toBe(0);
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
});
