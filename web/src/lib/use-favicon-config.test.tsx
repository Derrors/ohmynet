import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { trafficApi } from "./traffic-api";
import type { FaviconConfigView } from "./traffic-types";
import {
  clearFaviconMemoryCache,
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
});
