import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { trafficApi } from "./traffic-api";
import type { FaviconConfigView } from "./traffic-types";
import {
  clearFaviconMemoryCache,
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
});
