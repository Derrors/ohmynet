import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearFaviconMemoryCache,
  FAVICON_FAILURE_TTL_MS,
  FAVICON_MEMORY_MAX_ENTRIES,
  fetchFaviconDataURL,
  getFaviconCacheStats,
} from "./use-favicon";

function makeImageResponse(payload: string, status = 200, contentType = "image/png") {
  const blob = new Blob([payload], { type: contentType });
  return new Response(blob, {
    status,
    headers: { "Content-Type": contentType },
  });
}

describe("use-favicon bounded LRU cache & failure TTL", () => {
  beforeEach(() => {
    clearFaviconMemoryCache();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-10T12:00:00Z"));
  });

  afterEach(() => {
    clearFaviconMemoryCache();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("evicts least-recently-used entries when exceeding FAVICON_MEMORY_MAX_ENTRIES", async () => {
    const cacheModesByUrl = new Map<string, Array<RequestCache | undefined>>();
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const list = cacheModesByUrl.get(url) ?? [];
        list.push(init?.cache);
        cacheModesByUrl.set(url, list);
        return makeImageResponse(`png-bytes-${url}`);
      });

    // Fill cache to exact capacity
    for (let i = 0; i < FAVICON_MEMORY_MAX_ENTRIES; i++) {
      const dataUrl = await fetchFaviconDataURL("faviconim", `d${i}.example.com`);
      expect(dataUrl).toMatch(/^data:image\/png;base64,/);
    }
    expect(getFaviconCacheStats().entries).toBe(FAVICON_MEMORY_MAX_ENTRIES);
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES);

    // Touch d0 so d1 becomes the least recently used entry
    const touched = await fetchFaviconDataURL("faviconim", "d0.example.com");
    expect(touched).toMatch(/^data:image\/png;base64,/);
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES);

    // Inserting one more evicts d1 while keeping d0
    await fetchFaviconDataURL("faviconim", "overflow.example.com");
    expect(getFaviconCacheStats().entries).toBe(FAVICON_MEMORY_MAX_ENTRIES);
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES + 1);

    // d0 is still a cache hit (no new fetch)
    await fetchFaviconDataURL("faviconim", "d0.example.com");
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES + 1);

    // d1 已被 LRU 淘汰，再次拉取会发起新请求并恢复正常浏览器 HTTP 缓存（同代不重复强制 reload）
    await fetchFaviconDataURL("faviconim", "d1.example.com");
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES + 2);
    expect(
      cacheModesByUrl.get(
        "/api/traffic/favicon?domain=d1.example.com&provider=faviconim",
      ),
    ).toEqual(["reload", undefined]);
  });

  it("never caches 429 or 5xx responses and retries immediately on next call", async () => {
    let call = 0;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      call += 1;
      if (call === 1) {
        return new Response(JSON.stringify({ error: "rate limited" }), {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "10" },
        });
      }
      if (call === 2) {
        return new Response(JSON.stringify({ error: "upstream 502" }), {
          status: 502,
          headers: { "Content-Type": "application/json" },
        });
      }
      return makeImageResponse("ok-png");
    });

    expect(await fetchFaviconDataURL("faviconim", "retry.example.com")).toBeNull();
    expect(getFaviconCacheStats().failureEntries).toBe(0);

    expect(await fetchFaviconDataURL("faviconim", "retry.example.com")).toBeNull();
    expect(getFaviconCacheStats().failureEntries).toBe(0);

    const recovered = await fetchFaviconDataURL("faviconim", "retry.example.com");
    expect(recovered).toMatch(/^data:image\/png;base64,/);
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("caches 404/400 failures for only 60 seconds and retries after TTL expires", async () => {
    let call = 0;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      call += 1;
      if (call === 1) {
        return new Response("not found", { status: 404 });
      }
      return makeImageResponse("recovered-png");
    });

    // First 404 is cached for 60s
    expect(await fetchFaviconDataURL("faviconim", "missing.example.com")).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // Within 60s TTL -> returns cached null without re-fetching
    vi.setSystemTime(Date.now() + FAVICON_FAILURE_TTL_MS - 1_000);
    expect(await fetchFaviconDataURL("faviconim", "missing.example.com")).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // After 60s TTL -> retries upstream and caches successful icon
    vi.setSystemTime(Date.now() + 2_000);
    const recovered = await fetchFaviconDataURL("faviconim", "missing.example.com");
    expect(recovered).toMatch(/^data:image\/png;base64,/);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("discards mismatched provider responses (409, X-Favicon-Provider mismatch, or 200 no-store) without positive or negative cache pollution", async () => {
    const aBytes = "provider-a-png";
    const bBytes = "provider-b-png";
    const expectedADataUrl = `data:image/png;base64,${btoa(aBytes)}`;

    for (const mode of ["409_conflict", "header_mismatch", "200_no_store"] as const) {
      clearFaviconMemoryCache();
      let call = 0;
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
        call += 1;
        if (call === 1) {
          if (mode === "409_conflict") {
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
          if (mode === "header_mismatch") {
            return new Response(bBytes, {
              status: 200,
              headers: {
                "Content-Type": "image/png",
                "X-Favicon-Provider": "google",
                "Cache-Control": "private, max-age=86400",
              },
            });
          }
          return new Response(bBytes, {
            status: 200,
            headers: {
              "Content-Type": "image/png",
              "Cache-Control": "no-store",
            },
          });
        }
        return new Response(aBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "faviconim",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

      const domain = `mismatch-${mode}.example.com`;
      // 第 1 次：客户端请求 A 但服务端处于 B（409 / 响应头不符 / 200 no-store），必须丢弃且既不写正缓存也不写负缓存。
      expect(await fetchFaviconDataURL("faviconim", domain)).toBeNull();
      expect(getFaviconCacheStats().entries).toBe(0);
      expect(getFaviconCacheStats().failureEntries).toBe(0);
      expect(fetchSpy).toHaveBeenCalledTimes(1);

      // 第 2 次：服务端切回 A 后同域名再次调用，必须真正发起第 2 次 GET 并缓存展示 A 的图片。
      expect(await fetchFaviconDataURL("faviconim", domain)).toBe(expectedADataUrl);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      expect(getFaviconCacheStats().entries).toBe(1);
      expect(getFaviconCacheStats().failureEntries).toBe(0);

      fetchSpy.mockRestore();
    }
  });

  it("never caches error responses carrying Cache-Control no-store or mismatched X-Favicon-Provider into negative cache", async () => {
    for (const mode of ["error_no_store", "error_header_mismatch"] as const) {
      clearFaviconMemoryCache();
      const aBytes = "recovered-a-png";
      const expectedADataUrl = `data:image/png;base64,${btoa(aBytes)}`;
      let call = 0;
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
        call += 1;
        if (call === 1) {
          return new Response("stale mismatch error", {
            status: 400,
            headers:
              mode === "error_no_store"
                ? { "Cache-Control": "no-store" }
                : { "X-Favicon-Provider": "google" },
          });
        }
        return new Response(aBytes, {
          status: 200,
          headers: {
            "Content-Type": "image/png",
            "X-Favicon-Provider": "faviconim",
            "Cache-Control": "private, max-age=86400",
          },
        });
      });

      const domain = `err-mismatch-${mode}.example.com`;
      expect(await fetchFaviconDataURL("faviconim", domain)).toBeNull();
      expect(getFaviconCacheStats().failureEntries).toBe(0);
      expect(await fetchFaviconDataURL("faviconim", domain)).toBe(expectedADataUrl);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      fetchSpy.mockRestore();
    }
  });
});
