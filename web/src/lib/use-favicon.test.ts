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

    // d1 was evicted (triggers a new fetch, reusing normal browser HTTP cache without redundant reload)
    await fetchFaviconDataURL("faviconim", "d1.example.com");
    expect(fetchSpy).toHaveBeenCalledTimes(FAVICON_MEMORY_MAX_ENTRIES + 2);
    expect(
      cacheModesByUrl.get("/api/traffic/favicon?domain=d1.example.com"),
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
});
