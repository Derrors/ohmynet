import { useEffect, useState, useSyncExternalStore } from "react";
import { useQuery } from "@tanstack/react-query";
import { getStoredToken } from "./api";
import { isValidIP } from "./device-ip";
import { trafficApi } from "./traffic-api";
import type { FaviconConfigView, FaviconProvider } from "./traffic-types";

export const FAVICON_CONFIG_QUERY_KEY = ["traffic", "favicon-config"] as const;
export const FAVICON_MEMORY_MAX_ENTRIES = 200;
export const FAVICON_MEMORY_MAX_BYTES = 4 * 1024 * 1024; // 4 MiB data-URL LRU budget
export const FAVICON_FAILURE_TTL_MS = 60_000; // 60s failure cache TTL (429/5xx never cached)
const FAVICON_FAILURE_MAX_ENTRIES = 500;

interface FaviconFailureEntry {
  expiresAt: number;
  /** 仅暂停/停用态返回的 403 或临时传输异常标记为恢复时可提前清除；正常 404/400 等保持完整 60s TTL。 */
  retryOnResume: boolean;
}

// 有界 LRU 内存缓存 + 短 TTL 失败冷却表 + 并发去重
const faviconDataCache = new Map<string, string>();
let faviconCacheBytes = 0;
const faviconFailureCache = new Map<string, FaviconFailureEntry>();
const faviconInflight = new Map<string, Promise<string | null>>();
let faviconConfigEpoch = 0;
let observedClearPending = false;
const faviconEpochListeners = new Set<() => void>();

function subscribeFaviconEpoch(listener: () => void): () => void {
  faviconEpochListeners.add(listener);
  return () => {
    faviconEpochListeners.delete(listener);
  };
}

function getFaviconConfigEpoch(): number {
  return faviconConfigEpoch;
}

function advanceFaviconConfigEpoch() {
  faviconConfigEpoch += 1;
  for (const listener of faviconEpochListeners) {
    listener();
  }
}

export function clearFaviconMemoryCache() {
  // 单调递增而非重置为 0，确保设置保存或清空前已在途的旧代请求永远无法再匹配新代并回写正/负缓存；
  // 同时通知仍挂载且处于启用状态的同 provider 消费者按新代做一次有界重拉，避免停留在占位图。
  observedClearPending = false;
  faviconDataCache.clear();
  faviconCacheBytes = 0;
  faviconFailureCache.clear();
  faviconInflight.clear();
  advanceFaviconConfigEpoch();
}

function clearRetryablePauseFailures() {
  for (const [key, entry] of faviconFailureCache) {
    if (entry.retryOnResume) {
      faviconFailureCache.delete(key);
    }
  }
}

export function getFaviconCacheStats() {
  return {
    entries: faviconDataCache.size,
    bytes: faviconCacheBytes,
    failureEntries: faviconFailureCache.size,
  };
}

function getCachedFavicon(
  cacheKey: string,
  now = Date.now(),
): { hit: boolean; value: string | null } {
  const cached = faviconDataCache.get(cacheKey);
  if (cached !== undefined) {
    // LRU touch：移至 Map 尾部标记最近使用
    faviconDataCache.delete(cacheKey);
    faviconDataCache.set(cacheKey, cached);
    return { hit: true, value: cached };
  }
  const failEntry = faviconFailureCache.get(cacheKey);
  if (failEntry !== undefined) {
    if (now < failEntry.expiresAt) {
      return { hit: true, value: null };
    }
    faviconFailureCache.delete(cacheKey);
  }
  return { hit: false, value: null };
}

function setCachedFavicon(cacheKey: string, dataUrl: string) {
  faviconFailureCache.delete(cacheKey);
  const existing = faviconDataCache.get(cacheKey);
  if (existing !== undefined) {
    faviconCacheBytes -= existing.length;
    faviconDataCache.delete(cacheKey);
  }
  if (dataUrl.length > FAVICON_MEMORY_MAX_BYTES) {
    return;
  }
  faviconDataCache.set(cacheKey, dataUrl);
  faviconCacheBytes += dataUrl.length;

  while (
    faviconDataCache.size > FAVICON_MEMORY_MAX_ENTRIES ||
    faviconCacheBytes > FAVICON_MEMORY_MAX_BYTES
  ) {
    const oldestKey = faviconDataCache.keys().next().value as
      | string
      | undefined;
    if (oldestKey === undefined) break;
    const oldestVal = faviconDataCache.get(oldestKey);
    faviconDataCache.delete(oldestKey);
    if (oldestVal !== undefined) {
      faviconCacheBytes -= oldestVal.length;
    }
  }
}

function setFailedFavicon(
  cacheKey: string,
  retryOnResume = false,
  now = Date.now(),
) {
  if (faviconFailureCache.has(cacheKey)) {
    faviconFailureCache.delete(cacheKey);
  }
  faviconFailureCache.set(cacheKey, {
    expiresAt: now + FAVICON_FAILURE_TTL_MS,
    retryOnResume,
  });
  while (faviconFailureCache.size > FAVICON_FAILURE_MAX_ENTRIES) {
    const oldestKey = faviconFailureCache.keys().next().value as
      | string
      | undefined;
    if (oldestKey === undefined) break;
    faviconFailureCache.delete(oldestKey);
  }
}

export function cleanFaviconDomain(raw: string): string {
  return (raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .replace(/:\d+$/, "")
    .replace(/\.+$/, "");
}

function isLookupableDomain(domain: string): boolean {
  if (!domain || domain.length > 253 || !domain.includes(".")) return false;
  if (isValidIP(domain)) return false;
  if (
    domain === "localhost" ||
    domain.endsWith(".local") ||
    domain.endsWith(".lan") ||
    domain.endsWith(".internal") ||
    domain.endsWith(".arpa") ||
    domain.endsWith(".localhost") ||
    domain.endsWith(".localdomain")
  ) {
    return false;
  }
  if (!/^[a-z0-9.-]+$/.test(domain)) return false;
  const labels = domain.split(".");
  const lastLabel = labels[labels.length - 1] ?? "";
  if (/^\d+$/.test(lastLabel)) return false;
  return true;
}

function blobToDataURL(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      if (typeof reader.result === "string") {
        resolve(reader.result);
      } else {
        reject(new Error("failed to encode favicon as data URL"));
      }
    };
    reader.onerror = () => reject(reader.error ?? new Error("FileReader error"));
    reader.readAsDataURL(blob);
  });
}

export async function fetchFaviconDataURL(
  provider: FaviconProvider,
  domain: string,
): Promise<string | null> {
  const cacheKey = `${provider}:${domain}`;
  const cached = getCachedFavicon(cacheKey);
  if (cached.hit) {
    return cached.value;
  }

  const existing = faviconInflight.get(cacheKey);
  if (existing) {
    return existing;
  }

  const startEpoch = faviconConfigEpoch;
  const promise: Promise<string | null> = (async () => {
    try {
      const headers = new Headers();
      const token = getStoredToken();
      if (token) {
        headers.set("Authorization", `Bearer ${token}`);
      }
      const res = await fetch(
        `/api/traffic/favicon?domain=${encodeURIComponent(domain)}`,
        { headers },
      );
      if (!res.ok) {
        // 429 与 5xx 属于临时故障，绝不缓存，等待后续重试；
        // 403（暂停/停用态拒绝）标记为 retryOnResume=true，仅在观测到 pending→恢复时清除；
        // 其余 4xx（如 404/400）保留至完整 60s TTL；跨代请求绝不回写新代负缓存。
        if (
          res.status !== 429 &&
          res.status < 500 &&
          faviconConfigEpoch === startEpoch
        ) {
          setFailedFavicon(cacheKey, res.status === 403);
        }
        return null;
      }
      const ct = (res.headers.get("Content-Type") || "").toLowerCase();
      if (!ct.startsWith("image/") || ct.includes("svg")) {
        if (faviconConfigEpoch === startEpoch) {
          setFailedFavicon(cacheKey);
        }
        return null;
      }
      const blob = await res.blob();
      if (!blob || blob.size === 0) {
        if (faviconConfigEpoch === startEpoch) {
          setFailedFavicon(cacheKey);
        }
        return null;
      }
      const dataUrl = await blobToDataURL(blob);
      if (faviconConfigEpoch !== startEpoch) {
        return null;
      }
      setCachedFavicon(cacheKey, dataUrl);
      return dataUrl;
    } catch {
      // 传输异常（如后端重启/暂挂期间 fetch 抛出 TypeError）记为暂停恢复可清除的临时负缓存，
      // 非暂停场景仍维持 60s 冷却避免风暴，实际观测到 pending→恢复时自动清除重拉。
      if (faviconConfigEpoch === startEpoch) {
        setFailedFavicon(cacheKey, true);
      }
      return null;
    }
  })();

  faviconInflight.set(cacheKey, promise);
  void promise.finally(() => {
    if (faviconInflight.get(cacheKey) === promise) {
      faviconInflight.delete(cacheKey);
    }
  });
  return promise;
}

export const FAVICON_CONFIG_PENDING_REFETCH_MS = 5_000;

const DEFAULT_FAVICON_CONFIG: FaviconConfigView = {
  enabled: false,
  provider: "off",
  cache_clear_pending: false,
};

/**
 * 查询只读的网站图标开关配置（RequireUser，viewer 可读，零出网）。
 * 当后端处于待清理、待核验、待持久确认或启动暂挂恢复期（cache_clear_pending=true）时，
 * 自动按固定周期重新验证，恢复生效或正式关闭收敛后立即停止轮询。
 */
export function useFaviconConfig(enabled = true) {
  const query = useQuery({
    queryKey: FAVICON_CONFIG_QUERY_KEY,
    queryFn: async () => {
      const next = await trafficApi.getFaviconConfig();
      if (next.cache_clear_pending) {
        observedClearPending = true;
      } else if (observedClearPending) {
        observedClearPending = false;
        faviconInflight.clear();
        if (!next.enabled || next.provider === "off") {
          // 正式关闭收敛：全量清空内存图标与失败缓存，不留存已停用期间的旧数据。
          faviconDataCache.clear();
          faviconCacheBytes = 0;
          faviconFailureCache.clear();
        } else {
          // 从已观测暂停态恢复启用：仅清除暂停期留下的 403 与临时传输异常负缓存，保留恢复前已存在的正常 404/400 至其 60s TTL。
          clearRetryablePauseFailures();
        }
        advanceFaviconConfigEpoch();
      }
      return next;
    },
    enabled,
    staleTime: 60_000,
    refetchInterval: (q) =>
      q.state.data?.cache_clear_pending
        ? FAVICON_CONFIG_PENDING_REFETCH_MS
        : false,
    retry: false,
  });

  return query.data ?? DEFAULT_FAVICON_CONFIG;
}

/**
 * 为单个域名返回后端代理并转为 data: URI 的图标地址。
 * - 默认关闭（enabled=false）时绝不发任何 /api/traffic/favicon 请求；
 * - 同一域名在同一 provider 下做并发去重 + 有界 LRU 内存缓存 + 短 TTL 失败冷却。
 */
export function useDomainFavicon(domain: string): {
  dataUrl: string | null;
  enabled: boolean;
} {
  const config = useFaviconConfig(true);
  const configEpoch = useSyncExternalStore(
    subscribeFaviconEpoch,
    getFaviconConfigEpoch,
    getFaviconConfigEpoch,
  );
  const cleaned = cleanFaviconDomain(domain);
  const canFetch =
    config.enabled &&
    config.provider !== "off" &&
    isLookupableDomain(cleaned);
  const cacheKey = `${config.provider}:${cleaned}`;

  const [dataUrl, setDataUrl] = useState<string | null>(() => {
    if (!canFetch) return null;
    const cached = getCachedFavicon(cacheKey);
    return cached.hit ? cached.value : null;
  });

  useEffect(() => {
    if (!canFetch) {
      setDataUrl(null);
      return;
    }
    const cached = getCachedFavicon(cacheKey);
    if (cached.hit) {
      setDataUrl(cached.value);
      return;
    }

    let cancelled = false;
    void fetchFaviconDataURL(config.provider, cleaned).then((url) => {
      if (!cancelled) {
        setDataUrl(url);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [canFetch, cacheKey, config.provider, cleaned, configEpoch]);

  return { dataUrl: canFetch ? dataUrl : null, enabled: config.enabled };
}
