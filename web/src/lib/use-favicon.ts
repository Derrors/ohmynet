import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getStoredToken } from "./api";
import { isValidIP } from "./device-ip";
import { trafficApi } from "./traffic-api";
import type { FaviconConfigView, FaviconProvider } from "./traffic-types";

export const FAVICON_CONFIG_QUERY_KEY = ["traffic", "favicon-config"] as const;

// 模块级内存缓存与并发去重，防止列表页重复拉取相同域名图标（M2b 审阅要求）
const faviconDataCache = new Map<string, string | null>();
const faviconInflight = new Map<string, Promise<string | null>>();

export function clearFaviconMemoryCache() {
  faviconDataCache.clear();
  faviconInflight.clear();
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
    domain.endsWith(".localhost")
  ) {
    return false;
  }
  return /^[a-z0-9.-]+$/.test(domain);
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

async function fetchFaviconDataURL(
  provider: FaviconProvider,
  domain: string,
): Promise<string | null> {
  const cacheKey = `${provider}:${domain}`;
  if (faviconDataCache.has(cacheKey)) {
    return faviconDataCache.get(cacheKey) ?? null;
  }

  const existing = faviconInflight.get(cacheKey);
  if (existing) {
    return existing;
  }

  const promise = (async () => {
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
        faviconDataCache.set(cacheKey, null);
        return null;
      }
      const ct = (res.headers.get("Content-Type") || "").toLowerCase();
      if (!ct.startsWith("image/")) {
        faviconDataCache.set(cacheKey, null);
        return null;
      }
      const blob = await res.blob();
      if (!blob || blob.size === 0) {
        faviconDataCache.set(cacheKey, null);
        return null;
      }
      const dataUrl = await blobToDataURL(blob);
      faviconDataCache.set(cacheKey, dataUrl);
      return dataUrl;
    } catch {
      faviconDataCache.set(cacheKey, null);
      return null;
    } finally {
      faviconInflight.delete(cacheKey);
    }
  })();

  faviconInflight.set(cacheKey, promise);
  return promise;
}

const DEFAULT_FAVICON_CONFIG: FaviconConfigView = {
  enabled: false,
  provider: "off",
};

/**
 * 查询只读的网站图标开关配置（RequireUser，viewer 可读，零出网）。
 */
export function useFaviconConfig(enabled = true) {
  const query = useQuery({
    queryKey: FAVICON_CONFIG_QUERY_KEY,
    queryFn: () => trafficApi.getFaviconConfig(),
    enabled,
    staleTime: 60_000,
    retry: false,
  });

  return query.data ?? DEFAULT_FAVICON_CONFIG;
}

/**
 * 为单个域名返回后端代理并转为 data: URI 的图标地址。
 * - 默认关闭（enabled=false）时绝不发任何 /api/traffic/favicon 请求；
 * - 同一域名在同一 provider 下做并发去重 + 内存缓存。
 */
export function useDomainFavicon(domain: string): {
  dataUrl: string | null;
  enabled: boolean;
} {
  const config = useFaviconConfig(true);
  const cleaned = cleanFaviconDomain(domain);
  const canFetch =
    config.enabled &&
    config.provider !== "off" &&
    isLookupableDomain(cleaned);
  const cacheKey = `${config.provider}:${cleaned}`;

  const [dataUrl, setDataUrl] = useState<string | null>(() =>
    canFetch && faviconDataCache.has(cacheKey)
      ? (faviconDataCache.get(cacheKey) ?? null)
      : null,
  );

  useEffect(() => {
    if (!canFetch) {
      setDataUrl(null);
      return;
    }
    if (faviconDataCache.has(cacheKey)) {
      setDataUrl(faviconDataCache.get(cacheKey) ?? null);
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
  }, [canFetch, cacheKey, config.provider, cleaned]);

  return { dataUrl: canFetch ? dataUrl : null, enabled: config.enabled };
}
