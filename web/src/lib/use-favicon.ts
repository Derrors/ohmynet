import { useEffect, useState, useSyncExternalStore } from "react";
import {
  type QueryClient,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { getStoredToken } from "./http-client";
import { isValidIP } from "./device-ip";
import { trafficApi } from "./traffic-api";
import type {
  FaviconConfigView,
  FaviconProvider,
  TrafficSettingsResponse,
} from "./traffic-types";

export const FAVICON_CONFIG_QUERY_KEY = ["traffic", "favicon-config"] as const;
export const FAVICON_CONFIG_STALE_TIME_MS = 60_000;
export const FAVICON_CONFLICT_FAILURE_COOLDOWN_MS = 60_000;
export const FAVICON_MEMORY_MAX_ENTRIES = 200;
export const FAVICON_MEMORY_MAX_BYTES = 4 * 1024 * 1024; // 4 MiB data-URL LRU budget
export const FAVICON_FAILURE_TTL_MS = 60_000; // 60s failure cache TTL (429/5xx never cached)
const FAVICON_FAILURE_MAX_ENTRIES = 500;
const FAVICON_RELOADED_KEYS_MAX = FAVICON_MEMORY_MAX_ENTRIES * 2;

interface FaviconFailureEntry {
  expiresAt: number;
  /** 仅暂停/停用态返回的 403 或临时传输异常标记为恢复时可提前清除；正常 404/400 等保持完整 60s TTL。 */
  retryOnResume: boolean;
}

interface DomainFaviconState {
  cacheKey: string;
  epoch: number;
  dataUrl: string | null;
}

// 有界 LRU 内存缓存 + 短 TTL 失败冷却表 + 并发去重
const faviconDataCache = new Map<string, string>();
let faviconCacheBytes = 0;
const faviconFailureCache = new Map<string, FaviconFailureEntry>();
const faviconInflight = new Map<string, Promise<string | null>>();
let faviconConfigEpoch = 0;
let observedClearPending = false;
let lastObservedConfig: FaviconConfigView | null = null;
let faviconConfigPublishVersion = 0;
let latestPublishedConfig: FaviconConfigView | null = null;
// 当服务商切换、显式清空或暂停恢复推进代次时，记录需用 cache: "reload" 绕过浏览器 24h 私有 HTTP 缓存的代次与已完成重刷的键。
let faviconBrowserReloadEpoch = -1;
const faviconBrowserReloadedKeys = new Set<string>();
const faviconEpochListeners = new Set<() => void>();
// 记录已针对当前代次发起过冲突重验的 epoch，确保同一代次内多行同时 409 或重验未变/失败时最多合并发起一次权威配置重验。
let lastConflictRevalidatedEpoch = -1;
const activeFaviconConfigClients = new Map<QueryClient, number>();
interface ConflictRecoveryState {
  epoch: number;
  /** null 表示该客户端已发起冲突重验尚未成功收敛；数值为失败后基于单调时钟的冷却截止时刻（ms）。 */
  cooldownUntil: number | null;
}

// 当同代冲突重验在已有缓存配置下失败时，TanStack Query 会保留旧 data 并将 query 置为 status="error" 与 isInvalidated=true；
// 按 QueryClient 跟踪尚未结束的冲突恢复及其基于单调时钟的有界冷却截止时刻，
// 将“本代是否已触发过 409 去重”与“当前客户端是否仍处于未结束的冲突恢复”解耦：
// 收到有效配置即清除，避免历史冲突成功后的普通过期重拉失败误入冷却。
const conflictRecoveryByClient = new WeakMap<
  QueryClient,
  ConflictRecoveryState
>();

function readMonotonicNowMs(): number {
  if (
    typeof performance !== "undefined" &&
    typeof performance.now === "function"
  ) {
    return performance.now();
  }
  return Date.now();
}

function isValidFaviconProvider(value: unknown): value is FaviconProvider {
  return value === "off" || value === "faviconim" || value === "google";
}

function isValidFaviconConfigView(value: unknown): value is FaviconConfigView {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (
    typeof candidate.enabled !== "boolean" ||
    !isValidFaviconProvider(candidate.provider)
  ) {
    return false;
  }
  if (
    candidate.cache_clear_pending !== undefined &&
    typeof candidate.cache_clear_pending !== "boolean"
  ) {
    return false;
  }
  return true;
}

function shouldSuppressConflictFailureRefetch(
  queryClient: QueryClient,
  q: {
    state: {
      data: FaviconConfigView | undefined;
      status: string;
      isInvalidated: boolean;
    };
  },
): boolean {
  if (q.state.data === undefined || q.state.data.cache_clear_pending) {
    return false;
  }
  if (q.state.status !== "error" || !q.state.isInvalidated) {
    return false;
  }
  const recovery = conflictRecoveryByClient.get(queryClient);
  if (
    !recovery ||
    recovery.epoch !== faviconConfigEpoch ||
    recovery.cooldownUntil === null
  ) {
    return false;
  }
  return readMonotonicNowMs() < recovery.cooldownUntil;
}

function registerFaviconConfigClient(client: QueryClient): () => void {
  activeFaviconConfigClients.set(
    client,
    (activeFaviconConfigClients.get(client) ?? 0) + 1,
  );
  return () => {
    const next = (activeFaviconConfigClients.get(client) ?? 0) - 1;
    if (next <= 0) {
      activeFaviconConfigClients.delete(client);
    } else {
      activeFaviconConfigClients.set(client, next);
    }
  };
}

function triggerCoalescedConflictRevalidation(conflictEpoch: number) {
  // 仅对仍属于当前请求代次的明确 provider 冲突合并触发一次权威 GET /favicon/config，
  // 防止旧代迟到触发重验、按域名重复拉取或在重验未变/失败时进入循环。
  if (
    faviconConfigEpoch !== conflictEpoch ||
    lastConflictRevalidatedEpoch === conflictEpoch ||
    activeFaviconConfigClients.size === 0
  ) {
    return;
  }
  lastConflictRevalidatedEpoch = conflictEpoch;
  for (const client of activeFaviconConfigClients.keys()) {
    conflictRecoveryByClient.set(client, {
      epoch: conflictEpoch,
      cooldownUntil: null,
    });
    void client.invalidateQueries({ queryKey: FAVICON_CONFIG_QUERY_KEY });
  }
}

function subscribeFaviconEpoch(listener: () => void): () => void {
  faviconEpochListeners.add(listener);
  return () => {
    faviconEpochListeners.delete(listener);
  };
}

function getFaviconConfigEpoch(): number {
  return faviconConfigEpoch;
}

function advanceFaviconConfigEpoch(notify = true): number {
  faviconConfigEpoch += 1;
  if (notify) {
    for (const listener of faviconEpochListeners) {
      listener();
    }
  }
  return faviconConfigEpoch;
}

function markBrowserReloadForEpoch(epoch: number) {
  faviconBrowserReloadEpoch = epoch;
  faviconBrowserReloadedKeys.clear();
}

function recordBrowserReloadedKey(cacheKey: string) {
  if (faviconBrowserReloadedKeys.has(cacheKey)) {
    return;
  }
  faviconBrowserReloadedKeys.add(cacheKey);
  if (faviconBrowserReloadedKeys.size > FAVICON_RELOADED_KEYS_MAX) {
    const oldestKey = faviconBrowserReloadedKeys.values().next().value as
      | string
      | undefined;
    if (oldestKey !== undefined) {
      faviconBrowserReloadedKeys.delete(oldestKey);
    }
  }
}

export function deriveEffectiveFaviconConfig(
  settings: Pick<
    TrafficSettingsResponse,
    "favicon_provider" | "favicon_cache_clear_pending"
  >,
): FaviconConfigView {
  const pending = Boolean(settings.favicon_cache_clear_pending);
  const rawProvider: FaviconProvider = settings.favicon_provider || "off";
  if (pending || rawProvider === "off") {
    return {
      enabled: false,
      provider: "off",
      cache_clear_pending: pending,
    };
  }
  return {
    enabled: true,
    provider: rawProvider,
    cache_clear_pending: false,
  };
}

/**
 * 在流量设置 PUT 成功后，形成「先发布可靠生效配置、再推进代次触发重拉」的客户端一致发布边界：
 * - 当未改变生效服务商且未涉及 off / pending 状态变化（如仅改保留天数）时，不清空内存缓存也不推进代次，保留同 provider 在途请求；
 * - 当发生服务商切换、停用或 pending 状态切换时，先清空内存缓存并同步写入 FAVICON_CONFIG_QUERY_KEY（pending=true 绝不用保存的启用值冒充生效值），
 *   再递增并广播 epoch 且标记新代首次重拉绕过浏览器 24h 私有 HTTP 缓存。
 */
export function syncFaviconConfigFromSettings(
  queryClient: QueryClient,
  prevSettings: TrafficSettingsResponse | undefined,
  updated: TrafficSettingsResponse,
): boolean {
  const prevProvider = prevSettings?.favicon_provider || "off";
  const nextProvider = updated.favicon_provider || "off";
  const prevConfig = queryClient.getQueryData<FaviconConfigView>(
    FAVICON_CONFIG_QUERY_KEY,
  );
  const nextConfig = deriveEffectiveFaviconConfig(updated);

  const shouldResetFaviconCache =
    prevProvider !== nextProvider ||
    nextProvider === "off" ||
    Boolean(prevSettings?.favicon_cache_clear_pending) ||
    Boolean(updated.favicon_cache_clear_pending) ||
    (prevConfig !== undefined &&
      (prevConfig.provider !== nextConfig.provider ||
        prevConfig.enabled !== nextConfig.enabled ||
        Boolean(prevConfig.cache_clear_pending) !==
          Boolean(nextConfig.cache_clear_pending)));

  if (!shouldResetFaviconCache) {
    return false;
  }

  faviconConfigPublishVersion += 1;
  latestPublishedConfig = nextConfig;
  observedClearPending = Boolean(nextConfig.cache_clear_pending);
  lastObservedConfig = nextConfig;
  lastConflictRevalidatedEpoch = -1;
  conflictRecoveryByClient.delete(queryClient);
  faviconDataCache.clear();
  faviconCacheBytes = 0;
  faviconFailureCache.clear();
  faviconInflight.clear();

  const nextEpoch = faviconConfigEpoch + 1;
  markBrowserReloadForEpoch(nextEpoch);
  // 先取消尚未完成的旧配置 GET，再写入权威生效配置并推进代次，
  // 配合 getFaviconConfig 不参与 URL 去重，确保后续重验证一定发出独立新请求且旧 GET 无法倒灌。
  void queryClient.cancelQueries(
    { queryKey: FAVICON_CONFIG_QUERY_KEY },
    { revert: false, silent: true },
  );
  queryClient.setQueryData(FAVICON_CONFIG_QUERY_KEY, nextConfig);
  advanceFaviconConfigEpoch(true);
  return true;
}

export function clearFaviconMemoryCache() {
  // 单调递增而非重置为 0，确保设置保存或清空前已在途的旧代请求永远无法再匹配新代并回写正/负缓存；
  // 同步标记新代首拉绕过浏览器 24h 私有 HTTP 缓存，并通知仍挂载且处于启用状态的消费者按新代做一次有界重拉。
  observedClearPending = false;
  lastObservedConfig = null;
  latestPublishedConfig = null;
  lastConflictRevalidatedEpoch = -1;
  faviconDataCache.clear();
  faviconCacheBytes = 0;
  faviconFailureCache.clear();
  faviconInflight.clear();
  const nextEpoch = faviconConfigEpoch + 1;
  markBrowserReloadForEpoch(nextEpoch);
  advanceFaviconConfigEpoch(true);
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
  expectedEpoch?: number,
): Promise<string | null> {
  const startEpoch = expectedEpoch ?? faviconConfigEpoch;
  if (faviconConfigEpoch !== startEpoch) {
    return null;
  }

  const cacheKey = `${provider}:${domain}`;
  const cached = getCachedFavicon(cacheKey);
  if (cached.hit) {
    return cached.value;
  }

  const existing = faviconInflight.get(cacheKey);
  if (existing) {
    return existing;
  }

  const needsBrowserReload =
    faviconBrowserReloadEpoch === startEpoch &&
    !faviconBrowserReloadedKeys.has(cacheKey);
  const promise: Promise<string | null> = (async () => {
    try {
      const headers = new Headers();
      const token = getStoredToken();
      if (token) {
        headers.set("Authorization", `Bearer ${token}`);
      }
      const init: RequestInit = needsBrowserReload
        ? { headers, cache: "reload" }
        : { headers };
      // 按有效 provider 分区请求 URL，确保新挂载/刷新页即使未经历会话内代次切换也绝不会命中其他服务商的 24h 浏览器缓存；
      // 后端始终按服务端实际生效服务商代理：不匹配时返回 409（no-store），成功时附带 X-Favicon-Provider。
      const res = await fetch(
        `/api/traffic/favicon?domain=${encodeURIComponent(domain)}&provider=${encodeURIComponent(provider)}`,
        init,
      );
      const respProvider = (res.headers.get("X-Favicon-Provider") || "")
        .trim()
        .toLowerCase();
      const cacheControl = (
        res.headers.get("Cache-Control") || ""
      ).toLowerCase();
      const isProviderHeaderMismatch =
        respProvider !== "" && respProvider !== provider;
      const isNoStore = cacheControl.includes("no-store");

      if (!res.ok) {
        if (res.status === 409) {
          // 仅对仍属于当前请求代次且明确声明 favicon_provider_mismatch 的 409，
          // 合并发起一次权威 GET /api/traffic/favicon/config（绝不将错误体 provider 当作出站选择，也不写负缓存）。
          let isExplicitProviderConflict = false;
          try {
            const body = (await res.json()) as { code?: unknown } | null;
            isExplicitProviderConflict =
              body?.code === "favicon_provider_mismatch";
          } catch {
            isExplicitProviderConflict = false;
          }
          if (isExplicitProviderConflict) {
            triggerCoalescedConflictRevalidation(startEpoch);
          }
          return null;
        }
        // 携带不匹配 X-Favicon-Provider 或 Cache-Control: no-store 的错误响应绝不写入正常负缓存。
        if (isProviderHeaderMismatch || isNoStore) {
          return null;
        }
        // 429 与 5xx 绝不记入负缓存；403（暂停/停用态拒绝）标记为 retryOnResume=true，仅在观测到 pending→恢复时清除；
        // 其余 4xx（如正常 404/400）保留至完整 60s TTL；跨代请求绝不回写新代负缓存。
        if (
          res.status !== 429 &&
          res.status < 500 &&
          faviconConfigEpoch === startEpoch
        ) {
          setFailedFavicon(cacheKey, res.status === 403);
        }
        return null;
      }
      if (isProviderHeaderMismatch || isNoStore) {
        // 纵深防御：即使遇到返回 200 但响应头声明其他服务商或 Cache-Control: no-store 的失配响应，
        // 亦直接丢弃，既不写入当前 provider 的 JS LRU 正缓存也不写入负缓存。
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
      if (needsBrowserReload) {
        recordBrowserReloadedKey(cacheKey);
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
  const queryClient = useQueryClient();
  useEffect(() => {
    if (!enabled) {
      return;
    }
    return registerFaviconConfigClient(queryClient);
  }, [enabled, queryClient]);

  const query = useQuery({
    queryKey: FAVICON_CONFIG_QUERY_KEY,
    queryFn: async ({ signal }) => {
      const reqEpoch = faviconConfigEpoch;
      const reqPublishVersion = faviconConfigPublishVersion;
      let next: FaviconConfigView;
      try {
        const raw: unknown = await trafficApi.getFaviconConfig(signal);
        if (signal.aborted) {
          throw new Error("Favicon config fetch aborted");
        }
        if (faviconConfigPublishVersion !== reqPublishVersion) {
          // 本次 GET 在途期间本地设置保存已同步发布了更新的权威生效配置，不倒灌回旧值或覆盖为错误态。
          if (latestPublishedConfig) {
            return latestPublishedConfig;
          }
        }
        if (!isValidFaviconConfigView(raw)) {
          throw new Error("Invalid favicon config response");
        }
        next = raw;
      } catch (err) {
        // 仅针对当前客户端存在未结束同代冲突恢复且已有缓存配置时的非中止失败登记单调冷却，
        // 避免新挂载行观察者绕过 409 合并守卫按行重发 GET /api/traffic/favicon/config；
        // 无缓存首次加载错误、历史冲突已成功收敛后的普通重拉错误与非冲突错误均不进入冷却。
        if (!signal.aborted && faviconConfigEpoch === reqEpoch) {
          const recovery = conflictRecoveryByClient.get(queryClient);
          if (recovery && recovery.epoch === reqEpoch) {
            if (
              queryClient.getQueryData<FaviconConfigView>(
                FAVICON_CONFIG_QUERY_KEY,
              ) !== undefined
            ) {
              conflictRecoveryByClient.set(queryClient, {
                epoch: reqEpoch,
                cooldownUntil:
                  readMonotonicNowMs() + FAVICON_CONFLICT_FAILURE_COOLDOWN_MS,
              });
            } else {
              conflictRecoveryByClient.delete(queryClient);
            }
          }
        }
        throw err;
      }
      const activeRecovery = conflictRecoveryByClient.get(queryClient);
      if (activeRecovery && activeRecovery.epoch === reqEpoch) {
        conflictRecoveryByClient.delete(queryClient);
      }
      const prevObserved =
        lastObservedConfig ??
        queryClient.getQueryData<FaviconConfigView>(FAVICON_CONFIG_QUERY_KEY) ??
        null;
      lastObservedConfig = next;
      if (next.cache_clear_pending) {
        observedClearPending = true;
        // 观测到待清理/暂挂态时立即清除正内存缓存，防止期间已发生物理清理后恢复同 provider 时由旧正缓存短路。
        faviconDataCache.clear();
        faviconCacheBytes = 0;
        if (prevObserved?.enabled) {
          faviconInflight.clear();
          const nextEpoch = advanceFaviconConfigEpoch(false);
          markBrowserReloadForEpoch(nextEpoch);
        }
      } else if (observedClearPending) {
        observedClearPending = false;
        faviconInflight.clear();
        // 无论收敛为正式关闭还是恢复启用（含同一 provider），均必须清空正内存缓存，避免已物理清理的旧图短路新拉取。
        faviconDataCache.clear();
        faviconCacheBytes = 0;
        if (!next.enabled || next.provider === "off") {
          // 正式关闭收敛：同时清空失败缓存，不留存已停用期间的旧数据。
          faviconFailureCache.clear();
        } else {
          // 从已观测暂停态恢复启用：仅清除暂停期留下的 403 与临时传输异常负缓存，保留恢复前已存在的正常 404/400 至其 60s TTL。
          clearRetryablePauseFailures();
        }
        const nextEpoch = advanceFaviconConfigEpoch(false);
        markBrowserReloadForEpoch(nextEpoch);
      } else if (
        prevObserved &&
        (prevObserved.provider !== next.provider ||
          prevObserved.enabled !== next.enabled)
      ) {
        // 其他标签页或外部切换了服务商/关闭代理：清空正内存缓存与在途请求，并要求新代首拉绕过浏览器 24h 旧缓存。
        faviconDataCache.clear();
        faviconCacheBytes = 0;
        faviconInflight.clear();
        if (!next.enabled || next.provider === "off") {
          faviconFailureCache.clear();
        }
        const nextEpoch = advanceFaviconConfigEpoch(false);
        markBrowserReloadForEpoch(nextEpoch);
      }
      return next;
    },
    enabled,
    staleTime: FAVICON_CONFIG_STALE_TIME_MS,
    refetchOnMount: (q) => !shouldSuppressConflictFailureRefetch(queryClient, q),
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
 * - 同一域名在同一 provider 下做并发去重 + 有界 LRU 内存缓存 + 短 TTL 失败冷却；
 * - 渲染状态与 (cacheKey, configEpoch) 强绑定：切换服务商、清空缓存或更换域名时立即清掉旧图，绝不在新图慢响应期间残留旧图。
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

  const [state, setState] = useState<DomainFaviconState>(() => {
    if (!canFetch) {
      return { cacheKey, epoch: configEpoch, dataUrl: null };
    }
    const cached = getCachedFavicon(cacheKey);
    return {
      cacheKey,
      epoch: configEpoch,
      dataUrl: cached.hit ? cached.value : null,
    };
  });

  // 同步按当前 (cacheKey, configEpoch) 结算返回值，杜绝切换服务商/清空代次瞬间残留旧图。
  let resolvedDataUrl: string | null = null;
  if (canFetch) {
    if (state.cacheKey === cacheKey && state.epoch === configEpoch) {
      resolvedDataUrl = state.dataUrl;
    } else {
      const cached = getCachedFavicon(cacheKey);
      resolvedDataUrl = cached.hit ? cached.value : null;
    }
  }

  useEffect(() => {
    if (!canFetch) {
      setState((prev) =>
        prev.cacheKey === cacheKey &&
        prev.epoch === configEpoch &&
        prev.dataUrl === null
          ? prev
          : { cacheKey, epoch: configEpoch, dataUrl: null },
      );
      return;
    }
    const cached = getCachedFavicon(cacheKey);
    if (cached.hit) {
      setState((prev) =>
        prev.cacheKey === cacheKey &&
        prev.epoch === configEpoch &&
        prev.dataUrl === cached.value
          ? prev
          : { cacheKey, epoch: configEpoch, dataUrl: cached.value },
      );
      return;
    }

    setState((prev) =>
      prev.cacheKey === cacheKey &&
      prev.epoch === configEpoch &&
      prev.dataUrl === null
        ? prev
        : { cacheKey, epoch: configEpoch, dataUrl: null },
    );

    let cancelled = false;
    void fetchFaviconDataURL(config.provider, cleaned, configEpoch).then(
      (url) => {
        if (!cancelled && getFaviconConfigEpoch() === configEpoch) {
          setState({ cacheKey, epoch: configEpoch, dataUrl: url });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [canFetch, cacheKey, config.provider, cleaned, configEpoch]);

  return { dataUrl: resolvedDataUrl, enabled: config.enabled };
}
