/*
 * Ported and adapted from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/api.ts
 * Adapted: maps 1-to-1 function names onto ohmynet's /api/traffic/*,
 * /api/mihomo/*, and /api/devices endpoints with Bearer JWT auth.
 */

import { APIError, getStoredToken } from "./api";
import { parseApiTimestamp } from "./utils";
import type {
  CountryStats,
  DeviceCreateInput,
  DeviceDTO,
  DevicesListResponse,
  DeviceStats,
  DeviceUpdateInput,
  DomainStats,
  FaviconConfigView,
  GatewayProvider,
  GatewayProviderProxy,
  GatewayProvidersResponse,
  GatewayProxiesResponse,
  GatewayRule,
  GatewayRulesResponse,
  GlobalStatsSummary,
  HourlyStats,
  InboundExposuresResponse,
  InboundGranularity,
  InboundRoutesResponse,
  InboundSummaryResponse,
  InboundTrendResponse,
  InboundTrendScope,
  InboundTunnelsResponse,
  InboundWindowPreset,
  IPStats,
  MihomoInstanceDTO,
  MihomoInstanceInput,
  MihomoTestResult,
  ProxyStats,
  ProxyTrafficStats,
  RuleChainFlowAll,
  RuleProxyMapping,
  RuleStats,
  StatsSummary,
  TimeRange,
  TrafficSettings,
  TrafficSettingsResponse,
  TrafficStatusResponse,
  TrafficTrendPoint,
  WSTicketResponse,
} from "./traffic-types";

export type {
  TimeRange,
  GatewayProvider,
  GatewayProviderProxy,
  GatewayProvidersResponse,
  GatewayProxiesResponse,
  GatewayRule,
  GatewayRulesResponse,
};

const DETAIL_FETCH_LIMIT = 5000;
const inflightGetRequests = new Map<string, Promise<unknown>>();

function buildUrl(
  base: string,
  params: Record<string, string | number | boolean | undefined>,
): string {
  const searchParams = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== "") {
      searchParams.set(key, String(value));
    }
  });
  const query = searchParams.toString();
  return query ? `${base}?${query}` : base;
}

function parseRetryAfterHeader(res: Response): number | undefined {
  const raw = res.headers.get("Retry-After");
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) {
    const sec = Number.parseInt(trimmed, 10);
    return Number.isFinite(sec) && sec > 0 ? sec : undefined;
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    const delta = Math.ceil((parsedDate - Date.now()) / 1000);
    return delta > 0 ? delta : undefined;
  }
  return undefined;
}

async function fetchJson<T>(
  url: string,
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" = "GET",
  body?: unknown,
): Promise<T> {
  if (method === "GET") {
    const inflight = inflightGetRequests.get(url);
    if (inflight) {
      return inflight as Promise<T>;
    }
  }

  const headers = new Headers();
  const token = getStoredToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const init: RequestInit = { method, headers };
  if (body !== undefined && method !== "GET") {
    headers.set("Content-Type", "application/json");
    init.body = JSON.stringify(body);
  }

  const requestPromise = (async () => {
    const res = await fetch(url, init);
    if (res.status === 204) {
      return undefined as T;
    }

    const text = await res.text();
    let parsed: Record<string, unknown> | null = null;
    if (text) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = null;
      }
    }

    if (!res.ok) {
      if (res.status === 401 && typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
      }
      const msg =
        (parsed && typeof parsed.message === "string" && parsed.message) ||
        (parsed && typeof parsed.error === "string" && parsed.error) ||
        res.statusText ||
        `HTTP ${res.status}`;
      const retryAfter = parseRetryAfterHeader(res);
      throw new APIError(msg, res.status, retryAfter, parsed ?? undefined);
    }

    return (parsed ?? {}) as T;
  })();

  if (method === "GET") {
    inflightGetRequests.set(url, requestPromise as Promise<unknown>);
  }

  try {
    return await requestPromise;
  } finally {
    if (method === "GET") {
      inflightGetRequests.delete(url);
    }
  }
}

export const trafficApi = {
  // ---------- Traffic stats (1-to-1 with neko-master lib/api.ts) ----------

  getSummary: (instance?: string, range?: TimeRange) =>
    fetchJson<StatsSummary>(
      buildUrl("/api/traffic/summary", {
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getGlobal: () => fetchJson<GlobalStatsSummary>("/api/traffic/global"),

  getDomains: (
    instance?: string,
    opts?: {
      offset?: number;
      limit?: number;
      sortBy?: string;
      sortOrder?: string;
      search?: string;
      own_service?: boolean;
      start?: string;
      end?: string;
    },
  ) =>
    fetchJson<{ data: DomainStats[]; total: number }>(
      buildUrl("/api/traffic/domains", { instance, ...opts }),
    ),

  getIPs: (
    instance?: string,
    opts?: {
      offset?: number;
      limit?: number;
      sortBy?: string;
      sortOrder?: string;
      search?: string;
      start?: string;
      end?: string;
    },
  ) =>
    fetchJson<{ data: IPStats[]; total: number }>(
      buildUrl("/api/traffic/ips", { instance, ...opts }),
    ),

  getProxies: (instance?: string, limit = 50, range?: TimeRange) =>
    fetchJson<ProxyStats[]>(
      buildUrl("/api/traffic/proxies", {
        instance,
        limit,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRules: (instance?: string, limit = 50, range?: TimeRange) =>
    fetchJson<RuleStats[]>(
      buildUrl("/api/traffic/rules", {
        instance,
        limit,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getCountries: (instance?: string, limit = 50, range?: TimeRange) =>
    fetchJson<CountryStats[]>(
      buildUrl("/api/traffic/countries", {
        instance,
        limit,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getHourly: (instance?: string, hours = 24, range?: TimeRange) =>
    fetchJson<HourlyStats[]>(
      buildUrl("/api/traffic/hourly", {
        instance,
        hours,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getTrafficTrendAggregated: (
    instance?: string,
    minutes = 30,
    bucketMinutes = 1,
    range?: TimeRange,
    tzOffsetMinutes?: number,
  ) =>
    fetchJson<TrafficTrendPoint[]>(
      buildUrl("/api/traffic/trend/aggregated", {
        instance,
        minutes,
        bucketMinutes,
        tzOffsetMinutes: bucketMinutes >= 1440 ? tzOffsetMinutes : undefined,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getDomainProxyStats: (
    domain: string,
    instance?: string,
    range?: TimeRange,
    sourceIP?: string,
    sourceChain?: string,
  ) =>
    fetchJson<ProxyTrafficStats[]>(
      buildUrl("/api/traffic/domains/proxy-stats", {
        domain,
        instance,
        start: range?.start,
        end: range?.end,
        sourceIP,
        sourceChain,
      }),
    ),

  getDomainIPDetails: (
    domain: string,
    instance?: string,
    range?: TimeRange,
    sourceIP?: string,
    sourceChain?: string,
  ) =>
    fetchJson<IPStats[]>(
      buildUrl("/api/traffic/domains/ip-details", {
        domain,
        instance,
        start: range?.start,
        end: range?.end,
        sourceIP,
        sourceChain,
      }),
    ),

  getIPProxyStats: (
    ip: string,
    instance?: string,
    range?: TimeRange,
    sourceIP?: string,
    sourceChain?: string,
  ) =>
    fetchJson<ProxyTrafficStats[]>(
      buildUrl("/api/traffic/ips/proxy-stats", {
        ip,
        instance,
        start: range?.start,
        end: range?.end,
        sourceIP,
        sourceChain,
      }),
    ),

  getIPDomainDetails: (
    ip: string,
    instance?: string,
    range?: TimeRange,
    sourceIP?: string,
    limit = DETAIL_FETCH_LIMIT,
    sourceChain?: string,
  ) =>
    fetchJson<DomainStats[]>(
      buildUrl("/api/traffic/ips/domain-details", {
        ip,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
        sourceIP,
        sourceChain,
      }),
    ),

  getProxyDomains: (
    chain: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<DomainStats[]>(
      buildUrl("/api/traffic/proxies/domains", {
        chain,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getProxyIPs: (
    chain: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<IPStats[]>(
      buildUrl("/api/traffic/proxies/ips", {
        chain,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getDevices: (instance?: string, limit = 50, range?: TimeRange) =>
    fetchJson<DeviceStats[]>(
      buildUrl("/api/traffic/devices", {
        instance,
        limit,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getDeviceDomains: (
    sourceIP: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<DomainStats[]>(
      buildUrl("/api/traffic/devices/domains", {
        sourceIP,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getDeviceIPs: (
    sourceIP: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<IPStats[]>(
      buildUrl("/api/traffic/devices/ips", {
        sourceIP,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleDomains: (
    rule: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<DomainStats[]>(
      buildUrl("/api/traffic/rules/domains", {
        rule,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleIPs: (
    rule: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<IPStats[]>(
      buildUrl("/api/traffic/rules/ips", {
        rule,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleDomainProxyStats: (
    rule: string,
    domain: string,
    instance?: string,
    range?: TimeRange,
  ) =>
    fetchJson<ProxyTrafficStats[]>(
      buildUrl("/api/traffic/rules/domains/proxy-stats", {
        rule,
        domain,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleDomainIPDetails: (
    rule: string,
    domain: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<IPStats[]>(
      buildUrl("/api/traffic/rules/domains/ip-details", {
        rule,
        domain,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleIPProxyStats: (
    rule: string,
    ip: string,
    instance?: string,
    range?: TimeRange,
  ) =>
    fetchJson<ProxyTrafficStats[]>(
      buildUrl("/api/traffic/rules/ips/proxy-stats", {
        rule,
        ip,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleIPDomainDetails: (
    rule: string,
    ip: string,
    instance?: string,
    range?: TimeRange,
    limit = DETAIL_FETCH_LIMIT,
  ) =>
    fetchJson<DomainStats[]>(
      buildUrl("/api/traffic/rules/ips/domain-details", {
        rule,
        ip,
        limit,
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getAllRuleChainFlows: (instance?: string, range?: TimeRange) =>
    fetchJson<RuleChainFlowAll>(
      buildUrl("/api/traffic/rules/chain-flow-all", {
        instance,
        start: range?.start,
        end: range?.end,
      }),
    ),

  getRuleProxyMap: (instance?: string) =>
    fetchJson<RuleProxyMapping[]>(
      buildUrl("/api/traffic/rule-proxy-map", { instance }),
    ),

  // ---------- Gateway read-only proxy (M2b §6) ----------

  getGatewayProviders: (instanceId: string) =>
    fetchJson<GatewayProvidersResponse>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/gateway/providers/proxies`,
    ),

  getGatewayRules: (instanceId: string) =>
    fetchJson<GatewayRulesResponse>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/gateway/rules`,
    ),

  getGatewayProxies: (instanceId: string) =>
    fetchJson<GatewayProxiesResponse>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/gateway/proxies`,
    ),

  // ---------- WS ticket & Favicon config ----------

  issueWSTicket: () =>
    fetchJson<WSTicketResponse>("/api/traffic/ws-ticket", "POST", {}),

  getFaviconConfig: () =>
    fetchJson<FaviconConfigView>("/api/traffic/favicon/config"),

  // ---------- Mihomo instances (/api/mihomo/instances) ----------

  listMihomoInstances: () =>
    fetchJson<{ items: MihomoInstanceDTO[] }>("/api/mihomo/instances"),

  createMihomoInstance: (body: MihomoInstanceInput) =>
    fetchJson<MihomoInstanceDTO>("/api/mihomo/instances", "POST", body),

  updateMihomoInstance: (id: string, body: MihomoInstanceInput) =>
    fetchJson<MihomoInstanceDTO>(
      `/api/mihomo/instances/${encodeURIComponent(id)}`,
      "PUT",
      body,
    ),

  deleteMihomoInstance: (id: string, deleteTraffic = false) =>
    fetchJson<void>(
      buildUrl(`/api/mihomo/instances/${encodeURIComponent(id)}`, {
        delete_traffic: deleteTraffic ? "true" : "false",
      }),
      "DELETE",
    ),

  testMihomoInstance: (id: string) =>
    fetchJson<MihomoTestResult>(
      `/api/mihomo/instances/${encodeURIComponent(id)}/test`,
      "POST",
      {},
    ),

  // ---------- Traffic / GeoIP / Retention / Status (admin-only) ----------

  getTrafficSettings: () =>
    fetchJson<TrafficSettingsResponse>("/api/traffic/settings"),

  updateTrafficSettings: (body: Partial<TrafficSettings>) =>
    fetchJson<TrafficSettingsResponse>("/api/traffic/settings", "PUT", body),

  downloadGeoIP: () =>
    fetchJson<{ status: string; geoip_status?: unknown; message?: string }>(
      "/api/traffic/geoip/download",
      "POST",
      {},
    ),

  getTrafficStatus: () =>
    fetchJson<TrafficStatusResponse>("/api/traffic/status"),

  // ---------- Managed Devices (/api/devices, M2b §4) ----------

  listManagedDevices: () => fetchJson<DevicesListResponse>("/api/devices"),

  getManagedDevice: (id: string) =>
    fetchJson<DeviceDTO>(`/api/devices/${encodeURIComponent(id)}`),

  createManagedDevice: (body: DeviceCreateInput) =>
    fetchJson<DeviceDTO>("/api/devices", "POST", body),

  updateManagedDevice: (id: string, body: DeviceUpdateInput) =>
    fetchJson<DeviceDTO>(
      `/api/devices/${encodeURIComponent(id)}`,
      "PATCH",
      body,
    ),

  deleteManagedDevice: (id: string) =>
    fetchJson<void>(`/api/devices/${encodeURIComponent(id)}`, "DELETE"),

  // ---------- Inbound Traffic (/api/traffic/inbound/*, M7 D5) ----------

  getInboundSummary: (params?: {
    window?: InboundWindowPreset;
    start?: string;
    end?: string;
    granularity?: InboundGranularity;
  }) =>
    fetchJson<InboundSummaryResponse>(
      buildUrl("/api/traffic/inbound/summary", {
        window: params?.window,
        start: params?.start,
        end: params?.end,
        granularity: params?.granularity,
      }),
    ),

  getInboundTrend: (params?: {
    scope?: InboundTrendScope;
    id?: string;
    listener?: string;
    window?: InboundWindowPreset;
    start?: string;
    end?: string;
    granularity?: InboundGranularity;
  }) =>
    fetchJson<InboundTrendResponse>(
      buildUrl("/api/traffic/inbound/trend", {
        scope: params?.scope,
        id: params?.id,
        listener: params?.listener,
        window: params?.window,
        start: params?.start,
        end: params?.end,
        granularity: params?.granularity,
      }),
    ),

  getInboundRoutes: (params?: {
    route_id?: string;
    exposure_id?: string;
    listener?: string;
    window?: InboundWindowPreset;
    start?: string;
    end?: string;
    granularity?: InboundGranularity;
    include_unmatched?: boolean;
    limit?: number;
  }) =>
    fetchJson<InboundRoutesResponse>(
      buildUrl("/api/traffic/inbound/routes", {
        route_id: params?.route_id,
        exposure_id: params?.exposure_id,
        listener: params?.listener,
        window: params?.window,
        start: params?.start,
        end: params?.end,
        granularity: params?.granularity,
        include_unmatched:
          params?.include_unmatched === undefined
            ? undefined
            : params.include_unmatched
              ? "true"
              : "false",
        limit: params?.limit,
      }),
    ),

  getInboundExposures: (params?: {
    exposure_id?: string;
    window?: InboundWindowPreset;
    start?: string;
    end?: string;
    granularity?: InboundGranularity;
    limit?: number;
  }) =>
    fetchJson<InboundExposuresResponse>(
      buildUrl("/api/traffic/inbound/exposures", {
        exposure_id: params?.exposure_id,
        window: params?.window,
        start: params?.start,
        end: params?.end,
        granularity: params?.granularity,
        limit: params?.limit,
      }),
    ),

  getInboundTunnels: (params?: {
    server_id?: string;
    proxy_name?: string;
    window?: InboundWindowPreset;
    start?: string;
    end?: string;
    granularity?: InboundGranularity;
    limit?: number;
  }) =>
    fetchJson<InboundTunnelsResponse>(
      buildUrl("/api/traffic/inbound/tunnels", {
        server_id: params?.server_id,
        proxy_name: params?.proxy_name,
        window: params?.window,
        start: params?.start,
        end: params?.end,
        granularity: params?.granularity,
        limit: params?.limit,
      }),
    ),
};

export interface InboundChartPoint {
  time: string;
  bytesIn: number;
  bytesOut: number;
  count: number;
}

const MAX_FILLED_INBOUND_BUCKETS = 2000;

/**
 * 按 granularity 与 [start, end] 补齐缺失的零值时间桶（M7 R1 M4）。
 * 原始点为空时返回空数组；只要存在非空桶，就补齐中间零桶，避免稀疏访问在图表上连成虚假连续曲线。
 */
export function fillInboundTrendBuckets(
  points: InboundChartPoint[],
  startRaw: string | undefined,
  endRaw: string | undefined,
  granularity: InboundGranularity,
): InboundChartPoint[] {
  if (points.length === 0) return [];

  const stepMs = granularity === "hourly" ? 3_600_000 : 60_000;
  const align = (ms: number) => Math.floor(ms / stepMs) * stepMs;

  const byBucket = new Map<number, InboundChartPoint>();
  let minPointMs = Number.POSITIVE_INFINITY;
  let maxPointMs = Number.NEGATIVE_INFINITY;

  for (const p of points) {
    const t = parseApiTimestamp(p.time).getTime();
    if (Number.isNaN(t)) continue;
    const bucket = align(t);
    if (bucket < minPointMs) minPointMs = bucket;
    if (bucket > maxPointMs) maxPointMs = bucket;
    const prev = byBucket.get(bucket);
    if (prev) {
      prev.bytesIn += p.bytesIn;
      prev.bytesOut += p.bytesOut;
      prev.count += p.count;
    } else {
      byBucket.set(bucket, {
        time: new Date(bucket).toISOString(),
        bytesIn: p.bytesIn,
        bytesOut: p.bytesOut,
        count: p.count,
      });
    }
  }

  if (byBucket.size === 0) return [];

  const parsedStart = startRaw
    ? parseApiTimestamp(startRaw).getTime()
    : Number.NaN;
  const parsedEnd = endRaw ? parseApiTimestamp(endRaw).getTime() : Number.NaN;
  const startBucket = Number.isNaN(parsedStart)
    ? minPointMs
    : Math.min(align(parsedStart), minPointMs);
  const endBucket = Number.isNaN(parsedEnd)
    ? maxPointMs
    : Math.max(align(parsedEnd), maxPointMs);

  const totalBuckets = Math.floor((endBucket - startBucket) / stepMs) + 1;
  if (totalBuckets <= 0 || totalBuckets > MAX_FILLED_INBOUND_BUCKETS) {
    return [...byBucket.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, v]) => v);
  }

  const out: InboundChartPoint[] = [];
  for (let ts = startBucket; ts <= endBucket; ts += stepMs) {
    const existing = byBucket.get(ts);
    if (existing) {
      out.push(existing);
    } else {
      out.push({
        time: new Date(ts).toISOString(),
        bytesIn: 0,
        bytesOut: 0,
        count: 0,
      });
    }
  }
  return out;
}

/**
 * 判断入站预设时间窗口是否在当前配置的保留天数内（M7 R1 M2）。
 * 未拿到保留天数时放行；拿到后按 retention_hourly_days 置灰超限选项。
 */
export function isInboundWindowAllowed(
  window: InboundWindowPreset,
  retentionHourlyDays?: number,
): boolean {
  if (!retentionHourlyDays || retentionHourlyDays <= 0) return true;
  const requiredDays = window === "30d" ? 30 : window === "7d" ? 7 : 1;
  return requiredDays <= retentionHourlyDays;
}

// Helper functions ported from neko-master lib/api.ts
export function getPresetTimeRange(
  preset: "1m" | "5m" | "15m" | "30m" | "1h" | "7d" | "30d" | "24h" | "today",
): TimeRange {
  const now = new Date();
  const end = new Date(now);
  end.setMilliseconds(0);
  end.setSeconds(0);

  const getStartOfToday = () => {
    const d = new Date(now);
    d.setHours(0, 0, 0, 0);
    return d;
  };

  let start: Date;

  switch (preset) {
    case "1m":
      start = new Date(end);
      start.setMinutes(start.getMinutes() - 1);
      break;
    case "5m":
      start = new Date(end);
      start.setMinutes(start.getMinutes() - 5);
      break;
    case "15m":
      start = new Date(end);
      start.setMinutes(start.getMinutes() - 15);
      break;
    case "30m":
      start = new Date(end);
      start.setMinutes(start.getMinutes() - 30);
      break;
    case "1h":
      start = new Date(end);
      start.setHours(start.getHours() - 1);
      break;
    case "7d":
      start = new Date(end);
      start.setDate(start.getDate() - 7);
      break;
    case "30d":
      start = new Date(end);
      start.setDate(start.getDate() - 30);
      break;
    case "24h":
      start = new Date(end);
      start.setHours(start.getHours() - 24);
      break;
    case "today":
      start = getStartOfToday();
      break;
    default:
      start = new Date(end);
      start.setHours(start.getHours() - 24);
  }

  return {
    start: start.toISOString(),
    end: end.toISOString(),
  };
}

export function formatDateTimeForInput(date: Date): string {
  return date.toISOString().slice(0, 16);
}
