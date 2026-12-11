/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/stats-query-keys.ts
 * Adapted: uses string instanceId instead of numeric backendId.
 */

import type { TimeRange } from "./traffic-types";

type PaginatedQueryParams = {
  offset?: number;
  limit?: number;
  sortBy?: string;
  sortOrder?: string;
  search?: string;
  ownServiceOnly?: boolean;
};

function normalizeRange(range?: TimeRange) {
  return {
    start: range?.start ?? "",
    end: range?.end ?? "",
  };
}

export function getSummaryQueryKey(instanceId?: string, range?: TimeRange) {
  return [
    "stats",
    "summary",
    {
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getCountriesQueryKey(
  instanceId?: string,
  limit = 50,
  range?: TimeRange,
) {
  return [
    "stats",
    "countries",
    {
      instanceId: instanceId ?? null,
      limit,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getDevicesQueryKey(
  instanceId?: string,
  limit = 50,
  range?: TimeRange,
) {
  return [
    "stats",
    "devices",
    {
      instanceId: instanceId ?? null,
      limit,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getProxiesQueryKey(
  instanceId?: string,
  limit = 50,
  range?: TimeRange,
) {
  return [
    "stats",
    "proxies",
    {
      instanceId: instanceId ?? null,
      limit,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getRulesQueryKey(
  instanceId?: string,
  limit = 50,
  range?: TimeRange,
) {
  return [
    "stats",
    "rules",
    {
      instanceId: instanceId ?? null,
      limit,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getTrafficTrendQueryKey(
  instanceId?: string,
  minutes = 30,
  bucketMinutes = 1,
  range?: TimeRange,
  tzOffsetMinutes?: number,
) {
  return [
    "stats",
    "traffic-trend",
    {
      instanceId: instanceId ?? null,
      minutes,
      bucketMinutes,
      tzOffsetMinutes: bucketMinutes >= 1440 ? (tzOffsetMinutes ?? 0) : 0,
      ...normalizeRange(range),
    },
  ] as const;
}

type DetailScope = {
  sourceIP?: string;
  sourceChain?: string;
  rule?: string;
};

export function getDomainProxyStatsQueryKey(
  domain: string | null,
  instanceId?: string,
  range?: TimeRange,
  scope?: DetailScope,
) {
  return [
    "stats",
    "domain-proxy-stats",
    {
      domain: domain ?? "",
      instanceId: instanceId ?? null,
      sourceIP: scope?.sourceIP ?? "",
      sourceChain: scope?.sourceChain ?? "",
      rule: scope?.rule ?? "",
      ...normalizeRange(range),
    },
  ] as const;
}

export function getDomainIPDetailsQueryKey(
  domain: string | null,
  instanceId?: string,
  range?: TimeRange,
  scope?: DetailScope,
) {
  return [
    "stats",
    "domain-ip-details",
    {
      domain: domain ?? "",
      instanceId: instanceId ?? null,
      sourceIP: scope?.sourceIP ?? "",
      sourceChain: scope?.sourceChain ?? "",
      rule: scope?.rule ?? "",
      ...normalizeRange(range),
    },
  ] as const;
}

export function getIPProxyStatsQueryKey(
  ip: string | null,
  instanceId?: string,
  range?: TimeRange,
  scope?: DetailScope,
) {
  return [
    "stats",
    "ip-proxy-stats",
    {
      ip: ip ?? "",
      instanceId: instanceId ?? null,
      sourceIP: scope?.sourceIP ?? "",
      sourceChain: scope?.sourceChain ?? "",
      rule: scope?.rule ?? "",
      ...normalizeRange(range),
    },
  ] as const;
}

export function getIPDomainDetailsQueryKey(
  ip: string | null,
  instanceId?: string,
  range?: TimeRange,
  scope?: DetailScope,
) {
  return [
    "stats",
    "ip-domain-details",
    {
      ip: ip ?? "",
      instanceId: instanceId ?? null,
      sourceIP: scope?.sourceIP ?? "",
      sourceChain: scope?.sourceChain ?? "",
      rule: scope?.rule ?? "",
      ...normalizeRange(range),
    },
  ] as const;
}

export function getDomainsQueryKey(
  instanceId?: string,
  params?: PaginatedQueryParams,
  range?: TimeRange,
) {
  return [
    "stats",
    "domains",
    {
      instanceId: instanceId ?? null,
      offset: params?.offset ?? 0,
      limit: params?.limit ?? 10,
      sortBy: params?.sortBy ?? "totalDownload",
      sortOrder: params?.sortOrder ?? "desc",
      search: params?.search ?? "",
      ownServiceOnly: params?.ownServiceOnly ?? false,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getIPsQueryKey(
  instanceId?: string,
  params?: PaginatedQueryParams,
  range?: TimeRange,
) {
  return [
    "stats",
    "ips",
    {
      instanceId: instanceId ?? null,
      offset: params?.offset ?? 0,
      limit: params?.limit ?? 10,
      sortBy: params?.sortBy ?? "totalDownload",
      sortOrder: params?.sortOrder ?? "desc",
      search: params?.search ?? "",
      ...normalizeRange(range),
    },
  ] as const;
}

export function getProxyDomainsQueryKey(
  chain: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "proxy-domains",
    {
      chain: chain ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getProxyIPsQueryKey(
  chain: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "proxy-ips",
    {
      chain: chain ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getDeviceDomainsQueryKey(
  sourceIP: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "device-domains",
    {
      sourceIP: sourceIP ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getDeviceIPsQueryKey(
  sourceIP: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "device-ips",
    {
      sourceIP: sourceIP ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getRuleDomainsQueryKey(
  rule: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "rule-domains",
    {
      rule: rule ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getRuleIPsQueryKey(
  rule: string | null,
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "rule-ips",
    {
      rule: rule ?? "",
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}

export function getRuleChainFlowAllQueryKey(
  instanceId?: string,
  range?: TimeRange,
) {
  return [
    "stats",
    "rule-chain-flow-all",
    {
      instanceId: instanceId ?? null,
      ...normalizeRange(range),
    },
  ] as const;
}
