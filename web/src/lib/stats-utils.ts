/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/stats-utils.ts
 */

import { stripLeadingFlagEmoji } from "./country-code";

export const COLORS = [
  "#3B82F6",
  "#8B5CF6",
  "#06B6D4",
  "#10B981",
  "#F59E0B",
  "#EF4444",
  "#EC4899",
  "#6366F1",
  "#14B8A6",
  "#F97316",
];

export const PAGE_SIZE_OPTIONS = [10, 20, 50] as const;
export type PageSize = (typeof PAGE_SIZE_OPTIONS)[number];

export type SortOrder = "asc" | "desc";

export type DomainSortKey =
  | "domain"
  | "totalDownload"
  | "totalUpload"
  | "totalConnections";

export type IPSortKey =
  | "ip"
  | "totalDownload"
  | "totalUpload"
  | "totalConnections";

export const ICON_COLORS = [
  { bg: "bg-blue-500", text: "text-white" },
  { bg: "bg-violet-500", text: "text-white" },
  { bg: "bg-emerald-500", text: "text-white" },
  { bg: "bg-amber-500", text: "text-white" },
  { bg: "bg-rose-500", text: "text-white" },
  { bg: "bg-cyan-500", text: "text-white" },
  { bg: "bg-indigo-500", text: "text-white" },
  { bg: "bg-teal-500", text: "text-white" },
];

export function getIPGradient(ip: string): string {
  const gradients = [
    "from-blue-500 to-cyan-400",
    "from-violet-500 to-purple-400",
    "from-emerald-500 to-teal-400",
    "from-amber-500 to-orange-400",
    "from-rose-500 to-pink-400",
    "from-indigo-500 to-blue-400",
  ];
  let hash = 0;
  for (let i = 0; i < ip.length; i++) {
    hash = ip.charCodeAt(i) + ((hash << 5) - hash);
  }
  return gradients[Math.abs(hash) % gradients.length];
}

export function getDomainColor(domain: string) {
  let hash = 0;
  for (let i = 0; i < domain.length; i++) {
    hash = domain.charCodeAt(i) + ((hash << 5) - hash);
  }
  return ICON_COLORS[Math.abs(hash) % ICON_COLORS.length];
}

export function getIPColor(ip: string) {
  let hash = 0;
  for (let i = 0; i < ip.length; i++) {
    hash = ip.charCodeAt(i) + ((hash << 5) - hash);
  }
  return ICON_COLORS[Math.abs(hash) % ICON_COLORS.length];
}

export const CONTINENT_COLORS: Record<string, string> = {
  AS: "#F59E0B",
  NA: "#3B82F6",
  EU: "#8B5CF6",
  SA: "#10B981",
  AF: "#EF4444",
  OC: "#06B6D4",
  LOCAL: "#6B7280",
  Unknown: "#9CA3AF",
};

export function getContinentColor(continent: string): string {
  return CONTINENT_COLORS[continent] || CONTINENT_COLORS.Unknown;
}

export interface SimplifyProxyNameOptions {
  /** 是否去除开头国旗 emoji（代理详情视图用于避免与独立国旗组件重复） */
  stripLeadingFlag?: boolean;
  /** 空名称兜底值（代理详情视图用 "DIRECT"，概览榜单默认保持 ""） */
  emptyFallback?: string;
  /** 是否去除外层数组引号包裹 `["name"]` */
  unwrapBrackets?: boolean;
}

export function normalizeProxyName(
  name: string,
  unwrapBrackets = true,
): string {
  let normalized = name.trim();
  if (unwrapBrackets) {
    normalized = normalized.replace(/^\["?/, "").replace(/"?\]$/, "").trim();
  }
  const parts = normalized
    .split(">")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts[0] || normalized;
}

export function simplifyProxyName(
  name: string,
  options?: SimplifyProxyNameOptions,
): string {
  if (!name) {
    return options?.emptyFallback ?? "";
  }
  const normalized = normalizeProxyName(
    name,
    options?.unwrapBrackets ?? false,
  );
  const result = options?.stripLeadingFlag
    ? stripLeadingFlagEmoji(normalized)
    : normalized;
  return result || options?.emptyFallback || "";
}

export function getPageNumbers(
  currentPage: number,
  totalPages: number,
): (number | "...")[] {
  const pages: (number | "...")[] = [];
  if (totalPages <= 5) {
    for (let i = 1; i <= totalPages; i++) pages.push(i);
  } else {
    if (currentPage <= 3) {
      pages.push(1, 2, 3, 4, "...", totalPages);
    } else if (currentPage >= totalPages - 2) {
      pages.push(
        1,
        "...",
        totalPages - 3,
        totalPages - 2,
        totalPages - 1,
        totalPages,
      );
    } else {
      pages.push(
        1,
        "...",
        currentPage - 1,
        currentPage,
        currentPage + 1,
        "...",
        totalPages,
      );
    }
  }
  return pages;
}
