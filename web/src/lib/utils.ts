/*
 * Ported from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/lib/utils.ts
 */

import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

interface FormatBytesOptions {
  /** 是否保留固定小数位（如 1.50 GB） */
  padDecimals?: boolean;
  /** 是否在字节级（B）强制取整（适用于配额/用量展示；默认 false 以保留低速字节小数精度） */
  integerBytes?: boolean;
  /** 是否将负数视作 0 B（适用于配额/用量展示） */
  clampNegativeToZero?: boolean;
  /** 当换算后的数值达到该阈值时省略小数位（如 100 表示 >=100 时取整） */
  dropDecimalsAt?: number;
}

export function formatBytes(
  bytes: number,
  decimals = 2,
  options?: FormatBytesOptions,
): string {
  const normalizedBytes = Number(bytes);
  if (!Number.isFinite(normalizedBytes) || normalizedBytes === 0) return "0 B";
  if (normalizedBytes < 0) {
    if (options?.clampNegativeToZero) return "0 B";
    return `-${formatBytes(-normalizedBytes, decimals, options)}`;
  }

  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ["B", "KB", "MB", "GB", "TB", "PB"];

  const exponent = Math.log(normalizedBytes) / Math.log(k);
  const rawIndex = Number.isFinite(exponent) ? Math.floor(exponent) : 0;
  const i = rawIndex < 0 ? 0 : Math.min(rawIndex, sizes.length - 1);
  const unit = sizes[i] ?? "B";
  const scaled = normalizedBytes / Math.pow(k, i);
  const safeScaled = Number.isFinite(scaled) ? scaled : 0;
  const effectiveDecimals =
    (i === 0 && options?.integerBytes) ||
    (options?.dropDecimalsAt !== undefined &&
      safeScaled >= options.dropDecimalsAt)
      ? 0
      : dm;

  if (options?.padDecimals) {
    return `${safeScaled.toFixed(effectiveDecimals)} ${unit}`;
  }
  return `${parseFloat(safeScaled.toFixed(effectiveDecimals))} ${unit}`;
}

export function formatNumber(num: number): string {
  if (num >= 1000000) return (num / 1000000).toFixed(1) + "M";
  if (num >= 1000) return (num / 1000).toFixed(1) + "K";
  return num.toString();
}

export function parseApiTimestamp(dateString: string): Date {
  const raw = (dateString || "").trim();
  if (!raw) return new Date(Number.NaN);

  const hasTimezone = /(?:Z|[+-]\d{2}:\d{2})$/i.test(raw);
  if (hasTimezone) {
    return new Date(raw);
  }

  const isoNoTimezone = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(raw);
  if (isoNoTimezone) {
    return new Date(`${raw}Z`);
  }

  const sqliteUtc = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw);
  if (sqliteUtc) {
    return new Date(raw.replace(" ", "T") + "Z");
  }

  return new Date(raw);
}

export function formatDuration(dateString: string): string {
  const date = parseApiTimestamp(dateString);
  if (Number.isNaN(date.getTime())) return "-";

  const now = new Date();
  const diff = Math.max(0, now.getTime() - date.getTime());

  const seconds = Math.floor(diff / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  if (days > 0) return `${days}d ago`;
  if (hours > 0) return `${hours}h ago`;
  if (minutes > 0) return `${minutes}m ago`;
  return `${seconds}s ago`;
}

export function formatBytesPerSecond(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

interface FormatTimestampOptions {
  /** 空值或命中 unknownValues 时的占位符，默认 "-" */
  emptyFallback?: string;
  /** 视为未知时间的字面量集合（如 ["unknown"]） */
  unknownValues?: readonly string[];
}

export function formatTimestamp(
  value?: string | null,
  locale = "zh-CN",
  options?: FormatTimestampOptions,
): string {
  const emptyFallback = options?.emptyFallback ?? "-";
  if (!value || options?.unknownValues?.includes(value)) {
    return emptyFallback;
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}
