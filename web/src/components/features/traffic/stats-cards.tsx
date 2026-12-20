/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/stats-cards.tsx
 */

import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Download,
  Globe,
  Route,
  Server,
  Upload,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn, formatBytes, formatBytesPerSecond } from "@/lib/utils";
import type { TransferRate } from "@/lib/hooks/transfer-rate";
import type { StatsSummary } from "@/lib/api/traffic-types";

interface StatsCardsProps {
  data: StatsSummary | null;
  error?: string | null;
  backendStatus?: "healthy" | "unhealthy" | "unknown";
  isLoading?: boolean;
  rate?: TransferRate | null;
}

const ANIMATION_DURATION_MS = 450;

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function formatSafeNumber(v: number, formatter: (n: number) => string): string {
  const safe = Number.isFinite(v) ? Math.max(0, v) : 0;
  const bounded = Math.min(safe, Number.MAX_SAFE_INTEGER);
  const rounded = Math.round(bounded);
  const formatted = formatter(rounded);
  if (
    !formatted ||
    formatted.includes("undefined") ||
    formatted.includes("NaN")
  ) {
    return formatter(0);
  }
  return formatted;
}

/**
 * 轻量 requestAnimationFrame 数值缓动 hook（替代 framer-motion，并遵循 prefers-reduced-motion）。
 */
function useAnimatedNumber(targetValue: number): number {
  const safeTarget = Number.isFinite(targetValue)
    ? Math.max(0, targetValue)
    : 0;
  const [displayValue, setDisplayValue] = useState(safeTarget);
  const currentRef = useRef(safeTarget);
  const isFirstRender = useRef(true);

  useEffect(() => {
    if (isFirstRender.current) {
      isFirstRender.current = false;
      currentRef.current = safeTarget;
      setDisplayValue(safeTarget);
      return;
    }

    const from = currentRef.current;
    if (from === safeTarget || prefersReducedMotion()) {
      currentRef.current = safeTarget;
      setDisplayValue(safeTarget);
      return;
    }

    let rafId = 0;
    const startTime = performance.now();

    const step = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / ANIMATION_DURATION_MS);
      // easeOutQuart 缓动曲线，与原 cubic-bezier(0.22, 1, 0.36, 1) 手感一致
      const eased = 1 - Math.pow(1 - progress, 4);
      const next = from + (safeTarget - from) * eased;
      currentRef.current = next;
      setDisplayValue(next);
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        currentRef.current = safeTarget;
      }
    };

    rafId = requestAnimationFrame(step);
    return () => {
      cancelAnimationFrame(rafId);
    };
  }, [safeTarget]);

  return displayValue;
}

function AnimatedValue({
  value,
  formatter,
  className,
  title,
}: {
  value: number;
  formatter: (n: number) => string;
  className?: string;
  title?: string;
}) {
  const animated = useAnimatedNumber(value);
  return (
    <span className={className} title={title}>
      {formatSafeNumber(animated, formatter)}
    </span>
  );
}

function AnimatedStatCard({
  value,
  formatter,
  label,
  subvalue,
  icon: Icon,
}: {
  value: number;
  formatter: (n: number) => string;
  label: string;
  subvalue?: React.ReactNode;
  icon: React.ElementType;
}) {
  return (
    <div className="rounded-lg p-3.5 border bg-card shadow-xs flex flex-col">
      <div className="h-8 w-8 rounded-md bg-secondary flex items-center justify-center mb-2.5">
        <Icon className="w-4 h-4 text-muted-foreground" />
      </div>
      <div className="flex-1">
        <p className="text-[12px] font-medium text-muted-foreground truncate">
          {label}
        </p>
        <AnimatedValue
          value={value}
          formatter={formatter}
          className="text-lg leading-none font-semibold mt-2.5 tabular-nums truncate block"
          title={formatter(value)}
        />
        {subvalue && (
          <p className="text-[11px] text-muted-foreground mt-1.5 truncate tabular-nums">
            {subvalue}
          </p>
        )}
      </div>
    </div>
  );
}

function RateLine({ value, label }: { value: number | null; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5" title={label}>
      <span
        aria-hidden
        className={cn(
          "w-1.5 h-1.5 rounded-full",
          value === null ? "bg-muted-foreground/40" : "bg-success",
        )}
      />
      <span className="sr-only">{label}: </span>
      {value === null ? "—" : formatBytesPerSecond(value)}
    </span>
  );
}

function PlaceholderStatCard({
  icon: Icon,
  label,
  shimmer = false,
  unavailableText,
}: {
  icon: React.ElementType;
  label: string;
  shimmer?: boolean;
  unavailableText: string;
}) {
  return (
    <div className="rounded-lg p-3.5 border bg-card shadow-xs flex flex-col">
      <div
        className={cn(
          "h-8 w-8 rounded-md bg-secondary flex items-center justify-center mb-2.5",
          shimmer && "animate-pulse",
        )}
      >
        <Icon className="w-4 h-4 text-muted-foreground" />
      </div>
      <div className="flex-1">
        <p className="text-[12px] font-medium text-muted-foreground truncate">
          {label}
        </p>
        {shimmer ? (
          <div className="h-5 w-24 bg-muted/50 rounded mt-2.5 mb-1 animate-pulse" />
        ) : (
          <p className="text-lg leading-none font-semibold mt-2.5 tabular-nums text-muted-foreground">
            --
          </p>
        )}
        {shimmer ? (
          <div className="h-3 w-12 bg-muted/30 rounded mt-1.5 animate-pulse" />
        ) : (
          <p className="text-[11px] text-muted-foreground mt-1.5 truncate">
            {unavailableText}
          </p>
        )}
      </div>
    </div>
  );
}

export function StatsCards({
  data,
  backendStatus,
  isLoading,
  error,
  rate,
}: StatsCardsProps) {
  const { t, i18n } = useTranslation();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const formatCount = (n: number) => n.toLocaleString(locale);
  const summaryIsZero =
    !data ||
    ((data.totalDownload || 0) === 0 &&
      (data.totalUpload || 0) === 0 &&
      (data.totalConnections || 0) === 0 &&
      (data.totalDomains || 0) === 0 &&
      (data.totalRules || 0) === 0);

  const showUnavailablePlaceholder =
    backendStatus === "unhealthy" && summaryIsZero;

  if (error && !isLoading) {
    return (
      <div
        role="alert"
        className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 flex items-start gap-3"
      >
        <AlertTriangle className="w-5 h-5 text-destructive shrink-0 mt-0.5" />
        <div className="min-w-0">
          <p className="text-sm font-medium text-destructive">
            {t("traffic.stats.loadErrorTitle")}
          </p>
          <p className="text-[13px] text-muted-foreground mt-0.5 break-words">
            {error}
          </p>
        </div>
      </div>
    );
  }

  const unavailableText = t("traffic.stats.unavailable");

  if (isLoading) {
    return (
      <div className="grid gap-2.5 grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <PlaceholderStatCard
          icon={Download}
          label={t("traffic.stats.totalDownload")}
          shimmer
          unavailableText={unavailableText}
        />
        <PlaceholderStatCard
          icon={Upload}
          label={t("traffic.stats.totalUpload")}
          shimmer
          unavailableText={unavailableText}
        />
        <PlaceholderStatCard
          icon={Server}
          label={t("traffic.stats.total")}
          shimmer
          unavailableText={unavailableText}
        />
        <PlaceholderStatCard
          icon={Activity}
          label={t("traffic.stats.totalConnections")}
          shimmer
          unavailableText={unavailableText}
        />
        <PlaceholderStatCard
          icon={Globe}
          label={t("traffic.stats.domains")}
          shimmer
          unavailableText={unavailableText}
        />
        <PlaceholderStatCard
          icon={Route}
          label={t("traffic.stats.rules")}
          shimmer
          unavailableText={unavailableText}
        />
      </div>
    );
  }

  return (
    <div className="grid gap-2.5 grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
      {showUnavailablePlaceholder ? (
        <>
          <PlaceholderStatCard
            icon={Download}
            label={t("traffic.stats.totalDownload")}
            unavailableText={unavailableText}
          />
          <PlaceholderStatCard
            icon={Upload}
            label={t("traffic.stats.totalUpload")}
            unavailableText={unavailableText}
          />
          <PlaceholderStatCard
            icon={Server}
            label={t("traffic.stats.total")}
            unavailableText={unavailableText}
          />
          <PlaceholderStatCard
            icon={Activity}
            label={t("traffic.stats.totalConnections")}
            unavailableText={unavailableText}
          />
          <PlaceholderStatCard
            icon={Globe}
            label={t("traffic.stats.domains")}
            unavailableText={unavailableText}
          />
          <PlaceholderStatCard
            icon={Route}
            label={t("traffic.stats.rules")}
            unavailableText={unavailableText}
          />
        </>
      ) : (
        <>
          <AnimatedStatCard
            value={data?.totalDownload || 0}
            formatter={formatBytes}
            icon={Download}
            label={t("traffic.stats.totalDownload")}
            subvalue={
              rate !== undefined ? (
                <RateLine
                  value={rate?.download ?? null}
                  label={t("traffic.stats.currentDownload")}
                />
              ) : undefined
            }
          />
          <AnimatedStatCard
            value={data?.totalUpload || 0}
            formatter={formatBytes}
            icon={Upload}
            label={t("traffic.stats.totalUpload")}
            subvalue={
              rate !== undefined ? (
                <RateLine
                  value={rate?.upload ?? null}
                  label={t("traffic.stats.currentUpload")}
                />
              ) : undefined
            }
          />
          <AnimatedStatCard
            value={(data?.totalDownload || 0) + (data?.totalUpload || 0)}
            formatter={formatBytes}
            label={t("traffic.stats.total")}
            icon={Server}
          />
          <AnimatedStatCard
            value={data?.totalConnections || 0}
            formatter={formatCount}
            label={t("traffic.stats.totalConnections")}
            subvalue={
              typeof data?.activeConnections === "number"
                ? `${t("traffic.stats.activeConnections")}: ${formatCount(data.activeConnections)}`
                : undefined
            }
            icon={Activity}
          />
          <AnimatedStatCard
            value={data?.totalDomains || 0}
            formatter={formatCount}
            label={t("traffic.stats.domains")}
            icon={Globe}
          />
          <AnimatedStatCard
            value={data?.totalRules || 0}
            formatter={formatCount}
            label={t("traffic.stats.rules")}
            icon={Route}
          />
        </>
      )}
    </div>
  );
}
