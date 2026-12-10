/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/overview/top-proxies-simple.tsx
 */

import React, { useMemo } from "react";
import { ArrowRight, BarChart3, Link2, Server } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { useResponsiveItemCount } from "@/lib/hooks/use-responsive-item-count";
import type { ProxyStats } from "@/lib/traffic-types";

interface TopProxiesSimpleProps {
  proxies: ProxyStats[];
  sortBy: "traffic" | "connections";
  onSortChange: (mode: "traffic" | "connections") => void;
  onViewAll?: () => void;
  isLoading?: boolean;
}

function simplifyProxyName(name: string): string {
  const normalized = name.trim();
  const parts = normalized
    .split(">")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts[0] || normalized;
}

export const TopProxiesSimple = React.memo(function TopProxiesSimple({
  proxies,
  sortBy,
  onSortChange,
  onViewAll,
  isLoading,
}: TopProxiesSimpleProps) {
  const { t } = useTranslation();
  const itemCount = useResponsiveItemCount();

  const sortedProxies = useMemo(() => {
    if (!proxies?.length) return [];
    const sorted = [...proxies].sort((a, b) => {
      if (sortBy === "traffic") {
        return (
          b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload)
        );
      }
      return b.totalConnections - a.totalConnections;
    });
    return sorted.slice(0, itemCount);
  }, [proxies, sortBy, itemCount]);

  const hasData = sortedProxies.length > 0;
  const maxTotal = useMemo(() => {
    if (!sortedProxies.length) return 1;
    return Math.max(
      1,
      ...sortedProxies.map((p) => p.totalDownload + p.totalUpload),
    );
  }, [sortedProxies]);

  const totalTraffic = useMemo(() => {
    if (!proxies?.length) return 1;
    return Math.max(
      1,
      proxies.reduce((sum, p) => sum + p.totalDownload + p.totalUpload, 0),
    );
  }, [proxies]);

  return (
    <div className="space-y-3 h-full flex flex-col">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
          <Server className="w-4 h-4" />
          {t("traffic.topProxies.title")}
        </h3>

        <div className="flex items-center gap-0.5 bg-muted/50 rounded-lg p-0.5">
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className={cn(
              "h-7 w-7 rounded-md transition-all",
              sortBy === "traffic"
                ? "bg-background shadow-sm text-primary"
                : "text-muted-foreground hover:text-foreground",
            )}
            onClick={() => onSortChange("traffic")}
            title={t("traffic.topProxies.sortByTraffic")}
          >
            <BarChart3 className="w-4 h-4" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className={cn(
              "h-7 w-7 rounded-md transition-all",
              sortBy === "connections"
                ? "bg-background shadow-sm text-primary"
                : "text-muted-foreground hover:text-foreground",
            )}
            onClick={() => onSortChange("connections")}
            title={t("traffic.topProxies.sortByConnections")}
          >
            <Link2 className="w-4 h-4" />
          </Button>
        </div>
      </div>

      <div className="space-y-2 flex-1">
        {hasData ? (
          sortedProxies.map((proxyItem, index) => {
            const total = proxyItem.totalDownload + proxyItem.totalUpload;
            const displayName = simplifyProxyName(proxyItem.chain);
            const badgeColor =
              index === 0
                ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400"
                : index === 1
                  ? "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                  : index === 2
                    ? "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400"
                    : "bg-muted text-muted-foreground";
            const barPercent = (total / maxTotal) * 100;
            const sharePercent = (total / totalTraffic) * 100;

            return (
              <div
                key={proxyItem.chain}
                className="p-2.5 rounded-xl border border-border/50 bg-card/50 hover:bg-card transition-colors"
              >
                <div className="flex items-center gap-2 mb-1.5">
                  <span
                    className={cn(
                      "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                      badgeColor,
                    )}
                  >
                    {index + 1}
                  </span>
                  <span
                    className="flex-1 text-sm font-medium truncate"
                    title={proxyItem.chain}
                  >
                    {displayName}
                  </span>
                  <span className="text-sm font-bold tabular-nums shrink-0">
                    {formatBytes(total)}
                  </span>
                </div>

                <div className="pl-7 space-y-1.5">
                  <div className="h-1.5 rounded-full bg-muted overflow-hidden flex">
                    <div
                      className="h-full bg-blue-500 dark:bg-blue-400"
                      style={{
                        width: `${total > 0 ? (proxyItem.totalDownload / total) * barPercent : 0}%`,
                      }}
                    />
                    <div
                      className="h-full bg-purple-500 dark:bg-purple-400"
                      style={{
                        width: `${total > 0 ? (proxyItem.totalUpload / total) * barPercent : 0}%`,
                      }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <div className="flex items-center gap-2">
                      <span className="text-blue-500 dark:text-blue-400">
                        ↓ {formatBytes(proxyItem.totalDownload)}
                      </span>
                      <span className="text-purple-500 dark:text-purple-400">
                        ↑ {formatBytes(proxyItem.totalUpload)}
                      </span>
                      <span className="flex items-center gap-1 tabular-nums">
                        <Link2 className="w-3 h-3" />
                        {formatNumber(proxyItem.totalConnections)}
                      </span>
                    </div>
                    <span className="tabular-nums">
                      {sharePercent.toFixed(1)}%
                    </span>
                  </div>
                </div>
              </div>
            );
          })
        ) : isLoading ? (
          Array.from({ length: itemCount }).map((_, i) => (
            <div
              key={i}
              className="p-2.5 rounded-xl border border-border/50 bg-card/50"
            >
              <div className="flex items-center gap-2 mb-1.5">
                <div className="w-5 h-5 rounded-md bg-muted/60 animate-pulse shrink-0" />
                <div className="flex-1 h-4 bg-muted/60 rounded animate-pulse" />
                <div className="w-12 h-4 bg-muted/60 rounded animate-pulse shrink-0" />
              </div>
              <div className="pl-7">
                <div className="h-1.5 rounded-full bg-muted/60 animate-pulse" />
              </div>
            </div>
          ))
        ) : (
          <div className="h-full min-h-[220px] rounded-xl border border-dashed border-border/60 bg-card/30 px-4 py-8 text-center flex flex-col justify-center">
            <p className="text-sm font-medium text-muted-foreground">
              {t("traffic.topProxies.noData")}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {t("traffic.topProxies.noDataHint")}
            </p>
          </div>
        )}
      </div>

      <div className="pt-2 border-t border-border/30">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="w-full h-9 text-xs"
          onClick={onViewAll}
          disabled={!hasData}
        >
          {t("traffic.topProxies.viewAll")}
          <ArrowRight className="w-3 h-3 ml-1" />
        </Button>
      </div>
    </div>
  );
});
