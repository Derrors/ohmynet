/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/overview/top-proxies-simple.tsx,
 *         apps/web/components/overview/top-domains-simple.tsx
 * Extracted shared overview top-list card with traffic/connections toggle.
 */

import { useMemo, type ReactNode } from "react";
import { ArrowRight, BarChart3, Link2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { useResponsiveItemCount } from "@/lib/hooks/use-responsive-item-count";

interface SimpleTopListCardItem {
  totalDownload: number;
  totalUpload: number;
  totalConnections: number;
}

interface SimpleTopListCardProps<T extends SimpleTopListCardItem> {
  icon: ReactNode;
  title: string;
  items: T[];
  sortBy: "traffic" | "connections";
  onSortChange: (mode: "traffic" | "connections") => void;
  sortByTrafficLabel: string;
  sortByConnectionsLabel: string;
  noDataLabel: string;
  noDataHintLabel: string;
  viewAllLabel: string;
  onViewAll?: () => void;
  isLoading?: boolean;
  getKey: (item: T) => string;
  getLabel: (item: T) => string;
  getTooltip?: (item: T) => string;
  renderLeading?: (item: T) => ReactNode;
  renderSkeletonLeading?: () => ReactNode;
}

function getRankBadgeClass(index: number): string {
  if (index === 0) {
    return "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400";
  }
  if (index === 1) {
    return "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300";
  }
  if (index === 2) {
    return "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400";
  }
  return "bg-muted text-muted-foreground";
}

/**
 * 流量概览页简版 Top 榜单共享骨架（域名 / 国家 / 代理复用）。
 * 排序切换、排名徽章、上下行占比条、加载骨架与空状态保持统一，各维度通过渲染槽保留自身图标与文案。
 */
export function SimpleTopListCard<T extends SimpleTopListCardItem>({
  icon,
  title,
  items,
  sortBy,
  onSortChange,
  sortByTrafficLabel,
  sortByConnectionsLabel,
  noDataLabel,
  noDataHintLabel,
  viewAllLabel,
  onViewAll,
  isLoading,
  getKey,
  getLabel,
  getTooltip,
  renderLeading,
  renderSkeletonLeading,
}: SimpleTopListCardProps<T>) {
  const itemCount = useResponsiveItemCount();

  const sortedItems = useMemo(() => {
    if (!items?.length) return [];
    return [...items]
      .sort((a, b) => {
        if (sortBy === "traffic") {
          return (
            b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload)
          );
        }
        return b.totalConnections - a.totalConnections;
      })
      .slice(0, itemCount);
  }, [items, sortBy, itemCount]);

  const hasData = sortedItems.length > 0;
  const maxTotal = useMemo(() => {
    if (!sortedItems.length) return 1;
    return Math.max(
      1,
      ...sortedItems.map((item) => item.totalDownload + item.totalUpload),
    );
  }, [sortedItems]);

  const totalTraffic = useMemo(() => {
    if (!items?.length) return 1;
    return Math.max(
      1,
      items.reduce(
        (sum, item) => sum + item.totalDownload + item.totalUpload,
        0,
      ),
    );
  }, [items]);

  return (
    <div className="space-y-3 h-full flex flex-col">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
          {icon}
          {title}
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
            title={sortByTrafficLabel}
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
            title={sortByConnectionsLabel}
          >
            <Link2 className="w-4 h-4" />
          </Button>
        </div>
      </div>

      <div className="space-y-2 flex-1">
        {hasData ? (
          sortedItems.map((item, index) => {
            const total = item.totalDownload + item.totalUpload;
            const barPercent = (total / maxTotal) * 100;
            const sharePercent = (total / totalTraffic) * 100;
            const label = getLabel(item);
            const tooltip = getTooltip ? getTooltip(item) : label;

            return (
              <div
                key={getKey(item)}
                className="p-2.5 rounded-xl border border-border/50 bg-card/50 hover:bg-card transition-colors"
              >
                <div className="flex items-center gap-2 mb-1.5">
                  <span
                    className={cn(
                      "w-5 h-5 rounded-md text-[10px] font-bold flex items-center justify-center shrink-0",
                      getRankBadgeClass(index),
                    )}
                  >
                    {index + 1}
                  </span>
                  {renderLeading?.(item)}
                  <span
                    className="flex-1 text-sm font-medium truncate"
                    title={tooltip}
                  >
                    {label}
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
                        width: `${total > 0 ? (item.totalDownload / total) * barPercent : 0}%`,
                      }}
                    />
                    <div
                      className="h-full bg-purple-500 dark:bg-purple-400"
                      style={{
                        width: `${total > 0 ? (item.totalUpload / total) * barPercent : 0}%`,
                      }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <div className="flex items-center gap-2">
                      <span className="text-blue-500 dark:text-blue-400">
                        ↓ {formatBytes(item.totalDownload)}
                      </span>
                      <span className="text-purple-500 dark:text-purple-400">
                        ↑ {formatBytes(item.totalUpload)}
                      </span>
                      <span className="flex items-center gap-1 tabular-nums">
                        <Link2 className="w-3 h-3" />
                        {formatNumber(item.totalConnections)}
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
                {renderSkeletonLeading?.()}
                <div className="flex-1 h-4 bg-muted/60 rounded animate-pulse" />
                <div className="w-12 h-4 bg-muted/60 rounded animate-pulse shrink-0" />
              </div>
              <div className="pl-7 space-y-1.5">
                <div className="h-1.5 rounded-full bg-muted/60 animate-pulse" />
              </div>
            </div>
          ))
        ) : (
          <div className="h-full min-h-[220px] rounded-xl border border-dashed border-border/60 bg-card/30 px-4 py-8 text-center flex flex-col justify-center">
            <p className="text-sm font-medium text-muted-foreground">
              {noDataLabel}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {noDataHintLabel}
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
          {viewAllLabel}
          <ArrowRight className="w-3 h-3 ml-1" />
        </Button>
      </div>
    </div>
  );
}
