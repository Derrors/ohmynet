/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/domain-stats-table.tsx,
 *         apps/web/components/features/stats/table/ip-stats-table.tsx
 * Extracted shared stats table search bar, sort header, and pagination shell.
 */

import type { ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Rows3,
} from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { InsightTableSkeleton } from "@/components/ui/insight-skeleton";
import { cn, formatNumber } from "@/lib/utils";
import {
  PAGE_SIZE_OPTIONS,
  getPageNumbers,
  type PageSize,
  type SortOrder,
} from "@/lib/stats-utils";

function StatsTableSortIcon({
  active,
  order,
}: {
  active: boolean;
  order: SortOrder;
}) {
  if (!active) {
    return <ArrowUpDown className="h-3 w-3 opacity-45" />;
  }
  return order === "asc" ? (
    <ArrowUp className="h-3 w-3 text-primary" />
  ) : (
    <ArrowDown className="h-3 w-3 text-primary" />
  );
}

interface StatsTableCardShellProps {
  showHeader: boolean;
  title: string;
  countLabel: string;
  totalCount: number;
  search: string;
  searchPlaceholder: string;
  onSearchChange: (val: string) => void;
  headerActionsBeforeSearch?: ReactNode;
  headerActionsAfterSearch?: ReactNode;
  loading: boolean;
  hasRows: boolean;
  emptyText: string;
  desktopHeader: ReactNode;
  rows: ReactNode;
  pageSize: PageSize;
  safePage: number;
  totalPages: number;
  pageUnitLabel: string;
  onPageSizeChange: (size: PageSize) => void;
  onPageChange: (page: number) => void;
}

/** 域名/IP 统计表共享卡片、头部搜索栏、表头容器与底部分页栏骨架。 */
export function StatsTableCardShell({
  showHeader,
  title,
  countLabel,
  totalCount,
  search,
  searchPlaceholder,
  onSearchChange,
  headerActionsBeforeSearch,
  headerActionsAfterSearch,
  loading,
  hasRows,
  emptyText,
  desktopHeader,
  rows,
  pageSize,
  safePage,
  totalPages,
  pageUnitLabel,
  onPageSizeChange,
  onPageChange,
}: StatsTableCardShellProps) {
  const pageNumbers = getPageNumbers(safePage, totalPages);
  const showingFrom = totalCount === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const showingTo = Math.min(safePage * pageSize, totalCount);

  return (
    <Card>
      {showHeader && (
        <div className="p-4 border-b border-border/50">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold">{title}</h3>
              <p className="text-sm text-muted-foreground tabular-nums">
                {formatNumber(totalCount)} {countLabel}
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {headerActionsBeforeSearch}
              <div className="relative flex-1 sm:flex-none">
                <Input
                  value={search}
                  onChange={(e) => onSearchChange(e.target.value)}
                  placeholder={searchPlaceholder}
                  className="h-9 w-full sm:w-[240px] bg-secondary/50 border-0"
                />
              </div>
              {headerActionsAfterSearch}
            </div>
          </div>
        </div>
      )}

      <CardContent className="p-0">
        {loading ? (
          <InsightTableSkeleton />
        ) : !hasRows ? (
          <div className="py-12 px-4 text-center text-muted-foreground">
            {emptyText}
          </div>
        ) : (
          <>
            <div className="hidden sm:grid grid-cols-12 gap-3 px-5 py-3 bg-secondary/30 text-xs font-medium text-muted-foreground uppercase tracking-wider">
              {desktopHeader}
            </div>

            <div className="divide-y divide-border/30">{rows}</div>

            {totalCount > 0 && (
              <div className="p-3 border-t border-border/50 bg-secondary/20">
                <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-8 gap-1.5 text-muted-foreground hover:text-foreground"
                        >
                          <Rows3 className="h-4 w-4" />
                          <span>
                            {pageSize} / {pageUnitLabel}
                          </span>
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="start">
                        {PAGE_SIZE_OPTIONS.map((size) => (
                          <DropdownMenuItem
                            key={size}
                            onClick={() => onPageSizeChange(size)}
                            className={pageSize === size ? "bg-primary/10" : ""}
                          >
                            {size} / {pageUnitLabel}
                          </DropdownMenuItem>
                        ))}
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                  <div className="flex flex-col sm:flex-row items-center gap-1 sm:gap-2">
                    <p className="text-xs text-muted-foreground whitespace-nowrap shrink-0 tabular-nums">
                      {showingFrom}-{showingTo} / {formatNumber(totalCount)}
                    </p>
                    <div className="flex items-center gap-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8"
                        disabled={safePage <= 1}
                        onClick={() => onPageChange(safePage - 1)}
                      >
                        <ChevronLeft className="h-4 w-4" />
                      </Button>
                      {pageNumbers.map((p, idx) =>
                        p === "..." ? (
                          <span
                            key={`ellipsis-${idx}`}
                            className="px-1 text-muted-foreground text-xs"
                          >
                            ...
                          </span>
                        ) : (
                          <Button
                            key={p}
                            type="button"
                            variant={p === safePage ? "default" : "ghost"}
                            size="sm"
                            className="h-8 w-8 px-0 text-xs tabular-nums"
                            onClick={() => onPageChange(p)}
                          >
                            {p}
                          </Button>
                        ),
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8"
                        disabled={safePage >= totalPages}
                        onClick={() => onPageChange(safePage + 1)}
                      >
                        <ChevronRight className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function StatsTableSortColumn({
  className,
  label,
  active,
  order,
  onClick,
}: {
  className?: string;
  label: string;
  active: boolean;
  order: SortOrder;
  onClick: () => void;
}) {
  return (
    <div
      className={cn(
        "flex items-center cursor-pointer hover:text-foreground transition-colors",
        className,
      )}
      onClick={onClick}
    >
      {label}
      <span className="ml-1">
        <StatsTableSortIcon active={active} order={order} />
      </span>
    </div>
  );
}
