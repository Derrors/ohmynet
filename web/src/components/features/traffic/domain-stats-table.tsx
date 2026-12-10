/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/domain-stats-table.tsx
 */

import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Download,
  Rows3,
  Search,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Favicon } from "@/components/common/favicon";
import { ExpandReveal } from "@/components/ui/expand-reveal";
import { InsightTableSkeleton } from "@/components/ui/insight-skeleton";
import { DomainPreview } from "./domain-preview";
import { DomainExpandedDetails } from "./expanded-details";
import { ProxyChainBadge } from "./proxy-chain-badge";
import { cn, formatBytes, formatDuration, formatNumber } from "@/lib/utils";
import {
  downloadTextFile,
  getDomainsExportFilename,
} from "@/lib/download-text-file";
import { trafficApi } from "@/lib/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { keepPreviousByIdentity } from "@/lib/query-placeholder";
import {
  getDomainIPDetailsQueryKey,
  getDomainProxyStatsQueryKey,
} from "@/lib/stats-query-keys";
import {
  PAGE_SIZE_OPTIONS,
  getPageNumbers,
  type DomainSortKey,
  type PageSize,
  type SortOrder,
} from "@/lib/stats-utils";
import type { DeviceDTO, DomainStats, TimeRange } from "@/lib/traffic-types";

const DETAIL_QUERY_STALE_MS = 30_000;

interface DomainStatsTableProps {
  domains: DomainStats[];
  loading?: boolean;
  title?: string;
  showHeader?: boolean;
  pageSize?: PageSize;
  onPageSizeChange?: (size: PageSize) => void;
  activeInstanceId?: string;
  timeRange?: TimeRange;
  sourceIP?: string;
  sourceChain?: string;
  ruleName?: string;
  richExpand?: boolean;
  showProxyColumn?: boolean;
  showProxyTrafficInExpand?: boolean;
  showLastSeenColumn?: boolean;
  mode?: "local" | "remote";
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  sortKeyValue?: DomainSortKey;
  sortOrderValue?: SortOrder;
  onSortChange?: (key: DomainSortKey) => void;
  pageValue?: number;
  totalValue?: number;
  onPageChange?: (page: number) => void;
  contextKey?: string;
  exportName?: string;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
}

export function DomainStatsTable({
  domains,
  loading = false,
  title,
  showHeader = true,
  pageSize: controlledPageSize,
  onPageSizeChange,
  activeInstanceId,
  timeRange,
  sourceIP,
  sourceChain,
  ruleName,
  richExpand = false,
  showProxyColumn = true,
  showProxyTrafficInExpand = true,
  showLastSeenColumn = false,
  mode = "local",
  searchValue,
  onSearchChange,
  sortKeyValue,
  sortOrderValue,
  onSortChange,
  pageValue,
  totalValue,
  onPageChange,
  contextKey,
  exportName = "domains",
  deviceIPMap,
}: DomainStatsTableProps) {
  const { t } = useTranslation();
  const detailTimeRange = useStableTimeRange(timeRange);
  const isRemoteMode = mode === "remote";

  const [internalPage, setInternalPage] = useState(1);
  const [internalPageSize, setInternalPageSize] = useState<PageSize>(10);
  const [internalSearch, setInternalSearch] = useState("");
  const [internalSortKey, setInternalSortKey] =
    useState<DomainSortKey>("totalDownload");
  const [internalSortOrder, setInternalSortOrder] = useState<SortOrder>("desc");
  const [expandedDomain, setExpandedDomain] = useState<string | null>(null);

  const pageSize = controlledPageSize ?? internalPageSize;
  const page = isRemoteMode ? (pageValue ?? 1) : internalPage;
  const search = isRemoteMode ? (searchValue ?? "") : internalSearch;
  const sortKey = isRemoteMode
    ? (sortKeyValue ?? "totalDownload")
    : internalSortKey;
  const sortOrder = isRemoteMode ? (sortOrderValue ?? "desc") : internalSortOrder;

  useEffect(() => {
    setExpandedDomain(null);
  }, [activeInstanceId, sourceIP, sourceChain, richExpand, ruleName, contextKey]);

  useEffect(() => {
    if (!isRemoteMode) {
      setInternalPage(1);
      setInternalSearch("");
      setInternalSortKey("totalDownload");
      setInternalSortOrder("desc");
    }
  }, [contextKey, isRemoteMode]);

  useEffect(() => {
    if (!isRemoteMode) {
      setInternalPage(1);
    }
  }, [pageSize, isRemoteMode]);

  const expandedDomainProxyQuery = useQuery({
    queryKey: getDomainProxyStatsQueryKey(
      expandedDomain,
      activeInstanceId,
      detailTimeRange,
      { sourceIP, sourceChain, rule: ruleName },
    ),
    queryFn: () =>
      ruleName
        ? trafficApi.getRuleDomainProxyStats(
            ruleName,
            expandedDomain!,
            activeInstanceId,
            detailTimeRange,
          )
        : trafficApi.getDomainProxyStats(
            expandedDomain!,
            activeInstanceId,
            detailTimeRange,
            sourceIP,
            sourceChain,
          ),
    enabled: richExpand && !!activeInstanceId && !!expandedDomain,
    staleTime: DETAIL_QUERY_STALE_MS,
    placeholderData: (previousData, previousQuery) =>
      keepPreviousByIdentity(previousData, previousQuery, {
        domain: expandedDomain ?? "",
        instanceId: activeInstanceId ?? null,
        sourceIP: sourceIP ?? "",
        sourceChain: sourceChain ?? "",
        rule: ruleName ?? "",
      }),
  });

  const expandedDomainIPDetailsQuery = useQuery({
    queryKey: getDomainIPDetailsQueryKey(
      expandedDomain,
      activeInstanceId,
      detailTimeRange,
      { sourceIP, sourceChain, rule: ruleName },
    ),
    queryFn: () =>
      ruleName
        ? trafficApi.getRuleDomainIPDetails(
            ruleName,
            expandedDomain!,
            activeInstanceId,
            detailTimeRange,
          )
        : trafficApi.getDomainIPDetails(
            expandedDomain!,
            activeInstanceId,
            detailTimeRange,
            sourceIP,
            sourceChain,
          ),
    enabled: richExpand && !!activeInstanceId && !!expandedDomain,
    staleTime: DETAIL_QUERY_STALE_MS,
    placeholderData: (previousData, previousQuery) =>
      keepPreviousByIdentity(previousData, previousQuery, {
        domain: expandedDomain ?? "",
        instanceId: activeInstanceId ?? null,
        sourceIP: sourceIP ?? "",
        sourceChain: sourceChain ?? "",
        rule: ruleName ?? "",
      }),
  });

  const processedLocal = useMemo(() => {
    if (isRemoteMode) return domains;
    const q = search.trim().toLowerCase();
    const filtered = q
      ? domains.filter((d) => d.domain.toLowerCase().includes(q))
      : domains;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "domain") {
        cmp = a.domain.localeCompare(b.domain);
      } else {
        cmp = (a[sortKey] ?? 0) - (b[sortKey] ?? 0);
      }
      return sortOrder === "asc" ? cmp : -cmp;
    });
  }, [domains, isRemoteMode, search, sortKey, sortOrder]);

  const totalCount = isRemoteMode ? (totalValue ?? domains.length) : processedLocal.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const safePage = Math.min(page, totalPages);

  const visibleRows = useMemo(() => {
    if (isRemoteMode) return domains;
    const start = (safePage - 1) * pageSize;
    return processedLocal.slice(start, start + pageSize);
  }, [isRemoteMode, domains, processedLocal, safePage, pageSize]);

  const handleSort = (key: DomainSortKey) => {
    if (isRemoteMode) {
      onSortChange?.(key);
      return;
    }
    if (internalSortKey === key) {
      setInternalSortOrder((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setInternalSortKey(key);
      setInternalSortOrder("desc");
    }
    setInternalPage(1);
  };

  const handleSearch = (val: string) => {
    if (isRemoteMode) {
      onSearchChange?.(val);
      onPageChange?.(1);
    } else {
      setInternalSearch(val);
      setInternalPage(1);
    }
  };

  const handlePageSize = (size: PageSize) => {
    if (onPageSizeChange) {
      onPageSizeChange(size);
    } else {
      setInternalPageSize(size);
    }
    if (isRemoteMode) {
      onPageChange?.(1);
    } else {
      setInternalPage(1);
    }
  };

  const handlePage = (nextPage: number) => {
    const clamped = Math.max(1, Math.min(totalPages, nextPage));
    if (isRemoteMode) {
      onPageChange?.(clamped);
    } else {
      setInternalPage(clamped);
    }
  };

  const renderSortIcon = (key: DomainSortKey) => {
    if (sortKey !== key) {
      return <ArrowUpDown className="h-3 w-3 opacity-45" />;
    }
    return sortOrder === "asc" ? (
      <ArrowUp className="h-3 w-3 text-primary" />
    ) : (
      <ArrowDown className="h-3 w-3 text-primary" />
    );
  };

  const pageNumbers = getPageNumbers(safePage, totalPages);
  const showingFrom = totalCount === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const showingTo = Math.min(safePage * pageSize, totalCount);

  return (
    <Card className="overflow-hidden border-border/50">
      {showHeader && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 border-b border-border/50">
          <div className="flex items-center gap-2 min-w-0">
            {title && (
              <h3 className="text-base font-semibold tracking-tight truncate">
                {title}
              </h3>
            )}
            <span className="text-xs text-muted-foreground tabular-nums">
              ({formatNumber(totalCount)} {t("traffic.domains.domainsCount")})
            </span>
          </div>

          <div className="flex items-center gap-2 flex-wrap sm:flex-nowrap">
            <div className="relative flex-1 sm:w-56">
              <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => handleSearch(e.target.value)}
                placeholder={t("traffic.domains.search")}
                className="h-8 pl-8 text-xs bg-secondary/40"
              />
            </div>

            {!isRemoteMode && processedLocal.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 text-xs gap-1.5"
                onClick={() =>
                  downloadTextFile(
                    getDomainsExportFilename(exportName),
                    processedLocal.map((d) => d.domain).filter(Boolean),
                  )
                }
              >
                <Download className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">
                  {t("traffic.domains.exportDomains")}
                </span>
              </Button>
            )}

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-8 gap-1.5 text-xs tabular-nums"
                >
                  <Rows3 className="h-3.5 w-3.5" />
                  {pageSize}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {PAGE_SIZE_OPTIONS.map((size) => (
                  <DropdownMenuItem
                    key={size}
                    onClick={() => handlePageSize(size)}
                  >
                    {size} / {t("traffic.domains.page")}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      )}

      <CardContent className="p-0">
        {loading ? (
          <InsightTableSkeleton />
        ) : visibleRows.length === 0 ? (
          <div className="py-12 px-4 text-center">
            <p className="text-sm font-medium text-muted-foreground">
              {search.trim()
                ? t("traffic.domains.noResults")
                : t("traffic.domains.noData")}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {t("traffic.domains.noDataHint")}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-border/40">
            {/* Desktop table header */}
            <div className="hidden md:grid md:grid-cols-12 gap-2 items-center px-4 py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground bg-muted/30">
              <div className={showProxyColumn ? "col-span-4" : "col-span-5"}>
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("domain")}
                >
                  {t("traffic.domains.domain")}
                  {renderSortIcon("domain")}
                </button>
              </div>
              {showProxyColumn && (
                <div className="col-span-2">{t("traffic.domains.proxy")}</div>
              )}
              <div className="col-span-2 text-right">
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("totalDownload")}
                >
                  {t("traffic.domains.download")}
                  {renderSortIcon("totalDownload")}
                </button>
              </div>
              <div className="col-span-2 text-right">
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("totalUpload")}
                >
                  {t("traffic.domains.upload")}
                  {renderSortIcon("totalUpload")}
                </button>
              </div>
              <div
                className={cn(
                  showProxyColumn ? "col-span-1" : "col-span-2",
                  "text-right",
                )}
              >
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("totalConnections")}
                >
                  {t("traffic.domains.conn")}
                  {renderSortIcon("totalConnections")}
                </button>
              </div>
              <div className="col-span-1 text-right">
                {showLastSeenColumn
                  ? t("traffic.domains.last")
                  : t("traffic.domains.ipCount")}
              </div>
            </div>

            {visibleRows.map((row) => {
              const isExpanded = expandedDomain === row.domain;
              return (
                <div key={row.domain} className="transition-colors">
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() =>
                      setExpandedDomain(isExpanded ? null : row.domain)
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setExpandedDomain(isExpanded ? null : row.domain);
                      }
                    }}
                    className={cn(
                      "px-4 py-3 hover:bg-muted/35 cursor-pointer transition-colors",
                      isExpanded && "bg-muted/25",
                    )}
                  >
                    {/* Desktop row */}
                    <div className="hidden md:grid md:grid-cols-12 gap-2 items-center">
                      <div
                        className={cn(
                          showProxyColumn ? "col-span-4" : "col-span-5",
                          "flex items-center gap-2.5 min-w-0",
                        )}
                      >
                        {isExpanded ? (
                          <ChevronUp className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        )}
                        <Favicon domain={row.domain} size="sm" />
                        <DomainPreview
                          domain={row.domain}
                          unknownLabel={t("traffic.domains.unknown")}
                          copyLabel={t("traffic.domains.copyDomain")}
                          copiedLabel={t("traffic.domains.copied")}
                        />
                      </div>

                      {showProxyColumn && (
                        <div className="col-span-2 min-w-0">
                          <ProxyChainBadge chains={row.chains} />
                        </div>
                      )}

                      <div className="col-span-2 text-right text-sm font-medium tabular-nums text-blue-600 dark:text-blue-400">
                        {formatBytes(row.totalDownload)}
                      </div>
                      <div className="col-span-2 text-right text-sm font-medium tabular-nums text-purple-600 dark:text-purple-400">
                        {formatBytes(row.totalUpload)}
                      </div>
                      <div
                        className={cn(
                          showProxyColumn ? "col-span-1" : "col-span-2",
                          "text-right text-sm tabular-nums text-muted-foreground",
                        )}
                      >
                        {formatNumber(row.totalConnections)}
                      </div>
                      <div className="col-span-1 text-right text-xs tabular-nums text-muted-foreground">
                        {showLastSeenColumn
                          ? formatDuration(row.lastSeen)
                          : (row.ips?.length ?? 0)}
                      </div>
                    </div>

                    {/* Mobile row */}
                    <div className="md:hidden space-y-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Favicon domain={row.domain} size="sm" />
                        <DomainPreview
                          domain={row.domain}
                          unknownLabel={t("traffic.domains.unknown")}
                          copyLabel={t("traffic.domains.copyDomain")}
                          copiedLabel={t("traffic.domains.copied")}
                          className="flex-1"
                        />
                        <span className="text-sm font-semibold tabular-nums shrink-0">
                          {formatBytes(row.totalDownload + row.totalUpload)}
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-xs text-muted-foreground pl-7">
                        <div className="flex items-center gap-2.5 tabular-nums">
                          <span className="text-blue-500">
                            ↓ {formatBytes(row.totalDownload)}
                          </span>
                          <span className="text-purple-500">
                            ↑ {formatBytes(row.totalUpload)}
                          </span>
                          <span>
                            {formatNumber(row.totalConnections)}{" "}
                            {t("traffic.domains.conn")}
                          </span>
                        </div>
                        {showProxyColumn && (
                          <ProxyChainBadge chains={row.chains} />
                        )}
                      </div>
                    </div>
                  </div>

                  {isExpanded && (
                    <ExpandReveal className="px-4 py-3 bg-muted/20 border-t border-border/30">
                      <DomainExpandedDetails
                        domain={row}
                        deviceIPMap={deviceIPMap}
                        richExpand={richExpand}
                        proxyStats={expandedDomainProxyQuery.data}
                        proxyStatsLoading={expandedDomainProxyQuery.isLoading}
                        ipDetails={expandedDomainIPDetailsQuery.data}
                        ipDetailsLoading={
                          expandedDomainIPDetailsQuery.isLoading
                        }
                        showProxyTraffic={showProxyTrafficInExpand}
                        labels={{
                          proxyTraffic: t("traffic.domains.proxyTraffic"),
                          associatedIPs: t("traffic.domains.associatedIPs"),
                          conn: t("traffic.domains.conn"),
                        }}
                      />
                    </ExpandReveal>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Pagination footer */}
        {totalCount > 0 && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-3 border-t border-border/40 text-xs text-muted-foreground">
            <span className="tabular-nums">
              {t("traffic.domains.showing")} {showingFrom}-{showingTo}{" "}
              {t("traffic.domains.of")} {formatNumber(totalCount)}
            </span>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="icon"
                className="h-7 w-7"
                disabled={safePage <= 1}
                onClick={() => handlePage(safePage - 1)}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </Button>
              {pageNumbers.map((p, idx) =>
                p === "..." ? (
                  <span key={`ellipsis-${idx}`} className="px-1.5">
                    ...
                  </span>
                ) : (
                  <Button
                    key={p}
                    type="button"
                    variant={p === safePage ? "default" : "outline"}
                    size="sm"
                    className="h-7 min-w-7 px-2 text-xs tabular-nums"
                    onClick={() => handlePage(p)}
                  >
                    {p}
                  </Button>
                ),
              )}
              <Button
                type="button"
                variant="outline"
                size="icon"
                className="h-7 w-7"
                disabled={safePage >= totalPages}
                onClick={() => handlePage(safePage + 1)}
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
