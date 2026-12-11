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
  Server,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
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
  ownServiceOnly?: boolean;
  onOwnServiceOnlyChange?: (next: boolean) => void;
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
  ownServiceOnly = false,
  onOwnServiceOnlyChange,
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
  const domainColumnClass = showProxyColumn ? "col-span-3" : "col-span-5";
  const uploadColumnClass = showLastSeenColumn ? "col-span-1" : "col-span-2";
  const ipCountColumnClass = "col-span-2";

  return (
    <Card>
      {showHeader && (
        <div className="p-4 border-b border-border/50">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold">
                {title || t("traffic.domains.associatedDomains")}
              </h3>
              <p className="text-sm text-muted-foreground tabular-nums">
                {formatNumber(totalCount)} {t("traffic.domains.domainsCount")}
              </p>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {onOwnServiceOnlyChange && (
                <Button
                  type="button"
                  size="sm"
                  variant={ownServiceOnly ? "default" : "outline"}
                  className="h-9 text-xs shrink-0"
                  onClick={() => onOwnServiceOnlyChange(!ownServiceOnly)}
                  data-testid="own-service-filter-btn"
                >
                  {t("traffic.domains.ownServiceFilter")}
                </Button>
              )}
              <div className="relative flex-1 sm:flex-none">
                <Input
                  value={search}
                  onChange={(e) => handleSearch(e.target.value)}
                  placeholder={t("traffic.domains.search")}
                  className="h-9 w-full sm:w-[240px] bg-secondary/50 border-0"
                />
              </div>
              {!isRemoteMode && (
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  className="h-9 w-9 shrink-0"
                  disabled={processedLocal.length === 0}
                  aria-label={t("traffic.domains.exportDomains")}
                  title={t("traffic.domains.exportDomains")}
                  onClick={() =>
                    downloadTextFile(
                      getDomainsExportFilename(exportName),
                      processedLocal.map((d) => d.domain).filter(Boolean),
                    )
                  }
                >
                  <Download className="h-4 w-4" />
                </Button>
              )}
            </div>
          </div>
        </div>
      )}

      <CardContent className="p-0">
        {loading ? (
          <InsightTableSkeleton />
        ) : visibleRows.length === 0 ? (
          <div className="py-12 px-4 text-center text-muted-foreground">
            {search.trim()
              ? t("traffic.domains.noResults")
              : t("traffic.domains.noData")}
          </div>
        ) : (
          <>
            {/* Desktop table header (matches neko-master domain-stats-table.tsx) */}
            <div className="hidden sm:grid grid-cols-12 gap-3 px-5 py-3 bg-secondary/30 text-xs font-medium text-muted-foreground uppercase tracking-wider">
              <div
                className={cn(
                  domainColumnClass,
                  "flex items-center cursor-pointer hover:text-foreground transition-colors",
                )}
                onClick={() => handleSort("domain")}
              >
                {t("traffic.domains.domain")}
                <span className="ml-1">{renderSortIcon("domain")}</span>
              </div>
              {showProxyColumn && (
                <div className="col-span-2 flex items-center">
                  {t("traffic.domains.proxy")}
                </div>
              )}
              <div
                className="col-span-2 flex items-center justify-end cursor-pointer hover:text-foreground transition-colors"
                onClick={() => handleSort("totalDownload")}
              >
                {t("traffic.domains.download")}
                <span className="ml-1">{renderSortIcon("totalDownload")}</span>
              </div>
              <div
                className={cn(
                  uploadColumnClass,
                  "flex items-center justify-end cursor-pointer hover:text-foreground transition-colors",
                )}
                onClick={() => handleSort("totalUpload")}
              >
                {t("traffic.domains.upload")}
                <span className="ml-1">{renderSortIcon("totalUpload")}</span>
              </div>
              <div
                className="col-span-1 flex items-center justify-end cursor-pointer hover:text-foreground transition-colors"
                onClick={() => handleSort("totalConnections")}
              >
                {t("traffic.domains.conn")}
                <span className="ml-1">
                  {renderSortIcon("totalConnections")}
                </span>
              </div>
              {showLastSeenColumn && (
                <div className="col-span-1 flex items-center justify-end">
                  {t("traffic.domains.last")}
                </div>
              )}
              <div
                className={cn(
                  ipCountColumnClass,
                  "flex items-center justify-end",
                )}
              >
                {t("traffic.domains.ipCount")}
              </div>
            </div>

            <div className="divide-y divide-border/30">
              {visibleRows.map((row) => {
                const isExpanded = expandedDomain === row.domain;
                return (
                  <div key={row.domain} className="group">
                    {/* Desktop row */}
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
                        "hidden sm:grid grid-cols-12 gap-3 px-5 py-4 items-center hover:bg-secondary/20 transition-colors cursor-pointer",
                        isExpanded && "bg-secondary/10",
                      )}
                    >
                      <div
                        className={cn(
                          domainColumnClass,
                          "flex items-center gap-3 min-w-0",
                        )}
                      >
                        <Favicon
                          domain={row.domain}
                          size="sm"
                          className="shrink-0"
                        />
                        <DomainPreview
                          className="flex-1"
                          domain={row.domain}
                          unknownLabel={t("traffic.domains.unknown")}
                          copyLabel={t("traffic.domains.copyDomain")}
                          copiedLabel={t("traffic.domains.copied")}
                        />
                        {row.own_service && (
                          <Badge
                            variant="secondary"
                            className="text-[10px] shrink-0 bg-primary/10 text-primary border-primary/20"
                          >
                            {t("traffic.domains.ownServiceBadge")}
                          </Badge>
                        )}
                      </div>

                      {showProxyColumn && (
                        <div className="col-span-2 flex items-center gap-1.5 min-w-0">
                          <ProxyChainBadge chains={row.chains} />
                        </div>
                      )}

                      <div className="col-span-2 text-right tabular-nums text-sm whitespace-nowrap">
                        <span className="text-blue-500">
                          {formatBytes(row.totalDownload)}
                        </span>
                      </div>

                      <div
                        className={cn(
                          uploadColumnClass,
                          "text-right tabular-nums text-sm whitespace-nowrap",
                        )}
                      >
                        <span className="text-purple-500">
                          {formatBytes(row.totalUpload)}
                        </span>
                      </div>

                      <div className="col-span-1 flex items-center justify-end">
                        <span className="px-2 py-0.5 rounded-full bg-secondary text-xs font-medium tabular-nums">
                          {formatNumber(row.totalConnections)}
                        </span>
                      </div>

                      {showLastSeenColumn && (
                        <div className="col-span-1 text-right text-xs text-muted-foreground whitespace-nowrap tabular-nums">
                          {formatDuration(row.lastSeen)}
                        </div>
                      )}

                      <div
                        className={cn(
                          ipCountColumnClass,
                          "flex items-center justify-end",
                        )}
                      >
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className={cn(
                            "h-7 px-2 gap-1 text-xs font-medium transition-all",
                            isExpanded
                              ? "bg-primary/10 text-primary hover:bg-primary/20"
                              : "bg-secondary/50 text-muted-foreground hover:text-foreground hover:bg-secondary",
                          )}
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedDomain(isExpanded ? null : row.domain);
                          }}
                        >
                          <Server className="h-3 w-3" />
                          <span className="tabular-nums">
                            {row.ips?.length ?? 0}
                          </span>
                          {isExpanded ? (
                            <ChevronUp className="h-3 w-3" />
                          ) : (
                            <ChevronDown className="h-3 w-3" />
                          )}
                        </Button>
                      </div>
                    </div>

                    {/* Mobile row */}
                    <div
                      className={cn(
                        "sm:hidden px-4 py-3 hover:bg-secondary/20 transition-colors cursor-pointer",
                        isExpanded && "bg-secondary/10",
                      )}
                      onClick={() =>
                        setExpandedDomain(isExpanded ? null : row.domain)
                      }
                    >
                      <div className="flex items-center gap-2.5 mb-2">
                        <Favicon
                          domain={row.domain}
                          size="sm"
                          className="shrink-0"
                        />
                        <DomainPreview
                          domain={row.domain}
                          unknownLabel={t("traffic.domains.unknown")}
                          copyLabel={t("traffic.domains.copyDomain")}
                          copiedLabel={t("traffic.domains.copied")}
                          className="flex-1"
                        />
                        {row.own_service && (
                          <Badge
                            variant="secondary"
                            className="text-[10px] shrink-0 bg-primary/10 text-primary border-primary/20"
                          >
                            {t("traffic.domains.ownServiceBadge")}
                          </Badge>
                        )}
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 gap-1 text-xs shrink-0"
                          onClick={(e) => {
                            e.stopPropagation();
                            setExpandedDomain(isExpanded ? null : row.domain);
                          }}
                        >
                          <Server className="h-3 w-3" />
                          {row.ips?.length ?? 0}
                          {isExpanded ? (
                            <ChevronUp className="h-3 w-3" />
                          ) : (
                            <ChevronDown className="h-3 w-3" />
                          )}
                        </Button>
                      </div>
                      {showProxyColumn && row.chains && row.chains.length > 0 && (
                        <div className="flex items-center gap-1.5 mb-2 pl-[30px]">
                          <ProxyChainBadge chains={row.chains} />
                        </div>
                      )}
                      <div className="flex items-center justify-between text-xs pl-[30px]">
                        <span className="text-blue-500 tabular-nums whitespace-nowrap">
                          ↓ {formatBytes(row.totalDownload)}
                        </span>
                        <span className="text-purple-500 tabular-nums whitespace-nowrap">
                          ↑ {formatBytes(row.totalUpload)}
                        </span>
                        <span className="px-2 py-0.5 rounded-full bg-secondary text-muted-foreground font-medium tabular-nums">
                          {formatNumber(row.totalConnections)}{" "}
                          {t("traffic.domains.conn")}
                        </span>
                      </div>
                    </div>

                    {isExpanded && (
                      <ExpandReveal className="px-5 py-3 bg-muted/20 border-t border-border/30">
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

            {/* Pagination footer (matches neko-master domain-stats-table.tsx) */}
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
                            {pageSize} / {t("traffic.domains.page")}
                          </span>
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="start">
                        {PAGE_SIZE_OPTIONS.map((size) => (
                          <DropdownMenuItem
                            key={size}
                            onClick={() => handlePageSize(size)}
                            className={pageSize === size ? "bg-primary/10" : ""}
                          >
                            {size} / {t("traffic.domains.page")}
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
                        onClick={() => handlePage(safePage - 1)}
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
                            onClick={() => handlePage(p)}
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
                        onClick={() => handlePage(safePage + 1)}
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
