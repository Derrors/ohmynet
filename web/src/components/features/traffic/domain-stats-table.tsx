/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/domain-stats-table.tsx
 */

import { useCallback, useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronUp, Download, Server } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Favicon } from "@/components/common/favicon";
import { ExpandReveal } from "@/components/ui/expand-reveal";
import { DomainPreview } from "./domain-preview";
import { DomainExpandedDetails } from "./expanded-details";
import { ProxyChainBadge } from "./proxy-chain-badge";
import {
  StatsTableCardShell,
  StatsTableSortColumn,
} from "./stats-table-shell";
import { cn, formatBytes, formatDuration, formatNumber } from "@/lib/utils";
import {
  downloadTextFile,
  getDomainsExportFilename,
} from "@/lib/download-text-file";
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useStatsTableState } from "@/lib/hooks/use-stats-table-state";
import { keepPreviousByIdentity } from "@/lib/queries/query-placeholder";
import {
  getDomainIPDetailsQueryKey,
  getDomainProxyStatsQueryKey,
} from "@/lib/queries/stats-query-keys";
import type {
  DomainSortKey,
  PageSize,
  SortOrder,
} from "@/lib/stats-utils";
import type { DeviceDTO, DomainStats, TimeRange } from "@/lib/api/traffic-types";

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

function compareDomainStats(
  a: DomainStats,
  b: DomainStats,
  sortKey: DomainSortKey,
): number {
  if (sortKey === "domain") {
    return a.domain.localeCompare(b.domain);
  }
  return (a[sortKey] ?? 0) - (b[sortKey] ?? 0);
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
  const [expandedDomain, setExpandedDomain] = useState<string | null>(null);

  useEffect(() => {
    setExpandedDomain(null);
  }, [activeInstanceId, sourceIP, sourceChain, richExpand, ruleName, contextKey]);

  const filterDomain = useCallback(
    (d: DomainStats, q: string) => d.domain.toLowerCase().includes(q),
    [],
  );

  const {
    isRemoteMode,
    pageSize,
    search,
    sortKey,
    sortOrder,
    processedLocal,
    visibleRows,
    totalCount,
    totalPages,
    safePage,
    handleSort,
    handleSearch,
    handlePageSize,
    handlePage,
  } = useStatsTableState<DomainStats, DomainSortKey>({
    items: domains,
    mode,
    defaultSortKey: "totalDownload",
    controlledPageSize,
    onPageSizeChange,
    searchValue,
    onSearchChange,
    sortKeyValue,
    sortOrderValue,
    onSortChange,
    pageValue,
    totalValue,
    onPageChange,
    contextKey,
    filterItem: filterDomain,
    compareItems: compareDomainStats,
  });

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

  const domainColumnClass = showProxyColumn ? "col-span-3" : "col-span-5";
  const uploadColumnClass = showLastSeenColumn ? "col-span-1" : "col-span-2";
  const ipCountColumnClass = "col-span-2";

  return (
    <StatsTableCardShell
      showHeader={showHeader}
      title={title || t("traffic.domains.associatedDomains")}
      countLabel={t("traffic.domains.domainsCount")}
      totalCount={totalCount}
      search={search}
      searchPlaceholder={t("traffic.domains.search")}
      onSearchChange={handleSearch}
      headerActionsBeforeSearch={
        onOwnServiceOnlyChange ? (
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
        ) : undefined
      }
      headerActionsAfterSearch={
        !isRemoteMode ? (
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
        ) : undefined
      }
      loading={loading}
      hasRows={visibleRows.length > 0}
      emptyText={
        search.trim()
          ? t("traffic.domains.noResults")
          : t("traffic.domains.noData")
      }
      pageSize={pageSize}
      safePage={safePage}
      totalPages={totalPages}
      pageUnitLabel={t("traffic.domains.page")}
      onPageSizeChange={handlePageSize}
      onPageChange={handlePage}
      desktopHeader={
        <>
          <StatsTableSortColumn
            className={domainColumnClass}
            label={t("traffic.domains.domain")}
            active={sortKey === "domain"}
            order={sortOrder}
            onClick={() => handleSort("domain")}
          />
          {showProxyColumn && (
            <div className="col-span-2 flex items-center">
              {t("traffic.domains.proxy")}
            </div>
          )}
          <StatsTableSortColumn
            className="col-span-2 justify-end"
            label={t("traffic.domains.download")}
            active={sortKey === "totalDownload"}
            order={sortOrder}
            onClick={() => handleSort("totalDownload")}
          />
          <StatsTableSortColumn
            className={cn(uploadColumnClass, "justify-end")}
            label={t("traffic.domains.upload")}
            active={sortKey === "totalUpload"}
            order={sortOrder}
            onClick={() => handleSort("totalUpload")}
          />
          <StatsTableSortColumn
            className="col-span-1 justify-end"
            label={t("traffic.domains.conn")}
            active={sortKey === "totalConnections"}
            order={sortOrder}
            onClick={() => handleSort("totalConnections")}
          />
          {showLastSeenColumn && (
            <div className="col-span-1 flex items-center justify-end">
              {t("traffic.domains.last")}
            </div>
          )}
          <div
            className={cn(ipCountColumnClass, "flex items-center justify-end")}
          >
            {t("traffic.domains.ipCount")}
          </div>
        </>
      }
      rows={visibleRows.map((row) => {
        const isExpanded = expandedDomain === row.domain;
        return (
          <div key={row.domain} className="group">
            {/* Desktop row */}
            <div
              role="button"
              tabIndex={0}
              onClick={() => setExpandedDomain(isExpanded ? null : row.domain)}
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
                  <span className="tabular-nums">{row.ips?.length ?? 0}</span>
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
              onClick={() => setExpandedDomain(isExpanded ? null : row.domain)}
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
                  ipDetailsLoading={expandedDomainIPDetailsQuery.isLoading}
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
    />
  );
}
