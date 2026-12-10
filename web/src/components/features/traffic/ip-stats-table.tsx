/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/ip-stats-table.tsx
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
import { CountryFlag } from "@/components/common/country-flag";
import { ExpandReveal } from "@/components/ui/expand-reveal";
import { InsightTableSkeleton } from "@/components/ui/insight-skeleton";
import { IPPreview } from "./ip-preview";
import { IPExpandedDetails } from "./expanded-details";
import { ProxyChainBadge } from "./proxy-chain-badge";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { keepPreviousByIdentity } from "@/lib/query-placeholder";
import {
  getIPDomainDetailsQueryKey,
  getIPProxyStatsQueryKey,
} from "@/lib/stats-query-keys";
import {
  PAGE_SIZE_OPTIONS,
  getIPGradient,
  getPageNumbers,
  type IPSortKey,
  type PageSize,
  type SortOrder,
} from "@/lib/stats-utils";
import { useCountryName } from "@/lib/i18n-country";
import { resolveDeviceByIP } from "@/lib/device-ip";
import {
  normalizeGeoIP,
  type DeviceDTO,
  type IPStats,
  type TimeRange,
} from "@/lib/traffic-types";

const DETAIL_QUERY_STALE_MS = 30_000;

interface IPStatsTableProps {
  ips: IPStats[];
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
  mode?: "local" | "remote";
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  sortKeyValue?: IPSortKey;
  sortOrderValue?: SortOrder;
  onSortChange?: (key: IPSortKey) => void;
  pageValue?: number;
  totalValue?: number;
  onPageChange?: (page: number) => void;
  contextKey?: string;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
}

export function IPStatsTable({
  ips,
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
  deviceIPMap,
}: IPStatsTableProps) {
  const { t } = useTranslation();
  const localizedName = useCountryName();
  const detailTimeRange = useStableTimeRange(timeRange);
  const isRemoteMode = mode === "remote";

  const [internalPage, setInternalPage] = useState(1);
  const [internalPageSize, setInternalPageSize] = useState<PageSize>(10);
  const [internalSearch, setInternalSearch] = useState("");
  const [internalSortKey, setInternalSortKey] =
    useState<IPSortKey>("totalDownload");
  const [internalSortOrder, setInternalSortOrder] = useState<SortOrder>("desc");
  const [expandedIP, setExpandedIP] = useState<string | null>(null);

  const pageSize = controlledPageSize ?? internalPageSize;
  const page = isRemoteMode ? (pageValue ?? 1) : internalPage;
  const search = isRemoteMode ? (searchValue ?? "") : internalSearch;
  const sortKey = isRemoteMode
    ? (sortKeyValue ?? "totalDownload")
    : internalSortKey;
  const sortOrder = isRemoteMode ? (sortOrderValue ?? "desc") : internalSortOrder;

  useEffect(() => {
    setExpandedIP(null);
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

  const expandedIPProxyQuery = useQuery({
    queryKey: getIPProxyStatsQueryKey(
      expandedIP,
      activeInstanceId,
      detailTimeRange,
      { sourceIP, sourceChain, rule: ruleName },
    ),
    queryFn: () =>
      ruleName
        ? trafficApi.getRuleIPProxyStats(
            ruleName,
            expandedIP!,
            activeInstanceId,
            detailTimeRange,
          )
        : trafficApi.getIPProxyStats(
            expandedIP!,
            activeInstanceId,
            detailTimeRange,
            sourceIP,
            sourceChain,
          ),
    enabled: richExpand && !!activeInstanceId && !!expandedIP,
    staleTime: DETAIL_QUERY_STALE_MS,
    placeholderData: (previousData, previousQuery) =>
      keepPreviousByIdentity(previousData, previousQuery, {
        ip: expandedIP ?? "",
        instanceId: activeInstanceId ?? null,
        sourceIP: sourceIP ?? "",
        sourceChain: sourceChain ?? "",
        rule: ruleName ?? "",
      }),
  });

  const expandedIPDomainDetailsQuery = useQuery({
    queryKey: getIPDomainDetailsQueryKey(
      expandedIP,
      activeInstanceId,
      detailTimeRange,
      { sourceIP, sourceChain, rule: ruleName },
    ),
    queryFn: () =>
      ruleName
        ? trafficApi.getRuleIPDomainDetails(
            ruleName,
            expandedIP!,
            activeInstanceId,
            detailTimeRange,
          )
        : trafficApi.getIPDomainDetails(
            expandedIP!,
            activeInstanceId,
            detailTimeRange,
            sourceIP,
            5000,
            sourceChain,
          ),
    enabled: richExpand && !!activeInstanceId && !!expandedIP,
    staleTime: DETAIL_QUERY_STALE_MS,
    placeholderData: (previousData, previousQuery) =>
      keepPreviousByIdentity(previousData, previousQuery, {
        ip: expandedIP ?? "",
        instanceId: activeInstanceId ?? null,
        sourceIP: sourceIP ?? "",
        sourceChain: sourceChain ?? "",
        rule: ruleName ?? "",
      }),
  });

  const processedLocal = useMemo(() => {
    if (isRemoteMode) return ips;
    const q = search.trim().toLowerCase();
    const filtered = q
      ? ips.filter((row) => {
          if (row.ip.toLowerCase().includes(q)) return true;
          const dev = deviceIPMap
            ? resolveDeviceByIP(row.ip, deviceIPMap)
            : undefined;
          return !!dev && dev.name.toLowerCase().includes(q);
        })
      : ips;
    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "ip") {
        cmp = a.ip.localeCompare(b.ip);
      } else {
        cmp = (a[sortKey] ?? 0) - (b[sortKey] ?? 0);
      }
      return sortOrder === "asc" ? cmp : -cmp;
    });
  }, [ips, isRemoteMode, search, sortKey, sortOrder, deviceIPMap]);

  const totalCount = isRemoteMode ? (totalValue ?? ips.length) : processedLocal.length;
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const safePage = Math.min(page, totalPages);

  const visibleRows = useMemo(() => {
    if (isRemoteMode) return ips;
    const start = (safePage - 1) * pageSize;
    return processedLocal.slice(start, start + pageSize);
  }, [isRemoteMode, ips, processedLocal, safePage, pageSize]);

  const handleSort = (key: IPSortKey) => {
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

  const renderSortIcon = (key: IPSortKey) => {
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
              ({formatNumber(totalCount)} {t("traffic.ips.ipsCount")})
            </span>
          </div>

          <div className="flex items-center gap-2 flex-wrap sm:flex-nowrap">
            <div className="relative flex-1 sm:w-56">
              <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => handleSearch(e.target.value)}
                placeholder={t("traffic.ips.search")}
                className="h-8 pl-8 text-xs bg-secondary/40"
              />
            </div>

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
                    {size} / {t("traffic.ips.page")}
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
                ? t("traffic.ips.noResults")
                : t("traffic.ips.noData")}
            </p>
            <p className="text-xs text-muted-foreground/80 mt-1">
              {t("traffic.ips.noDataHint")}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-border/40">
            <div className="hidden md:grid md:grid-cols-12 gap-2 items-center px-4 py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground bg-muted/30">
              <div className={showProxyColumn ? "col-span-3" : "col-span-4"}>
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("ip")}
                >
                  {t("traffic.ips.ip")}
                  {renderSortIcon("ip")}
                </button>
              </div>
              <div className="col-span-2">{t("traffic.ips.location")}</div>
              {showProxyColumn && (
                <div className="col-span-2">{t("traffic.ips.proxy")}</div>
              )}
              <div className="col-span-2 text-right">
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("totalDownload")}
                >
                  {t("traffic.ips.download")}
                  {renderSortIcon("totalDownload")}
                </button>
              </div>
              <div className="col-span-1 text-right">
                <button
                  type="button"
                  className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  onClick={() => handleSort("totalUpload")}
                >
                  {t("traffic.ips.upload")}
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
                  {t("traffic.ips.conn")}
                  {renderSortIcon("totalConnections")}
                </button>
              </div>
              <div className="col-span-1 text-right">
                {t("traffic.ips.domainCount")}
              </div>
            </div>

            {visibleRows.map((row) => {
              const isExpanded = expandedIP === row.ip;
              const geo = normalizeGeoIP(row.geoIP);
              const matchedDev = deviceIPMap
                ? resolveDeviceByIP(row.ip, deviceIPMap)
                : undefined;

              return (
                <div key={row.ip} className="transition-colors">
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => setExpandedIP(isExpanded ? null : row.ip)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setExpandedIP(isExpanded ? null : row.ip);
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
                          showProxyColumn ? "col-span-3" : "col-span-4",
                          "flex items-center gap-2 min-w-0",
                        )}
                      >
                        {isExpanded ? (
                          <ChevronUp className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        )}
                        <span
                          className={`w-2.5 h-2.5 rounded-full bg-gradient-to-br shrink-0 ${getIPGradient(row.ip)}`}
                        />
                        <IPPreview
                          ip={row.ip}
                          device={matchedDev}
                          geoIP={row.geoIP}
                          asn={row.asn}
                          unknownLabel={t("traffic.ips.unknownIP")}
                          unavailableLabel={t("traffic.ips.unknown")}
                          copyLabel={t("traffic.ips.copyIP")}
                          copiedLabel={t("traffic.ips.copied")}
                          locationLabel={t("traffic.ips.location")}
                          cityLabel={t("traffic.ips.city")}
                          asnLabel={t("traffic.ips.asn")}
                          asOrganizationLabel={t("traffic.ips.asOrganization")}
                          triggerClassName="font-mono text-xs"
                        />
                      </div>

                      <div className="col-span-2 flex items-center gap-1.5 min-w-0 text-xs text-muted-foreground">
                        {geo?.countryCode ? (
                          <>
                            <CountryFlag
                              country={geo.countryCode}
                              className="h-3.5 w-5"
                            />
                            <span className="truncate">
                              {localizedName(geo.countryCode)}
                            </span>
                          </>
                        ) : (
                          <span>-</span>
                        )}
                      </div>

                      {showProxyColumn && (
                        <div className="col-span-2 min-w-0">
                          <ProxyChainBadge chains={row.chains} />
                        </div>
                      )}

                      <div className="col-span-2 text-right text-sm font-medium tabular-nums text-blue-600 dark:text-blue-400">
                        {formatBytes(row.totalDownload)}
                      </div>
                      <div className="col-span-1 text-right text-sm font-medium tabular-nums text-purple-600 dark:text-purple-400">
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
                        {row.domains?.length ?? 0}
                      </div>
                    </div>

                    {/* Mobile row */}
                    <div className="md:hidden space-y-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={`w-2.5 h-2.5 rounded-full bg-gradient-to-br shrink-0 ${getIPGradient(row.ip)}`}
                        />
                        <IPPreview
                          ip={row.ip}
                          device={matchedDev}
                          geoIP={row.geoIP}
                          asn={row.asn}
                          unknownLabel={t("traffic.ips.unknownIP")}
                          unavailableLabel={t("traffic.ips.unknown")}
                          copyLabel={t("traffic.ips.copyIP")}
                          copiedLabel={t("traffic.ips.copied")}
                          locationLabel={t("traffic.ips.location")}
                          cityLabel={t("traffic.ips.city")}
                          asnLabel={t("traffic.ips.asn")}
                          asOrganizationLabel={t("traffic.ips.asOrganization")}
                          className="flex-1"
                          triggerClassName="font-mono text-xs"
                        />
                        <span className="text-sm font-semibold tabular-nums shrink-0">
                          {formatBytes(row.totalDownload + row.totalUpload)}
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-xs text-muted-foreground pl-4">
                        <div className="flex items-center gap-2 tabular-nums">
                          {geo?.countryCode && (
                            <CountryFlag
                              country={geo.countryCode}
                              className="h-3 w-4"
                            />
                          )}
                          <span className="text-blue-500">
                            ↓ {formatBytes(row.totalDownload)}
                          </span>
                          <span className="text-purple-500">
                            ↑ {formatBytes(row.totalUpload)}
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
                      <IPExpandedDetails
                        ip={row}
                        deviceIPMap={deviceIPMap}
                        richExpand={richExpand}
                        proxyStats={expandedIPProxyQuery.data}
                        proxyStatsLoading={expandedIPProxyQuery.isLoading}
                        domainDetails={expandedIPDomainDetailsQuery.data}
                        domainDetailsLoading={
                          expandedIPDomainDetailsQuery.isLoading
                        }
                        showProxyTraffic={showProxyTrafficInExpand}
                        showIPLookupDetails
                        labels={{
                          proxyTraffic: t("traffic.ips.proxyTraffic"),
                          associatedDomains: t("traffic.ips.associatedDomains"),
                          conn: t("traffic.ips.conn"),
                        }}
                      />
                    </ExpandReveal>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {totalCount > 0 && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-3 border-t border-border/40 text-xs text-muted-foreground">
            <span className="tabular-nums">
              {t("traffic.ips.showing")} {showingFrom}-{showingTo}{" "}
              {t("traffic.ips.of")} {formatNumber(totalCount)}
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
