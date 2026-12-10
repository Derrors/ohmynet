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
  Server,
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
  const ipColumnClass = showProxyColumn ? "col-span-3" : "col-span-4";
  const locationColumnClass = "col-span-2";
  const domainCountColumnClass = showProxyColumn ? "col-span-1" : "col-span-2";

  return (
    <Card>
      {showHeader && (
        <div className="p-4 border-b border-border/50">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold">
                {title || t("traffic.ips.associatedIPs")}
              </h3>
              <p className="text-sm text-muted-foreground tabular-nums">
                {formatNumber(totalCount)} {t("traffic.ips.ipsCount")}
              </p>
            </div>
            <div className="relative">
              <Input
                value={search}
                onChange={(e) => handleSearch(e.target.value)}
                placeholder={t("traffic.ips.search")}
                className="h-9 w-full sm:w-[240px] bg-secondary/50 border-0"
              />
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
              ? t("traffic.ips.noResults")
              : t("traffic.ips.noData")}
          </div>
        ) : (
          <>
            <div className="hidden sm:grid grid-cols-12 gap-3 px-5 py-3 bg-secondary/30 text-xs font-medium text-muted-foreground uppercase tracking-wider">
              <div
                className={cn(
                  ipColumnClass,
                  "flex items-center cursor-pointer hover:text-foreground transition-colors",
                )}
                onClick={() => handleSort("ip")}
              >
                {t("traffic.ips.ip")}
                <span className="ml-1">{renderSortIcon("ip")}</span>
              </div>
              {showProxyColumn && (
                <div className="col-span-2 flex items-center">
                  {t("traffic.ips.proxy")}
                </div>
              )}
              <div className={cn(locationColumnClass, "flex items-center")}>
                {t("traffic.ips.location")}
              </div>
              <div
                className="col-span-2 flex items-center justify-end cursor-pointer hover:text-foreground transition-colors"
                onClick={() => handleSort("totalDownload")}
              >
                {t("traffic.ips.download")}
                <span className="ml-1">{renderSortIcon("totalDownload")}</span>
              </div>
              <div
                className="col-span-1 flex items-center justify-end cursor-pointer hover:text-foreground transition-colors"
                onClick={() => handleSort("totalUpload")}
              >
                {t("traffic.ips.upload")}
                <span className="ml-1">{renderSortIcon("totalUpload")}</span>
              </div>
              <div
                className="col-span-1 flex items-center justify-end cursor-pointer hover:text-foreground transition-colors"
                onClick={() => handleSort("totalConnections")}
              >
                {t("traffic.ips.conn")}
                <span className="ml-1">
                  {renderSortIcon("totalConnections")}
                </span>
              </div>
              <div
                className={cn(
                  domainCountColumnClass,
                  "flex items-center justify-end",
                )}
              >
                {t("traffic.ips.domainCount")}
              </div>
            </div>

            <div className="divide-y divide-border/30">
              {visibleRows.map((row) => {
                const isExpanded = expandedIP === row.ip;
                const geo = normalizeGeoIP(row.geoIP);
                const locationName = geo?.countryCode
                  ? localizedName(geo.countryCode)
                  : null;
                const matchedDev = deviceIPMap
                  ? resolveDeviceByIP(row.ip, deviceIPMap)
                  : undefined;

                return (
                  <div key={row.ip} className="group">
                    {/* Desktop row */}
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() =>
                        setExpandedIP(isExpanded ? null : row.ip)
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setExpandedIP(isExpanded ? null : row.ip);
                        }
                      }}
                      className={cn(
                        "hidden sm:grid grid-cols-12 gap-3 px-5 py-4 items-center hover:bg-secondary/20 transition-colors cursor-pointer",
                        isExpanded && "bg-secondary/10",
                      )}
                    >
                      <div
                        className={cn(
                          ipColumnClass,
                          "flex items-center gap-3 min-w-0",
                        )}
                      >
                        <div
                          className={`w-5 h-5 rounded-md bg-gradient-to-br ${getIPGradient(row.ip)} flex items-center justify-center shrink-0`}
                        >
                          <Server className="w-3 h-3 text-white" />
                        </div>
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
                          triggerClassName="font-mono"
                        />
                      </div>

                      {showProxyColumn && (
                        <div className="col-span-2 flex items-center gap-1.5 min-w-0">
                          <ProxyChainBadge chains={row.chains} />
                        </div>
                      )}

                      <div
                        className={cn(
                          locationColumnClass,
                          "flex items-center gap-1.5 min-w-0",
                        )}
                      >
                        {locationName ? (
                          <>
                            <CountryFlag
                              country={geo?.countryCode || "UN"}
                              className="h-3.5 w-5"
                              title={locationName}
                            />
                            <span className="text-xs whitespace-nowrap truncate">
                              {locationName}
                            </span>
                          </>
                        ) : (
                          <span className="text-xs text-muted-foreground">-</span>
                        )}
                      </div>

                      <div className="col-span-2 text-right tabular-nums text-sm whitespace-nowrap">
                        <span className="text-blue-500">
                          {formatBytes(row.totalDownload)}
                        </span>
                      </div>

                      <div className="col-span-1 text-right tabular-nums text-sm whitespace-nowrap">
                        <span className="text-purple-500">
                          {formatBytes(row.totalUpload)}
                        </span>
                      </div>

                      <div className="col-span-1 flex items-center justify-end">
                        <span className="px-2 py-0.5 rounded-full bg-secondary text-xs font-medium tabular-nums">
                          {formatNumber(row.totalConnections)}
                        </span>
                      </div>

                      <div
                        className={cn(
                          domainCountColumnClass,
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
                            setExpandedIP(isExpanded ? null : row.ip);
                          }}
                        >
                          <span className="tabular-nums">
                            {row.domains?.length ?? 0}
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
                        setExpandedIP(isExpanded ? null : row.ip)
                      }
                    >
                      <div className="flex items-center gap-2.5 mb-2">
                        <div
                          className={`w-5 h-5 rounded-md bg-gradient-to-br ${getIPGradient(row.ip)} flex items-center justify-center shrink-0`}
                        >
                          <Server className="w-3 h-3 text-white" />
                        </div>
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
                      <div className="flex items-center justify-between text-xs text-muted-foreground pl-7">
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

                    {isExpanded && (
                      <ExpandReveal className="px-5 py-3 bg-muted/20 border-t border-border/30">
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
                            associatedDomains: t(
                              "traffic.ips.associatedDomains",
                            ),
                            conn: t("traffic.ips.conn"),
                          }}
                        />
                      </ExpandReveal>
                    )}
                  </div>
                );
              })}
            </div>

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
                            {pageSize} / {t("traffic.ips.page")}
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
                            {size} / {t("traffic.ips.page")}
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
