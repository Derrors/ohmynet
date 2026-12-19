/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/ip-stats-table.tsx
 */

import { useCallback, useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronUp, Server } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { CountryFlag } from "@/components/common/country-flag";
import { ExpandReveal } from "@/components/ui/expand-reveal";
import { IPPreview } from "./ip-preview";
import { IPExpandedDetails } from "./expanded-details";
import { ProxyChainBadge } from "./proxy-chain-badge";
import {
  StatsTableCardShell,
  StatsTableSortColumn,
} from "./stats-table-shell";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { useStatsTableState } from "@/lib/hooks/use-stats-table-state";
import { keepPreviousByIdentity } from "@/lib/queries/query-placeholder";
import {
  getIPDomainDetailsQueryKey,
  getIPProxyStatsQueryKey,
} from "@/lib/queries/stats-query-keys";
import {
  getIPGradient,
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
} from "@/lib/api/traffic-types";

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

function compareIPStats(a: IPStats, b: IPStats, sortKey: IPSortKey): number {
  if (sortKey === "ip") {
    return a.ip.localeCompare(b.ip);
  }
  return (a[sortKey] ?? 0) - (b[sortKey] ?? 0);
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
  const [expandedIP, setExpandedIP] = useState<string | null>(null);

  useEffect(() => {
    setExpandedIP(null);
  }, [activeInstanceId, sourceIP, sourceChain, richExpand, ruleName, contextKey]);

  const filterIP = useCallback(
    (row: IPStats, q: string) => {
      if (row.ip.toLowerCase().includes(q)) return true;
      const dev = deviceIPMap
        ? resolveDeviceByIP(row.ip, deviceIPMap)
        : undefined;
      return !!dev && dev.name.toLowerCase().includes(q);
    },
    [deviceIPMap],
  );

  const {
    pageSize,
    search,
    sortKey,
    sortOrder,
    visibleRows,
    totalCount,
    totalPages,
    safePage,
    handleSort,
    handleSearch,
    handlePageSize,
    handlePage,
  } = useStatsTableState<IPStats, IPSortKey>({
    items: ips,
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
    filterItem: filterIP,
    compareItems: compareIPStats,
  });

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

  const ipColumnClass = showProxyColumn ? "col-span-3" : "col-span-4";
  const locationColumnClass = "col-span-2";
  const domainCountColumnClass = showProxyColumn ? "col-span-1" : "col-span-2";

  return (
    <StatsTableCardShell
      showHeader={showHeader}
      title={title || t("traffic.ips.associatedIPs")}
      countLabel={t("traffic.ips.ipsCount")}
      totalCount={totalCount}
      search={search}
      searchPlaceholder={t("traffic.ips.search")}
      onSearchChange={handleSearch}
      loading={loading}
      hasRows={visibleRows.length > 0}
      emptyText={
        search.trim() ? t("traffic.ips.noResults") : t("traffic.ips.noData")
      }
      pageSize={pageSize}
      safePage={safePage}
      totalPages={totalPages}
      pageUnitLabel={t("traffic.ips.page")}
      onPageSizeChange={handlePageSize}
      onPageChange={handlePage}
      desktopHeader={
        <>
          <StatsTableSortColumn
            className={ipColumnClass}
            label={t("traffic.ips.ip")}
            active={sortKey === "ip"}
            order={sortOrder}
            onClick={() => handleSort("ip")}
          />
          {showProxyColumn && (
            <div className="col-span-2 flex items-center">
              {t("traffic.ips.proxy")}
            </div>
          )}
          <div className={cn(locationColumnClass, "flex items-center")}>
            {t("traffic.ips.location")}
          </div>
          <StatsTableSortColumn
            className="col-span-2 justify-end"
            label={t("traffic.ips.download")}
            active={sortKey === "totalDownload"}
            order={sortOrder}
            onClick={() => handleSort("totalDownload")}
          />
          <StatsTableSortColumn
            className="col-span-1 justify-end"
            label={t("traffic.ips.upload")}
            active={sortKey === "totalUpload"}
            order={sortOrder}
            onClick={() => handleSort("totalUpload")}
          />
          <StatsTableSortColumn
            className="col-span-1 justify-end"
            label={t("traffic.ips.conn")}
            active={sortKey === "totalConnections"}
            order={sortOrder}
            onClick={() => handleSort("totalConnections")}
          />
          <div
            className={cn(
              domainCountColumnClass,
              "flex items-center justify-end",
            )}
          >
            {t("traffic.ips.domainCount")}
          </div>
        </>
      }
      rows={visibleRows.map((row) => {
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
              onClick={() => setExpandedIP(isExpanded ? null : row.ip)}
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
                className={cn(ipColumnClass, "flex items-center gap-3 min-w-0")}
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
              onClick={() => setExpandedIP(isExpanded ? null : row.ip)}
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
                {showProxyColumn && <ProxyChainBadge chains={row.chains} />}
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
                  domainDetailsLoading={expandedIPDomainDetailsQuery.isLoading}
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
    />
  );
}
