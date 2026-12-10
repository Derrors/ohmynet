/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/stats/table/expanded-details.tsx
 * Adapted: supports device name lookup for associated IPs (M2b §4.3).
 */

import {
  Building2,
  Download,
  Globe,
  Link2,
  Loader2,
  MapPin,
  Network,
  Server,
  Smartphone,
  Waypoints,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { CountryFlag } from "@/components/common/country-flag";
import { Favicon } from "@/components/common/favicon";
import { DomainPreview } from "./domain-preview";
import { Button } from "@/components/ui/button";
import {
  downloadTextFile,
  getDomainsExportFilename,
} from "@/lib/download-text-file";
import { resolveDeviceByIP } from "@/lib/device-ip";
import { getIPGradient } from "@/lib/stats-utils";
import { formatBytes, formatNumber } from "@/lib/utils";
import { useCountryName } from "@/lib/i18n-country";
import {
  normalizeGeoIP,
  type DeviceDTO,
  type DomainStats,
  type IPStats,
  type ProxyTrafficStats,
} from "@/lib/traffic-types";

interface DomainExpandedDetailsProps {
  domain: Pick<
    DomainStats,
    "domain" | "ips" | "chains" | "totalDownload" | "totalUpload"
  >;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
  richExpand?: boolean;
  proxyStats?: ProxyTrafficStats[];
  proxyStatsLoading?: boolean;
  ipDetails?: IPStats[];
  ipDetailsLoading?: boolean;
  labels: {
    proxyTraffic: string;
    associatedIPs: string;
    conn: string;
  };
  showProxyTraffic?: boolean;
  showFullProxyChains?: boolean;
}

interface IPExpandedDetailsProps {
  ip: Pick<
    IPStats,
    "ip" | "domains" | "chains" | "totalDownload" | "totalUpload" | "asn" | "geoIP"
  >;
  deviceIPMap?: ReadonlyMap<string, DeviceDTO>;
  richExpand?: boolean;
  proxyStats?: ProxyTrafficStats[];
  proxyStatsLoading?: boolean;
  domainDetails?: DomainStats[];
  domainDetailsLoading?: boolean;
  labels: {
    proxyTraffic: string;
    associatedDomains: string;
    conn: string;
  };
  showProxyTraffic?: boolean;
  showFullProxyChains?: boolean;
  showIPLookupDetails?: boolean;
}

function getLandingProxy(chain: string): string {
  const parts = chain
    .split(">")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts[0] || chain;
}

function getDisplayChain(chain: string): string {
  const parts = chain
    .split(">")
    .map((part) => part.trim())
    .filter(Boolean);
  const displayParts = parts.length > 1 ? [...parts].reverse() : parts;
  return displayParts.join(" -> ");
}

function LoadingBlock() {
  return (
    <div className="flex items-center justify-center py-4">
      <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
    </div>
  );
}

function TrafficBar({
  percent,
  downloadPercent,
  uploadPercent,
}: {
  percent: number;
  downloadPercent: number;
  uploadPercent: number;
}) {
  return (
    <div className="w-full h-1.5 rounded-full bg-secondary/80 mb-1.5 overflow-hidden flex">
      <div
        className="h-full bg-blue-500 transition-all"
        style={{ width: `${Math.max(percent * (downloadPercent / 100), 0.5)}%` }}
      />
      <div
        className="h-full bg-purple-500 transition-all"
        style={{ width: `${Math.max(percent * (uploadPercent / 100), 0.5)}%` }}
      />
    </div>
  );
}

function ProxyFallbackChains({
  chains,
  showFullProxyChains = false,
}: {
  chains: string[];
  showFullProxyChains?: boolean;
}) {
  if (!chains.length) {
    return <span className="text-xs text-muted-foreground">-</span>;
  }

  if (showFullProxyChains) {
    return (
      <div className="space-y-2">
        {chains.map((chain, idx) => (
          <div
            key={`${chain}-${idx}`}
            className="px-3 py-2 rounded-lg bg-card border border-border/50"
          >
            <span className="inline-flex items-start gap-1.5 text-xs font-medium text-foreground/90">
              <Waypoints className="mt-0.5 h-3 w-3 text-orange-500 shrink-0" />
              <code className="break-all leading-5">
                {getDisplayChain(chain)}
              </code>
            </span>
          </div>
        ))}
      </div>
    );
  }

  const proxies = Array.from(
    new Set(chains.map(getLandingProxy).filter(Boolean)),
  );

  return (
    <div className="flex flex-wrap gap-1.5">
      {proxies.map((proxy) => (
        <span
          key={proxy}
          className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-secondary/60 text-foreground dark:bg-secondary/40 text-xs font-medium max-w-full min-w-0"
          title={proxy}
        >
          <Waypoints className="h-3 w-3 shrink-0" />
          <span className="truncate min-w-0">{proxy}</span>
        </span>
      ))}
    </div>
  );
}

function ProxyTrafficCards({
  proxyStats,
  totalDownload,
  totalUpload,
  connLabel,
  showFullProxyChains = false,
}: {
  proxyStats: ProxyTrafficStats[];
  totalDownload: number;
  totalUpload: number;
  connLabel: string;
  showFullProxyChains?: boolean;
}) {
  const mergedStats = showFullProxyChains
    ? proxyStats
    : Array.from(
        proxyStats
          .reduce((map, stat) => {
            const key = getLandingProxy(stat.chain);
            const cur = map.get(key);
            if (cur) {
              cur.totalDownload += stat.totalDownload;
              cur.totalUpload += stat.totalUpload;
              cur.totalConnections += stat.totalConnections;
            } else {
              map.set(key, {
                chain: key,
                totalDownload: stat.totalDownload,
                totalUpload: stat.totalUpload,
                totalConnections: stat.totalConnections,
              });
            }
            return map;
          }, new Map<string, ProxyTrafficStats>())
          .values(),
      );

  const sorted = [...mergedStats].sort(
    (a, b) =>
      b.totalDownload + b.totalUpload - (a.totalDownload + a.totalUpload),
  );
  const grandTotal = Math.max(totalDownload + totalUpload, 1);

  return (
    <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
      {sorted.map((stat) => {
        const total = stat.totalDownload + stat.totalUpload;
        const pct = Math.min(100, (total / grandTotal) * 100);
        const dlPct = total > 0 ? (stat.totalDownload / total) * 100 : 0;
        const ulPct = total > 0 ? (stat.totalUpload / total) * 100 : 0;
        const displayName = showFullProxyChains
          ? getDisplayChain(stat.chain)
          : stat.chain;

        return (
          <div
            key={stat.chain}
            className="px-3 py-2 rounded-lg bg-card border border-border/50"
          >
            <div className="flex items-center justify-between gap-2 mb-1">
              <span
                className="inline-flex items-center gap-1.5 text-xs font-medium truncate"
                title={displayName}
              >
                <Waypoints className="h-3 w-3 text-orange-500 shrink-0" />
                <span className="truncate">{displayName}</span>
              </span>
              <span className="text-xs font-semibold tabular-nums shrink-0">
                {pct.toFixed(1)}%
              </span>
            </div>
            <TrafficBar
              percent={pct}
              downloadPercent={dlPct}
              uploadPercent={ulPct}
            />
            <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
              <div className="flex items-center gap-2.5">
                <span className="text-blue-500">
                  ↓ {formatBytes(stat.totalDownload)}
                </span>
                <span className="text-purple-500">
                  ↑ {formatBytes(stat.totalUpload)}
                </span>
              </div>
              <span>
                {formatNumber(stat.totalConnections)} {connLabel}
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function DomainExpandedDetails({
  domain,
  deviceIPMap,
  richExpand = false,
  proxyStats,
  proxyStatsLoading = false,
  ipDetails,
  ipDetailsLoading = false,
  labels,
  showProxyTraffic = true,
  showFullProxyChains = false,
}: DomainExpandedDetailsProps) {
  const countryName = useCountryName();
  const grandTotal = Math.max(domain.totalDownload + domain.totalUpload, 1);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {showProxyTraffic && (
        <div className="space-y-2 min-w-0">
          <div className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <Waypoints className="h-3.5 w-3.5" />
            <span>{labels.proxyTraffic}</span>
          </div>
          {richExpand && proxyStatsLoading ? (
            <LoadingBlock />
          ) : richExpand && proxyStats && proxyStats.length > 0 ? (
            <ProxyTrafficCards
              proxyStats={proxyStats}
              totalDownload={domain.totalDownload}
              totalUpload={domain.totalUpload}
              connLabel={labels.conn}
              showFullProxyChains={showFullProxyChains}
            />
          ) : (
            <ProxyFallbackChains
              chains={domain.chains || []}
              showFullProxyChains={showFullProxyChains}
            />
          )}
        </div>
      )}

      <div className="space-y-2 min-w-0">
        <div className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
          <Server className="h-3.5 w-3.5" />
          <span>
            {labels.associatedIPs} (
            {ipDetails?.length ?? domain.ips?.length ?? 0})
          </span>
        </div>

        {richExpand && ipDetailsLoading ? (
          <LoadingBlock />
        ) : richExpand && ipDetails && ipDetails.length > 0 ? (
          <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
            {ipDetails.map((item) => {
              const total = item.totalDownload + item.totalUpload;
              const pct = Math.min(100, (total / grandTotal) * 100);
              const dlPct = total > 0 ? (item.totalDownload / total) * 100 : 0;
              const ulPct = total > 0 ? (item.totalUpload / total) * 100 : 0;
              const geo = normalizeGeoIP(item.geoIP);
              const matchedDev = deviceIPMap
                ? resolveDeviceByIP(item.ip, deviceIPMap)
                : undefined;

              return (
                <div
                  key={item.ip}
                  className="px-3 py-2 rounded-lg bg-card border border-border/50"
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-2 h-2 rounded-full bg-gradient-to-br shrink-0 ${getIPGradient(item.ip)}`}
                      />
                      {matchedDev ? (
                        <span className="inline-flex items-center gap-1.5 min-w-0 text-xs">
                          <Smartphone className="h-3 w-3 text-primary shrink-0" />
                          <span className="font-medium truncate">
                            {matchedDev.name}
                          </span>
                          <code className="text-[11px] text-muted-foreground truncate">
                            ({item.ip})
                          </code>
                        </span>
                      ) : (
                        <code className="text-xs font-medium truncate">
                          {item.ip}
                        </code>
                      )}
                      {geo?.countryCode && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground shrink-0">
                          <CountryFlag
                            country={geo.countryCode}
                            className="h-3 w-4"
                          />
                          <span className="hidden sm:inline">
                            {countryName(geo.countryCode)}
                          </span>
                        </span>
                      )}
                    </div>
                    <span className="text-xs font-semibold tabular-nums shrink-0">
                      {formatBytes(total)}
                    </span>
                  </div>
                  <TrafficBar
                    percent={pct}
                    downloadPercent={dlPct}
                    uploadPercent={ulPct}
                  />
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                    <div className="flex items-center gap-2.5">
                      <span className="text-blue-500">
                        ↓ {formatBytes(item.totalDownload)}
                      </span>
                      <span className="text-purple-500">
                        ↑ {formatBytes(item.totalUpload)}
                      </span>
                    </div>
                    <span>
                      {formatNumber(item.totalConnections)} {labels.conn}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : domain.ips && domain.ips.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {domain.ips.map((ip) => {
              const matchedDev = deviceIPMap
                ? resolveDeviceByIP(ip, deviceIPMap)
                : undefined;
              return (
                <code
                  key={ip}
                  className="px-2 py-1 rounded-md bg-card border border-border/50 text-xs"
                >
                  {matchedDev ? `${matchedDev.name} (${ip})` : ip}
                </code>
              );
            })}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">-</span>
        )}
      </div>
    </div>
  );
}

export function IPExpandedDetails({
  ip,
  deviceIPMap,
  richExpand = false,
  proxyStats,
  proxyStatsLoading = false,
  domainDetails,
  domainDetailsLoading = false,
  labels,
  showProxyTraffic = true,
  showFullProxyChains = false,
  showIPLookupDetails = false,
}: IPExpandedDetailsProps) {
  const { t } = useTranslation();
  const countryName = useCountryName();
  const geo = normalizeGeoIP(ip.geoIP);
  const matchedDev = deviceIPMap
    ? resolveDeviceByIP(ip.ip, deviceIPMap)
    : undefined;
  const grandTotal = Math.max(ip.totalDownload + ip.totalUpload, 1);

  const exportableDomains =
    domainDetails && domainDetails.length > 0
      ? domainDetails.map((d) => d.domain).filter(Boolean)
      : (ip.domains || []).filter(Boolean);

  return (
    <div className="space-y-4">
      {(showIPLookupDetails || matchedDev) && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
          {matchedDev && (
            <div className="rounded-md border border-primary/30 bg-primary/5 px-2.5 py-2">
              <p className="inline-flex items-center gap-1 text-[10px] uppercase text-primary font-medium">
                <Smartphone className="h-3 w-3" />
                {t("devicesPage.name")}
              </p>
              <p className="mt-1 font-medium truncate">{matchedDev.name}</p>
            </div>
          )}
          {geo?.countryCode && (
            <div className="rounded-md border border-border/50 bg-card px-2.5 py-2">
              <p className="inline-flex items-center gap-1 text-[10px] uppercase text-muted-foreground">
                <MapPin className="h-3 w-3" />
                {t("traffic.ips.location")}
              </p>
              <p className="mt-1 flex items-center gap-1.5 font-medium truncate">
                <CountryFlag country={geo.countryCode} className="h-3.5 w-5" />
                <span className="truncate">{countryName(geo.countryCode)}</span>
              </p>
            </div>
          )}
          {geo?.city && (
            <div className="rounded-md border border-border/50 bg-card px-2.5 py-2">
              <p className="inline-flex items-center gap-1 text-[10px] uppercase text-muted-foreground">
                <Building2 className="h-3 w-3" />
                {t("traffic.ips.city")}
              </p>
              <p className="mt-1 font-medium truncate">{geo.city}</p>
            </div>
          )}
          {(ip.asn || geo?.asOrganization) && (
            <div className="rounded-md border border-border/50 bg-card px-2.5 py-2">
              <p className="inline-flex items-center gap-1 text-[10px] uppercase text-muted-foreground">
                <Network className="h-3 w-3" />
                {t("traffic.ips.asn")}
              </p>
              <p className="mt-1 font-medium truncate">
                {[ip.asn, geo?.asOrganization].filter(Boolean).join(" · ")}
              </p>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {showProxyTraffic && (
          <div className="space-y-2 min-w-0">
            <div className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
              <Waypoints className="h-3.5 w-3.5" />
              <span>{labels.proxyTraffic}</span>
            </div>
            {richExpand && proxyStatsLoading ? (
              <LoadingBlock />
            ) : richExpand && proxyStats && proxyStats.length > 0 ? (
              <ProxyTrafficCards
                proxyStats={proxyStats}
                totalDownload={ip.totalDownload}
                totalUpload={ip.totalUpload}
                connLabel={labels.conn}
                showFullProxyChains={showFullProxyChains}
              />
            ) : (
              <ProxyFallbackChains
                chains={ip.chains || []}
                showFullProxyChains={showFullProxyChains}
              />
            )}
          </div>
        )}

        <div className="space-y-2 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5" />
              <span>
                {labels.associatedDomains} ({exportableDomains.length})
              </span>
            </div>
            {exportableDomains.length > 0 && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-[11px] gap-1"
                onClick={() =>
                  downloadTextFile(
                    getDomainsExportFilename(ip.ip),
                    exportableDomains,
                  )
                }
              >
                <Download className="h-3 w-3" />
                {t("traffic.domains.exportDomains")}
              </Button>
            )}
          </div>

          {richExpand && domainDetailsLoading ? (
            <LoadingBlock />
          ) : richExpand && domainDetails && domainDetails.length > 0 ? (
            <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
              {domainDetails.map((d) => {
                const total = d.totalDownload + d.totalUpload;
                const pct = Math.min(100, (total / grandTotal) * 100);
                const dlPct = total > 0 ? (d.totalDownload / total) * 100 : 0;
                const ulPct = total > 0 ? (d.totalUpload / total) * 100 : 0;
                return (
                  <div
                    key={d.domain}
                    className="px-3 py-2 rounded-lg bg-card border border-border/50"
                  >
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <Favicon domain={d.domain} size="sm" />
                        <DomainPreview
                          domain={d.domain}
                          unknownLabel={t("traffic.domains.unknown")}
                          copyLabel={t("traffic.domains.copyDomain")}
                          copiedLabel={t("traffic.domains.copied")}
                          triggerClassName="text-xs"
                        />
                      </div>
                      <span className="text-xs font-semibold tabular-nums shrink-0">
                        {formatBytes(total)}
                      </span>
                    </div>
                    <TrafficBar
                      percent={pct}
                      downloadPercent={dlPct}
                      uploadPercent={ulPct}
                    />
                    <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                      <div className="flex items-center gap-2.5">
                        <span className="text-blue-500">
                          ↓ {formatBytes(d.totalDownload)}
                        </span>
                        <span className="text-purple-500">
                          ↑ {formatBytes(d.totalUpload)}
                        </span>
                      </div>
                      <span className="inline-flex items-center gap-1">
                        <Link2 className="h-3 w-3" />
                        {formatNumber(d.totalConnections)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : ip.domains && ip.domains.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {ip.domains.map((dom) => (
                <span
                  key={dom}
                  className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-card border border-border/50 text-xs"
                >
                  <Favicon domain={dom} size="sm" className="w-4 h-4" />
                  <span>{dom}</span>
                </span>
              ))}
            </div>
          ) : (
            <span className="text-xs text-muted-foreground">-</span>
          )}
        </div>
      </div>
    </div>
  );
}
