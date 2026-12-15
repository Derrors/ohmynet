/*
 * Ported in part from foru17/neko-master@a45e01de4f78 (MIT)
 * Sources:
 *   - packages/shared/src/index.ts
 *   - packages/shared/src/geo-ip-utils.ts
 */

export interface GeoIPInfo {
  countryCode: string;
  countryName: string;
  city: string;
  asOrganization: string;
}

type GeoIPLike =
  | GeoIPInfo
  | readonly unknown[]
  | Record<string, unknown>
  | null
  | undefined;

export function normalizeGeoIP(geoIP: unknown): GeoIPInfo | null {
  const value = geoIP as GeoIPLike;
  if (!value) return null;

  if (Array.isArray(value)) {
    const [countryCode, countryName, city, asOrganization] = value;
    const code = typeof countryCode === "string" ? countryCode : "";
    const name = typeof countryName === "string" ? countryName : code;
    const cityName = typeof city === "string" ? city : "";
    const org = typeof asOrganization === "string" ? asOrganization : "";
    if (!code && !name && !cityName && !org) {
      return null;
    }
    return {
      countryCode: code,
      countryName: name,
      city: cityName,
      asOrganization: org,
    };
  }

  const row = value as Partial<GeoIPInfo> & {
    country?: unknown;
    country_name?: unknown;
    as_name?: unknown;
  };

  const countryCode =
    typeof row.countryCode === "string"
      ? row.countryCode
      : typeof row.country === "string"
        ? row.country
        : "";
  const countryName =
    typeof row.countryName === "string"
      ? row.countryName
      : typeof row.country_name === "string"
        ? row.country_name
        : countryCode;
  const city = typeof row.city === "string" ? row.city : "";
  const asOrganization =
    typeof row.asOrganization === "string"
      ? row.asOrganization
      : typeof row.as_name === "string"
        ? row.as_name
        : "";

  if (!countryCode && !countryName && !city && !asOrganization) {
    return null;
  }

  return {
    countryCode,
    countryName,
    city,
    asOrganization,
  };
}

export interface TimeRange {
  start: string;
  end: string;
}

export type TimePreset =
  | "1m"
  | "5m"
  | "15m"
  | "30m"
  | "1h"
  | "24h"
  | "7d"
  | "30d"
  | "today"
  | "custom";

export interface DomainStats {
  domain: string;
  ips: string[];
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen: string;
  rules: string[];
  chains: string[];
  own_service?: boolean;
}

export interface IPStats {
  ip: string;
  domains: string[];
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen: string;
  asn?: string;
  geoIP?: GeoIPInfo | null;
  chains?: string[];
}

export interface HourlyStats {
  hour: string;
  upload: number;
  download: number;
  connections: number;
}

export interface TrafficTrendPoint {
  time: string;
  upload: number;
  download: number;
  bucketMinutes?: number;
}

export interface ProxyStats {
  chain: string;
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen: string;
}

export interface DeviceStats {
  sourceIP: string;
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen: string;
}

export interface RuleStats {
  rule: string;
  finalProxy: string;
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen: string;
}

export interface RuleProxyMapping {
  rule: string;
  proxies: string[];
}

export interface CountryStats {
  country: string;
  countryName: string;
  continent: string;
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  lastSeen?: string;
}

export interface ProxyTrafficStats {
  chain: string;
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
}

export interface RuleChainFlowNode {
  name: string;
  layer: number;
  nodeType: "rule" | "group" | "proxy" | "direct";
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  rules: string[];
}

export interface RuleChainFlowLink {
  source: number;
  target: number;
  rules: string[];
}

export interface RuleChainFlowAll {
  nodes: RuleChainFlowNode[];
  links: RuleChainFlowLink[];
  rulePaths: Record<string, { nodeIndices: number[]; linkIndices: number[] }>;
  maxLayer: number;
}

export interface SummaryInstanceMeta {
  id: string;
  name: string;
  enabled: boolean;
  collect_traffic: boolean;
}

export interface StatsSummary {
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  totalDomains: number;
  totalIPs: number;
  totalProxies: number;
  totalRules?: number;
  todayUpload?: number;
  todayDownload?: number;
  activeConnections?: number;
  topDomains: DomainStats[];
  topIPs: IPStats[];
  proxyStats: ProxyStats[];
  countryStats?: CountryStats[];
  deviceStats?: DeviceStats[];
  ruleStats?: RuleStats[];
  hourlyStats?: HourlyStats[];
  trendStats?: TrafficTrendPoint[];
  deviceDetailSourceIP?: string;
  deviceDomains?: DomainStats[];
  deviceIPs?: IPStats[];
  proxyDetailChain?: string;
  proxyDomains?: DomainStats[];
  proxyIPs?: IPStats[];
  ruleDetailName?: string;
  ruleDomains?: DomainStats[];
  ruleIPs?: IPStats[];
  ruleChainFlowAll?: RuleChainFlowAll;
  domainsPage?: { data: DomainStats[]; total: number };
  domainsPageQuery?: {
    offset: number;
    limit: number;
    sortBy?: string;
    sortOrder?: "asc" | "desc";
    search?: string;
  };
  ipsPage?: { data: IPStats[]; total: number };
  ipsPageQuery?: {
    offset: number;
    limit: number;
    sortBy?: string;
    sortOrder?: "asc" | "desc";
    search?: string;
  };
  instance?: SummaryInstanceMeta;
}

export interface GlobalStatsSummary {
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
  uniqueDomains: number;
  uniqueIPs: number;
  instanceCount: number;
}

// ---------- Gateway read-only types ----------

export interface GatewayDelayHistory {
  time: string;
  delay: number;
}

export interface GatewayProviderProxy {
  alive: boolean;
  name: string;
  type: string;
  now?: string;
  all?: string[];
  history?: GatewayDelayHistory[];
}

export interface GatewayProvider {
  name: string;
  type: string;
  vehicleType: string;
  proxies: GatewayProviderProxy[];
}

export interface GatewayProxiesResponse {
  proxies: Record<string, GatewayProviderProxy>;
}

export interface GatewayProvidersResponse {
  providers: Record<string, GatewayProvider>;
}

export interface GatewayRule {
  type: string;
  payload: string;
  proxy: string;
  size?: number;
  raw?: string;
}

export interface GatewayRulesResponse {
  rules: GatewayRule[];
}

// ---------- Mihomo instance management types ----------

export interface MihomoInstanceDTO {
  id: string;
  name: string;
  controller_url: string;
  controller_url_needs_resave?: boolean;
  secret: string;
  secret_name?: string;
  config_path: string;
  reload_path?: string;
  manage_config?: boolean;
  auto_apply_owned?: boolean;
  proxy_mode?: "off" | "full";
  auto_apply_subscriptions?: boolean;
  last_proxy_apply_sha256?: string;
  speedtest_url?: string;
  enabled: boolean;
  collect_traffic: boolean;
  sample_interval_ms?: 1000 | 500;
  created: string;
  updated: string;
}

export interface MihomoInstanceInput {
  name: string;
  controller_url: string;
  secret?: string | null;
  config_path?: string | null;
  reload_path?: string | null;
  manage_config?: boolean;
  auto_apply_owned?: boolean;
  speedtest_url?: string | null;
  enabled?: boolean;
  collect_traffic?: boolean;
  sample_interval_ms?: 1000 | 500;
}

export interface MihomoTestResult {
  ok: boolean;
  latency_ms: number;
  version?: {
    version: string;
    meta?: boolean;
    premium?: boolean;
  };
  error?: string;
}

// ---------- Traffic settings, GeoIP, Favicon & Status types ----------

export type GeoIPMode = "local" | "local_first" | "online";
export type GeoIPDownloadSource = "maxmind" | "custom";
export type FaviconProvider = "off" | "faviconim" | "google";

export interface GeoIPStatus {
  configured_mode: GeoIPMode;
  effective_mode: GeoIPMode;
  mmdb_dir: string;
  local_mmdb_ready: boolean;
  missing_mmdb_files: string[];
  online_api_url: string;
  auto_download: boolean;
}

export interface TrafficSettings {
  retention_minute_days: number;
  retention_hourly_days: number;
  auto_cleanup: boolean;
  geoip_mode: GeoIPMode;
  geoip_mmdb_dir: string;
  geoip_online_api_url: string;
  geoip_auto_download: boolean;
  geoip_download_source: GeoIPDownloadSource;
  geoip_maxmind_account_id: string;
  geoip_maxmind_license_secret: string;
  geoip_custom_city_url: string;
  geoip_custom_asn_url: string;
  geoip_custom_country_url: string;
  favicon_provider: FaviconProvider;
}

export interface TrafficSettingsResponse extends TrafficSettings {
  geoip_status: GeoIPStatus;
}

export interface FaviconConfigView {
  enabled: boolean;
  provider: FaviconProvider;
}

export interface InstanceStatusView {
  instance_id: string;
  name: string;
  enabled: boolean;
  collect_traffic: boolean;
  connected: boolean;
  collector_running: boolean;
  tracked_connections: number;
  buffer_size: number;
  geo_buffer_size: number;
  dropped_snapshots: number;
  reconnect_count: number;
  counter_resets: number;
  baselined_connections: number;
  capacity_evictions: number;
  last_message_at?: string;
  last_snapshot_at?: string;
  last_flush_at?: string;
  last_error?: string;
  last_error_code?: string;
  last_flush_error?: string;
}

export interface WriterFlushMetrics {
  flush_count: number;
  failed_flushes: number;
  slow_flush_count: number;
  last_flush_at?: string;
  last_duration_ms: number;
  p95_duration_ms: number;
  max_duration_ms: number;
  last_lock_wait_ms: number;
  p95_lock_wait_ms: number;
  max_lock_wait_ms: number;
}

export interface TrafficStatusResponse {
  instances: InstanceStatusView[];
  writer: WriterFlushMetrics;
  geoip: GeoIPStatus;
  ws_clients: number;
}

// ---------- Device inventory types (M2b §4 / M5 §2) ----------

export type DeviceKind = "ont" | "router" | "switch" | "host" | "client";

export interface DiscoveredIPDTO {
  ip: string;
  family: number; // 4 | 6
  last_seen: string;
  sources: string[];
}

export interface DeviceIPConflictDTO {
  ip: string;
  manual_device_id: string;
  manual_device_name: string;
  discovered_device_id?: string;
  discovered_mac?: string;
}

export type ONTAccountType = "user" | "admin";

export interface DeviceAdapterConfigView {
  adapter: string;
  address: string;
  username: string;
  account_type?: ONTAccountType;
  password_set: boolean;
  poll_interval_sec: number;
  low_rx_power_threshold_dbm: number;
  enabled: boolean;
}

export interface DeviceAdapterStatusDTO {
  state: string;
  last_read_at?: string;
  last_success_at?: string;
  error_category?: string;
  error_message?: string;
  consecutive_session_expired?: number;
  auto_poll_paused: boolean;
  alert_active?: boolean;
  alert_reason?: string;
  pon_status?: string;
  pon_registered?: boolean;
  rx_power_dbm?: number;
  tx_power_dbm?: number;
  temperature_c?: number;
  voltage_v?: number;
  bias_current_ma?: number;
  wan_ipv4?: string;
  wan_ipv6?: string;
  uptime_seconds?: number;
  model?: string;
  firmware_version?: string;
  warnings?: string[];
}

export interface DeviceDTO {
  id: string;
  name: string;
  name_source?: string;
  kind: DeviceKind;
  kind_source?: string;
  mac: string;
  alias_macs?: string[];
  ips: string[];
  discovered_ips?: DiscoveredIPDTO[];
  source?: "manual" | "discovered";
  confirmed?: boolean;
  hostname?: string;
  mac_randomized?: boolean;
  vendor?: string;
  vendor_source?: string;
  model?: string;
  model_source?: string;
  adapter?: string;
  adapter_config?: DeviceAdapterConfigView;
  adapter_status?: DeviceAdapterStatusDTO;
  capabilities?: string[];
  first_seen?: string;
  last_seen?: string;
  ip_conflicts?: DeviceIPConflictDTO[];
  notes: string;
  site?: string;
  created: string;
  updated: string;
}

export interface DeviceCreateInput {
  name: string;
  kind?: DeviceKind;
  mac?: string;
  ips?: string[];
  vendor?: string;
  model?: string;
  notes?: string;
  site?: string;
}

export interface DeviceUpdateInput {
  name?: string;
  kind?: DeviceKind;
  mac?: string;
  alias_macs?: string[];
  ips?: string[];
  vendor?: string;
  reset_vendor_auto?: boolean;
  model?: string;
  reset_model_auto?: boolean;
  notes?: string;
  site?: string;
}

export interface DevicesListResponse {
  items: DeviceDTO[];
  allowed_kinds: DeviceKind[];
  unmatched_traffic_ips?: string[];
}

export interface WSTicketResponse {
  ticket: string;
  expires_in: number;
}

// ---------- M7 Inbound Traffic types (/api/traffic/inbound/*) ----------

export type InboundWindowPreset = "1h" | "6h" | "24h" | "7d" | "30d";
export type InboundGranularity = "minute" | "hourly";
export type InboundTrendScope = "all" | "route" | "exposure" | "tunnel";

export interface InboundRouteMetrics {
  requests: number;
  bytes_in: number;
  bytes_out: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  ws_upgrades: number;
  ws_bytes_in: number;
  ws_bytes_out: number;
}

export interface InboundTunnelMetrics {
  conns: number;
  bytes_in: number;
  bytes_out: number;
}

export interface InboundRouteSummary extends InboundRouteMetrics {
  by_listener: Record<string, InboundRouteMetrics>;
  unmatched: InboundRouteMetrics;
}

export interface InboundSummaryResponse {
  granularity: InboundGranularity;
  start: string;
  end: string;
  retention_minute_days?: number;
  retention_hourly_days?: number;
  routes: InboundRouteSummary;
  tunnels: InboundTunnelMetrics;
  overlap_note: string;
}

export interface InboundRouteTrendPoint extends InboundRouteMetrics {
  time: string;
}

export interface InboundTunnelTrendPoint extends InboundTunnelMetrics {
  time: string;
}

export interface InboundTrendResponse {
  granularity: InboundGranularity;
  start: string;
  end: string;
  scope: InboundTrendScope;
  retention_minute_days?: number;
  retention_hourly_days?: number;
  route_points: InboundRouteTrendPoint[];
  tunnel_points: InboundTunnelTrendPoint[];
}

export interface InboundRouteItem extends InboundRouteMetrics {
  route_id: string;
  exposure_id?: string;
  listener_type: string;
  unmatched?: boolean;
  route_label?: string;
  exposure_name?: string;
  strategy?: string;
  deleted?: boolean;
}

export interface InboundRoutesResponse {
  granularity: InboundGranularity;
  start: string;
  end: string;
  retention_minute_days?: number;
  retention_hourly_days?: number;
  total: number;
  items: InboundRouteItem[];
}

export interface InboundExposureItem {
  exposure_id: string;
  exposure_name?: string;
  hostname?: string;
  strategy?: string;
  deleted?: boolean;
  total: InboundRouteMetrics;
  direct: InboundRouteMetrics;
  frp: InboundRouteMetrics;
}

export interface InboundExposuresResponse {
  granularity: InboundGranularity;
  start: string;
  end: string;
  retention_minute_days?: number;
  retention_hourly_days?: number;
  total: number;
  items: InboundExposureItem[];
}

export interface InboundTunnelItem extends InboundTunnelMetrics {
  server_id: string;
  server_name?: string;
  server_deleted?: boolean;
  proxy_id?: string;
  proxy_name: string;
  proxy_type: string;
  deleted?: boolean;
  p2p_not_counted?: boolean;
  wire_bytes_note?: boolean;
}

export interface InboundTunnelsResponse {
  granularity: InboundGranularity;
  start: string;
  end: string;
  retention_minute_days?: number;
  retention_hourly_days?: number;
  total: number;
  items: InboundTunnelItem[];
}

