import { request as apiRequest } from "../http-client";
import type {
  DeviceAdapterStatusDTO,
  DeviceDTO,
  DeviceKind,
} from "./traffic-types";

interface DeviceObservationDTO {
  id: string;
  mac: string;
  ip: string;
  source: "neighbor" | "mdns" | "ssdp" | "ptr" | "traffic";
  hostname?: string;
  detail?: Record<string, unknown>;
  interface?: string;
  first_seen?: string;
  last_seen?: string;
}

interface IgnoredMACDTO {
  id: string;
  mac: string;
  note?: string;
  created: string;
}

export interface DiscoverySettingsDTO {
  enabled: boolean;
  neighbor_enabled: boolean;
  mdns_enabled: boolean;
  ssdp_enabled: boolean;
  ptr_enabled?: boolean;
  traffic_enabled: boolean;
  subnet_scan_enabled?: boolean;
  neighbor_interval_sec: number;
  active_interval_sec: number;
  subnet_scan_interval_sec?: number;
  ipv4_ttl_hours: number;
  ipv6_ttl_hours: number;
  interface: string;
}

interface SourceRunStatsDTO {
  total_rows?: number;
  accepted_rows?: number;
  rejected_locations?: number;
  link_local_rows?: number;
  cache_hits?: number;
  queries_sent?: number;
  packets_received?: number;
}

interface DiscoveryRunSummaryDTO {
  run_at: string;
  duration_ms: number;
  active_queried: boolean;
  active_rate_limited: boolean;
  subnet_scanned?: boolean;
  subnet_scan_rate_limited?: boolean;
  neighbor_stats: SourceRunStatsDTO;
  mdns_stats: SourceRunStatsDTO;
  ssdp_stats: SourceRunStatsDTO;
  ptr_stats?: SourceRunStatsDTO;
  subnet_scan_stats?: SourceRunStatsDTO;
  traffic_rows: number;
  created_devices: number;
  updated_devices: number;
  ignored_macs: number;
  ip_moves: number;
  expired_ips: number;
  conflict_count: number;
  unmatched_traffic_ip_count: number;
  source_errors?: string[];
}

interface DiscoveryStatusDTO {
  settings: DiscoverySettingsDTO;
  running: boolean;
  last_run?: DiscoveryRunSummaryDTO;
  last_active_query_at?: string;
  last_subnet_scan_at?: string;
  total_rejected_ssdp_locations: number;
  total_runs: number;
  total_active_rounds: number;
  total_subnet_scan_rounds?: number;
  available_interfaces: string[];
  default_egress_interface?: string;
}

export interface ONTAdapterConfigInput {
  adapter: string;
  address: string;
  username: string;
  account_type?: "user" | "admin";
  password?: string;
  poll_interval_sec?: number;
  low_rx_power_threshold_dbm?: number;
  enabled: boolean;
}

export interface TopologyNodeDTO {
  id: string;
  role: "unknown_upstream" | "ont" | "router" | "subnet" | "nas" | "device";
  label: string;
  subtitle?: string;
  device_id?: string;
  kind?: DeviceKind;
  subnet?: string;
  confirmed: boolean;
  online: boolean;
  ips?: string[];
  mac?: string;
  mac_randomized?: boolean;
  status: "ok" | "warn" | "error" | "offline" | "unknown";
  meta?: Record<string, unknown>;
}

interface TopologyEdgeDTO {
  id: string;
  source: string;
  target: string;
  label?: string;
  dashed?: boolean;
}

interface TopologySubnetGroupDTO {
  cidr: string;
  label: string;
  device_count: number;
  online_count: number;
  pending_count: number;
}

interface TopologySummaryDTO {
  total_devices: number;
  confirmed_devices: number;
  pending_devices: number;
  online_devices: number;
  offline_devices: number;
  has_ont: boolean;
  has_router: boolean;
  nat_type: string;
}

interface PortMappingSettingsDTO {
  enabled: boolean;
  lease_seconds: number;
}

interface PortMappingSettingsUpdateInput {
  enabled?: boolean;
  lease_seconds?: number;
  confirm?: boolean;
}

interface PortMappingDTO {
  id: string;
  owner: string;
  igd_location_host: string;
  service_type: string;
  external_port: number;
  protocol: string;
  internal_client: string;
  internal_port: number;
  lease_seconds: number;
  permanent_lease: boolean;
  description: string;
  status: "active" | "degraded" | "error" | "removed" | string;
  last_renewed_at?: string;
  expires_at?: string;
  remaining_seconds?: number;
  last_error?: string;
  created: string;
  updated: string;
}

interface PortMappingOrphanEntryDTO {
  owner: string;
  igd_location_host: string;
  external_port: number;
  protocol: string;
  internal_client: string;
  internal_port: number;
  lease_seconds: number;
  description: string;
  source: "router" | "db" | string;
  record_id?: string;
}

interface PortMappingListResponseDTO {
  items: PortMappingDTO[];
  router_orphans: PortMappingOrphanEntryDTO[];
  last_orphan_scan_at?: string;
}

export interface OrphanPortMappingScanResultDTO {
  scanned_count: number;
  orphans: PortMappingOrphanEntryDTO[];
  scanned_at: string;
}

interface TopologyDTO {
  generated_at: string;
  nat_type: string;
  nodes: TopologyNodeDTO[];
  edges: TopologyEdgeDTO[];
  subnets: TopologySubnetGroupDTO[];
  summary: TopologySummaryDTO;
}

export const deviceApi = {
  listObservations: (deviceId: string, limit = 50) =>
    apiRequest<{ items: DeviceObservationDTO[] }>(
      `/api/devices/${encodeURIComponent(deviceId)}/observations?limit=${limit}`,
    ),

  confirmDevice: (
    deviceId: string,
    body?: { name?: string; kind?: DeviceKind; model?: string },
  ) =>
    apiRequest<DeviceDTO>(
      `/api/devices/${encodeURIComponent(deviceId)}/confirm`,
      {
        method: "POST",
        body: JSON.stringify(body ?? {}),
      },
    ),

  mergeDevice: (sourceId: string, targetDeviceId: string) =>
    apiRequest<DeviceDTO>(
      `/api/devices/${encodeURIComponent(sourceId)}/merge`,
      {
        method: "POST",
        body: JSON.stringify({ target_device_id: targetDeviceId }),
      },
    ),

  ignoreDevice: (deviceId: string, note = "") =>
    apiRequest<IgnoredMACDTO>(
      `/api/devices/${encodeURIComponent(deviceId)}/ignore`,
      {
        method: "POST",
        body: JSON.stringify({ note }),
      },
    ),

  listIgnoredMACs: () =>
    apiRequest<{ items: IgnoredMACDTO[] }>(
      "/api/devices/discovery/ignored-macs",
    ),

  addIgnoredMAC: (mac: string, note = "") =>
    apiRequest<IgnoredMACDTO>("/api/devices/discovery/ignored-macs", {
      method: "POST",
      body: JSON.stringify({ mac, note }),
    }),

  removeIgnoredMAC: (id: string) =>
    apiRequest<void>(
      `/api/devices/discovery/ignored-macs/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),

  getDiscoverySettings: () =>
    apiRequest<DiscoverySettingsDTO>("/api/devices/discovery/settings"),

  updateDiscoverySettings: (body: DiscoverySettingsDTO) =>
    apiRequest<DiscoverySettingsDTO>("/api/devices/discovery/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  getDiscoveryStatus: () =>
    apiRequest<DiscoveryStatusDTO>("/api/devices/discovery/status"),

  runDiscoveryNow: () =>
    apiRequest<DiscoveryRunSummaryDTO>("/api/devices/discovery/run", {
      method: "POST",
    }),

  configureONTAdapter: (deviceId: string, body: ONTAdapterConfigInput) =>
    apiRequest<DeviceDTO>(
      `/api/devices/${encodeURIComponent(deviceId)}/adapter`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    ),

  detachONTAdapter: (deviceId: string) =>
    apiRequest<DeviceDTO>(
      `/api/devices/${encodeURIComponent(deviceId)}/adapter`,
      { method: "DELETE" },
    ),

  refreshONTAdapter: (deviceId: string) =>
    apiRequest<{ status: DeviceAdapterStatusDTO; cached: boolean }>(
      `/api/devices/${encodeURIComponent(deviceId)}/adapter/refresh`,
      { method: "POST" },
    ),

  getTopology: () => apiRequest<TopologyDTO>("/api/devices/topology"),

  getPortMappingSettings: () =>
    apiRequest<PortMappingSettingsDTO>("/api/device/port-mapping/settings"),

  updatePortMappingSettings: (body: PortMappingSettingsUpdateInput) =>
    apiRequest<PortMappingSettingsDTO>("/api/device/port-mapping/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  listPortMappings: () =>
    apiRequest<PortMappingListResponseDTO>("/api/device/port-mappings"),

  scanOrphanPortMappings: () =>
    apiRequest<OrphanPortMappingScanResultDTO>(
      "/api/device/port-mappings/scan-orphans",
      { method: "POST" },
    ),
};
