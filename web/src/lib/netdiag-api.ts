import type { InboundReport } from "./agent-api";
import { request } from "./http-client";

export interface EchoResult {
  source: string;
  ip?: string;
  latency_ms: number;
  error?: string;
}

export interface EchoSummary {
  status: "ok" | "inconsistent" | "unavailable";
  ip?: string;
  consistent: boolean;
  results?: EchoResult[];
}

export interface TUNRouteCheck {
  target: string;
  kind: "unicast" | "multicast";
  unbound_dev?: string;
  bound_dev?: string;
  hijacked_when_unbound: boolean;
  restored_when_bound: boolean;
  error?: string;
}

export interface IPv6AddrReport {
  address: string;
  prefix_len: number;
  scope: number;
  temporary: boolean;
  deprecated: boolean;
  permanent: boolean;
  ula: boolean;
  prefered_lft: number;
  valid_lft: number;
  selected: boolean;
}

export interface ExposurePath {
  path: "ipv6_direct" | "frp" | "port_forward";
  available: boolean;
  reason_code: string;
  reason: string;
}

export interface Recommendation {
  code: string;
  severity: "info" | "warn" | "action";
  params?: Record<string, string>;
}

export interface NetdiagProfile {
  generated_at: string;
  trigger: "manual" | "scheduled";
  duration_ms: number;
  egress: {
    interface: string;
    ipv4?: string;
    ipv4_prefix?: number;
    gateway_v4?: string;
    ipv6?: string;
    ipv6_prefix?: number;
    gateway_v6?: string;
    error?: string;
  };
  tun: {
    present: boolean;
    interfaces?: string[];
    policy_rule_count: number;
    route_checks?: TUNRouteCheck[];
    hijacks_unicast: boolean;
    hijacks_multicast: boolean;
    bound_restores_physical: boolean;
  };
  router: {
    discovered: boolean;
    sender_ip?: string;
    is_default_gateway?: boolean;
    manufacturer?: string;
    model_name?: string;
    friendly_name?: string;
    location?: string;
    control_url?: string;
    service_type?: string;
    wan_ipv4?: string;
    connection_status?: string;
    connection_type?: string;
    uptime_seconds?: number;
    error?: string;
  };
  public_ipv4: EchoSummary;
  nat: {
    type: "double_nat" | "cgnat" | "public" | "unknown";
    has_public_ipv4: boolean;
    basis: string;
    detail: string;
  };
  ipv6: {
    available: boolean;
    preferred_stable?: string;
    prefix?: string;
    prefix_length?: number;
    addresses?: IPv6AddrReport[];
    echo: EchoSummary;
    egress_matches_local: boolean;
    prefix_changed: boolean;
    previous_prefix?: string;
  };
  dns: {
    probe_host: string;
    system_status?: "ok" | "hijacked" | "failed";
    system_ips?: string[];
    system_fakeip_hijacked: boolean;
    system_error?: string;
    custom_upstreams?: string[];
    custom_ips?: string[];
    custom_healthy: boolean;
    custom_error?: string;
  };
  exposure_paths: ExposurePath[];
  recommendations: Recommendation[];
  inbound?: InboundReport;
  warnings?: string[];
  error?: string;
}

export type SystemDNSStatus = "ok" | "hijacked" | "failed";

/** 统一推导系统 DNS 三态（兼容早期不含 system_status 字段的历史报告）。 */
export function getSystemDNSStatus(
  dns: NetdiagProfile["dns"],
): SystemDNSStatus {
  if (
    dns.system_status === "hijacked" ||
    dns.system_status === "failed" ||
    dns.system_status === "ok"
  ) {
    return dns.system_status;
  }
  if (dns.system_fakeip_hijacked) {
    return "hijacked";
  }
  if (dns.system_error || !dns.system_ips || dns.system_ips.length === 0) {
    return "failed";
  }
  return "ok";
}

export interface NetdiagReportRecord {
  id: string;
  created: string;
  trigger: string;
  duration_ms: number;
  nat_type: string;
  has_public_ipv4: boolean;
  has_ipv6: boolean;
  error?: string;
  profile?: NetdiagProfile;
}

export interface NetdiagReportPage {
  page: number;
  per_page: number;
  total_items: number;
  total_pages: number;
  items: NetdiagReportRecord[];
}

export interface LinkSettings {
  enabled: boolean;
  proxy_url: string;
  window_rounds: number;
  notify: boolean;
}

export interface NetdiagSettings {
  echo_sources_v4: string[];
  echo_sources_v6: string[];
  dns_upstreams: string[];
  interval_minutes: number;
  link?: LinkSettings;
}

export interface ICMPCapability {
  available: boolean;
  reason?: string;
}

export interface FrpServerStatus {
  id: string;
  name: string;
  enabled: boolean;
  state: string;
  last_error?: string;
  last_state_change_at?: string;
}

export type LinkTargetKind = "dns" | "tcp" | "https" | "icmp";
export type LinkProbePath = "direct" | "proxy";
export type LinkTargetRegion = "cn" | "intl" | "vps" | "other";

export interface LinkTargetSpec {
  id?: string;
  name: string;
  kind: LinkTargetKind;
  address: string;
  query_name?: string;
  paths: LinkProbePath[];
  region: LinkTargetRegion;
  frp_server?: string;
  allow_ssh_port?: boolean;
  enabled: boolean;
  interval_sec: number;
  sort?: number;
}

export interface LinkTarget extends LinkTargetSpec {
  id: string;
  created?: string;
  updated?: string;
}

export interface LinkSamplePoint {
  at: string;
  ok: boolean;
  error_category?: string;
  dns_ms: number;
  connect_ms: number;
  tls_ms: number;
  ttfb_ms: number;
  total_ms: number;
  http_status: number;
  remote_ip_family: number;
}

export interface LinkHourlyPoint {
  hour: string;
  count: number;
  ok_count: number;
  loss_rate: number;
  p50_ms: number;
  p95_ms: number;
  jitter_ms: number;
}

export interface LinkPathStatus {
  path: LinkProbePath;
  state: "ok" | "degraded" | "down" | "unknown" | "unconfigured" | "proxy_error";
  raw_state?: string;
  state_since?: string;
  latest?: LinkSamplePoint;
  window_count: number;
  window_ok: number;
  loss_rate: number;
  baseline_p50_ms?: number;
  window_p50_ms?: number;
  window_p95_ms?: number;
  window_jitter_ms?: number;
}

export interface LinkTargetStatus {
  target: LinkTarget;
  direct?: LinkPathStatus;
  proxy?: LinkPathStatus;
  frp_status?: FrpServerStatus;
}

export interface LinkDiagnosis {
  code:
    | "no_data"
    | "healthy"
    | "local_egress_down"
    | "dns_failure"
    | "intl_direct_restricted"
    | "vps_failure"
    | "proxy_error"
    | "partial_failure";
  rule: number;
  alert: boolean;
  proxy_uncompared?: boolean;
  summary: string;
  evidence: string[];
  since?: string;
  affected_frp?: FrpServerStatus[];
}

export interface LinkStatusResponse {
  enabled: boolean;
  proxy_configured: boolean;
  window_rounds: number;
  icmp_capability: ICMPCapability;
  diagnosis: LinkDiagnosis;
  targets: LinkTargetStatus[];
  frp_servers: FrpServerStatus[];
  updated_at: string;
}

export interface LinkSamplesResponse {
  target: string;
  path: LinkProbePath;
  from: string;
  to: string;
  resolution: "raw" | "hourly";
  truncated: boolean;
  raw?: LinkSamplePoint[];
  hourly?: LinkHourlyPoint[];
}

export interface LinkRunResult {
  executed: string[];
  cached: string[];
  results: unknown[];
  status?: LinkStatusResponse;
}

export const netdiagApi = {
  latest(): Promise<{ report: NetdiagReportRecord | null }> {
    return request<{ report: NetdiagReportRecord | null }>(
      "/api/netdiag/latest",
    );
  },

  reports(page = 1, perPage = 15): Promise<NetdiagReportPage> {
    const qs = new URLSearchParams({
      page: String(page),
      per_page: String(perPage),
    });
    return request<NetdiagReportPage>(`/api/netdiag/reports?${qs.toString()}`);
  },

  run(): Promise<{ report: NetdiagReportRecord }> {
    return request<{ report: NetdiagReportRecord }>("/api/netdiag/run", {
      method: "POST",
    });
  },

  getSettings(): Promise<{
    settings: NetdiagSettings;
    warnings?: string[];
  }> {
    return request<{ settings: NetdiagSettings; warnings?: string[] }>(
      "/api/netdiag/settings",
    );
  },

  putSettings(body: NetdiagSettings): Promise<{
    settings: NetdiagSettings;
    warnings?: string[];
  }> {
    return request<{ settings: NetdiagSettings; warnings?: string[] }>(
      "/api/netdiag/settings",
      { method: "PUT", body: JSON.stringify(body) },
    );
  },

  linkStatus(): Promise<LinkStatusResponse> {
    return request<LinkStatusResponse>("/api/netdiag/link/status");
  },

  linkSamples(params: {
    target: string;
    path: LinkProbePath;
    from?: string;
    to?: string;
  }): Promise<LinkSamplesResponse> {
    const qs = new URLSearchParams({
      target: params.target,
      path: params.path,
    });
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    return request<LinkSamplesResponse>(
      `/api/netdiag/link/samples?${qs.toString()}`,
    );
  },

  linkTargets(): Promise<{
    items: LinkTarget[];
    icmp_capability: ICMPCapability;
  }> {
    return request<{ items: LinkTarget[]; icmp_capability: ICMPCapability }>(
      "/api/netdiag/link/targets",
    );
  },

  linkCreateTarget(body: LinkTargetSpec): Promise<LinkTarget> {
    return request<LinkTarget>("/api/netdiag/link/targets", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  linkApplyRecommended(): Promise<{
    items: LinkTarget[];
    added: number;
  }> {
    return request<{ items: LinkTarget[]; added: number }>(
      "/api/netdiag/link/targets/recommended",
      { method: "POST" },
    );
  },

  linkUpdateTarget(id: string, body: LinkTargetSpec): Promise<LinkTarget> {
    return request<LinkTarget>(
      `/api/netdiag/link/targets/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },

  linkDeleteTarget(id: string): Promise<{ deleted: boolean }> {
    return request<{ deleted: boolean }>(
      `/api/netdiag/link/targets/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },

  linkRun(targetIds?: string[]): Promise<LinkRunResult> {
    return request<LinkRunResult>("/api/netdiag/link/run", {
      method: "POST",
      body: JSON.stringify(
        targetIds && targetIds.length > 0 ? { target_ids: targetIds } : {},
      ),
    });
  },
};
