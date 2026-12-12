import { APIError, getStoredToken, type ReconcileChange, type ReconcilePlan } from "./api";
import type { ReconcileExecutionResult } from "./m3a-api";

async function exposureRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  if (
    options.body !== undefined &&
    !(options.body instanceof FormData) &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }
  const token = getStoredToken();
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(path, { ...options, headers });
  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { message: text };
    }
  }

  if (!res.ok) {
    if (res.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
    }
    const obj = (parsed ?? {}) as Record<string, unknown>;
    const msg =
      (typeof obj.message === "string" && obj.message) ||
      (typeof obj.error === "string" && obj.error) ||
      `HTTP ${res.status}`;
    throw new APIError(msg, res.status, undefined, obj);
  }

  return parsed as T;
}

export type ExposureStrategy =
  | "auto"
  | "frp"
  | "ipv6"
  | "hybrid"
  | "port_forward";
export type ExposureTLSMode = "acme" | "passthrough" | "none";
export type ExposureAccessMode = "public" | "basic_auth" | "lan_only";
export type ExposureStatus =
  | "draft"
  | "pending"
  | "applying"
  | "active"
  | "degraded"
  | "disabled"
  | "error";
export type ExposurePlanAction = "apply" | "enable" | "disable" | "delete";

export interface ServiceDTO {
  id: string;
  name: string;
  device?: string;
  device_name?: string;
  scheme: "http" | "https";
  host: string;
  port: number;
  upstream_tls_skip_verify: boolean;
  note: string;
  exposure_count: number;
  created: string;
  updated: string;
}

export interface ServiceInput {
  name: string;
  device?: string;
  scheme: "http" | "https";
  host: string;
  port: number;
  upstream_tls_skip_verify?: boolean;
  note?: string;
}

export interface ComponentHealth {
  status: "ok" | "degraded" | "pending" | "skipped" | "not_applicable" | string;
  message?: string;
  object_id?: string;
  reused?: boolean;
  not_after?: string;
  expected_ip?: string;
  actual_ip?: string;
  pending_count?: number;
}

export interface PortMappingHealth {
  status: "ok" | "degraded" | "not_applicable" | string;
  message?: string;
  object_id?: string;
  igd_location_host?: string;
  external_port?: number;
  internal_client?: string;
  internal_port?: number;
  protocol?: string;
  lease_seconds: number;
  remaining_seconds?: number;
  permanent_lease?: boolean;
  last_renewed_at?: string;
  expires_at?: string;
}

export interface PortForwardCheckItem {
  key: string;
  ok: boolean;
  reason_code?: string;
  detail?: string;
}

export interface PortForwardAvailabilityDTO {
  available: boolean;
  switch_enabled: boolean;
  profile_age_seconds?: number;
  nat_type?: string;
  reason_code?: string;
  reason?: string;
  checks: PortForwardCheckItem[];
}

export interface ExposureStatusDetail {
  checked_at?: string;
  applied_hostname?: string;
  needs_replan?: string;
  suggest_replan?: string;
  reused_cert_id?: string;
  mihomo_sync_error?: string;
  certificate?: ComponentHealth;
  ingress?: ComponentHealth;
  tunnel?: ComponentHealth;
  port_mapping?: PortMappingHealth;
  dns?: ComponentHealth;
  mihomo?: ComponentHealth;
  degraded_reasons?: string[];
  simple_mode_warning?: boolean;
}

export interface ExposureDTO {
  id: string;
  service: string;
  service_name?: string;
  service_upstream?: string;
  hostname: string;
  strategy: ExposureStrategy;
  resolved_strategy?: ExposureStrategy | string;
  resolve_reason?: string;
  tls_mode: ExposureTLSMode;
  access: ExposureAccessMode;
  basic_auth?: string;
  allow_admin_ui: boolean;
  frp_server?: string;
  frp_server_name?: string;
  frp_agent_linked: boolean;
  frp_public_ipv4?: string;
  frp_public_ipv6?: string;
  frp_enable_ipv6: boolean;
  frp_vhost_https_port?: number;
  frp_vhost_http_port?: number;
  ipv6_port?: number;
  ipv6_ip_source?: string;
  pf_external_port?: number;
  pf_internal_port?: number;
  dns_provider: string;
  dns_provider_name?: string;
  dns_zone?: string;
  dns_ttl: number;
  dns_proxied: boolean;
  acme_account?: string;
  mihomo_link: boolean;
  enabled: boolean;
  status: ExposureStatus;
  status_detail?: ExposureStatusDetail;
  last_applied_at?: string;
  last_error?: string;
  plan_fingerprint?: string;
  visitor_urls?: string[];
  simple_mode_no_control?: boolean;
  created: string;
  updated: string;
}

export interface ExposureInput {
  service: string;
  hostname: string;
  strategy: ExposureStrategy;
  tls_mode: ExposureTLSMode;
  access: ExposureAccessMode;
  basic_auth?: string;
  allow_admin_ui?: boolean;
  frp_server?: string;
  frp_public_ipv4?: string;
  frp_public_ipv6?: string;
  frp_enable_ipv6?: boolean;
  frp_vhost_https_port?: number;
  frp_vhost_http_port?: number;
  ipv6_ip_source?: string;
  pf_external_port?: number;
  dns_provider: string;
  dns_ttl?: number;
  dns_proxied?: boolean;
  acme_account?: string;
  mihomo_link?: boolean;
}

export interface OverwriteRecordSummary {
  provider_id: string;
  zone: string;
  name: string;
  type: string;
  old_value: string;
  new_value: string;
  remote_id?: string;
}

export interface ModulePlanGroup {
  module: string;
  changes: ReconcileChange[];
}

export interface DNSPreviewItem {
  op: string;
  provider_id: string;
  zone: string;
  name: string;
  type: string;
  value: string;
  previous_value?: string;
  ttl: number;
  proxied: boolean;
  overwrite_existing: boolean;
}

export interface CertPreviewInfo {
  mode: "reuse" | "issue" | "keep" | "delete" | "none" | string;
  certificate_id?: string;
  domains?: string[];
  owned_by?: string;
  not_after?: string;
}

export interface FRPProxyPreviewInfo {
  op: string;
  server_id: string;
  name: string;
  proxy_type: string;
  target: string;
  proxy_protocol_version?: string;
}

export interface MihomoPreviewInfo {
  enabled: boolean;
  action: "sync" | "clear" | "skipped" | string;
  entries?: string[];
  mode:
    | "auto_apply"
    | "pending_confirm"
    | "mixed"
    | "no_managed_instances"
    | "disabled"
    | string;
  managed_instances: number;
  auto_apply_instances: number;
  manual_confirm_instances: number;
  note: string;
}

export interface PortMappingPreviewInfo {
  op: string;
  igd_location_host?: string;
  external_port: number;
  internal_client?: string;
  internal_port: number;
  protocol: string;
  lease_seconds: number;
  wan_ipv4?: string;
  description?: string;
}

export interface PlanPreviewDTO {
  plan_id: string;
  exposure_id: string;
  action: ExposurePlanAction | string;
  resolved_strategy?: string;
  resolve_reason?: string;
  ipv6_port?: number;
  pf_external_port?: number;
  pf_internal_port?: number;
  plan_fingerprint: string;
  expires_at: string;
  has_changes: boolean;
  overwrite_existing: boolean;
  overwrite_records?: OverwriteRecordSummary[];
  certificate?: CertPreviewInfo;
  frp_proxy?: FRPProxyPreviewInfo;
  port_mapping?: PortMappingPreviewInfo;
  dns_records?: DNSPreviewItem[];
  mihomo?: MihomoPreviewInfo;
  groups: ModulePlanGroup[];
  plan?: ReconcilePlan;
  warnings?: string[];
  visitor_urls?: string[];
}

export interface ApplyAcceptedResponse {
  job_id: string;
  exposure_id: string;
  plan_id: string;
  action: string;
  status: string;
}

export interface ExposureJobDTO {
  id: string;
  exposure_id: string;
  plan_id: string;
  action: string;
  status: "running" | "succeeded" | "failed" | string;
  result?: ReconcileExecutionResult;
  error?: string;
  actor?: string;
  started_at: string;
  finished_at?: string;
  created: string;
  updated: string;
}

export interface OrphanItem {
  module: string;
  owner: string;
  id: string;
  summary: string;
}

export interface OrphanSummaryDTO {
  checked_at: string;
  count: number;
  items: OrphanItem[];
}

export interface OrphanPlanPreviewDTO {
  plan_id: string;
  expires_at: string;
  items: OrphanItem[];
  plan?: ReconcilePlan;
  warnings?: string[];
}

export interface ConflictItem {
  resource: string;
  conflict_id: string;
  conflict_owner?: string;
  detail: string;
}

export function parseExposureOwnerId(ownedBy?: string): string | null {
  const trimmed = (ownedBy ?? "").trim();
  if (!trimmed.startsWith("exposure:")) return null;
  const id = trimmed.slice("exposure:".length).trim();
  return id || null;
}

export const exposureApi = {
  // Services
  listServices(): Promise<{ items: ServiceDTO[] }> {
    return exposureRequest<{ items: ServiceDTO[] }>("/api/services");
  },
  getService(id: string): Promise<ServiceDTO> {
    return exposureRequest<ServiceDTO>(`/api/services/${encodeURIComponent(id)}`);
  },
  createService(body: ServiceInput): Promise<ServiceDTO> {
    return exposureRequest<ServiceDTO>("/api/services", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateService(id: string, body: ServiceInput): Promise<ServiceDTO> {
    return exposureRequest<ServiceDTO>(
      `/api/services/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  },
  deleteService(id: string): Promise<{ deleted: boolean }> {
    return exposureRequest<{ deleted: boolean }>(
      `/api/services/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },

  // Exposures
  listExposures(): Promise<{ items: ExposureDTO[] }> {
    return exposureRequest<{ items: ExposureDTO[] }>("/api/exposures");
  },
  getExposure(id: string): Promise<ExposureDTO> {
    return exposureRequest<ExposureDTO>(
      `/api/exposures/${encodeURIComponent(id)}`,
    );
  },
  createExposure(body: ExposureInput): Promise<ExposureDTO> {
    return exposureRequest<ExposureDTO>("/api/exposures", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateExposure(id: string, body: ExposureInput): Promise<ExposureDTO> {
    return exposureRequest<ExposureDTO>(
      `/api/exposures/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  },
  deleteDraftExposure(id: string): Promise<{ deleted: boolean }> {
    return exposureRequest<{ deleted: boolean }>(
      `/api/exposures/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },
  previewPlan(
    id: string,
    action: ExposurePlanAction = "apply",
  ): Promise<PlanPreviewDTO> {
    return exposureRequest<PlanPreviewDTO>(
      `/api/exposures/${encodeURIComponent(id)}/plan`,
      {
        method: "POST",
        body: JSON.stringify({ action }),
      },
    );
  },
  applyPlan(
    id: string,
    planId: string,
    confirmOverwrite = false,
  ): Promise<ApplyAcceptedResponse> {
    return exposureRequest<ApplyAcceptedResponse>(
      `/api/exposures/${encodeURIComponent(id)}/plans/${encodeURIComponent(planId)}/apply`,
      {
        method: "POST",
        body: JSON.stringify({ confirm_overwrite: confirmOverwrite }),
      },
    );
  },
  listJobs(id: string, limit = 20): Promise<{ items: ExposureJobDTO[] }> {
    return exposureRequest<{ items: ExposureJobDTO[] }>(
      `/api/exposures/${encodeURIComponent(id)}/jobs?limit=${limit}`,
    );
  },
  getJob(jobId: string): Promise<ExposureJobDTO> {
    return exposureRequest<ExposureJobDTO>(
      `/api/exposure-jobs/${encodeURIComponent(jobId)}`,
    );
  },
  refreshHealth(id: string): Promise<ExposureDTO> {
    return exposureRequest<ExposureDTO>(
      `/api/exposures/${encodeURIComponent(id)}/health`,
      { method: "POST" },
    );
  },
  retryMihomoSync(id: string): Promise<ExposureDTO> {
    return exposureRequest<ExposureDTO>(
      `/api/exposures/${encodeURIComponent(id)}/mihomo-sync`,
      { method: "POST" },
    );
  },

  // Port forwarding strategy availability (read-only profile check, zero SOAP)
  getPortForwardAvailability(): Promise<PortForwardAvailabilityDTO> {
    return exposureRequest<PortForwardAvailabilityDTO>(
      "/api/exposure/strategies/port_forward/availability",
    );
  },

  // Orphans
  getOrphans(): Promise<OrphanSummaryDTO> {
    return exposureRequest<OrphanSummaryDTO>("/api/exposures/orphans");
  },
  previewOrphanPlan(owner?: string): Promise<OrphanPlanPreviewDTO> {
    return exposureRequest<OrphanPlanPreviewDTO>(
      "/api/exposures/orphans/plan",
      {
        method: "POST",
        body: JSON.stringify(owner ? { owner } : {}),
      },
    );
  },
  applyOrphanPlan(
    planId: string,
  ): Promise<{ success: boolean; result?: ReconcileExecutionResult }> {
    return exposureRequest<{
      success: boolean;
      result?: ReconcileExecutionResult;
    }>(`/api/exposures/orphans/plans/${encodeURIComponent(planId)}/apply`, {
      method: "POST",
    });
  },
};
