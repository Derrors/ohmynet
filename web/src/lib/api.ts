import type { InboundReport } from "./agent-api";

export const AUTH_TOKEN_KEY = "ohmynet-auth-token";

export class APIError extends Error {
  status: number;
  retryAfter?: number;
  data?: Record<string, unknown>;

  constructor(
    message: string,
    status: number,
    retryAfter?: number,
    data?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "APIError";
    this.status = status;
    this.retryAfter = retryAfter;
    this.data = data;
  }
}

export interface HealthResponse {
  code: number;
  message: string;
  data: {
    version: string;
    commit: string;
    build_time: string;
    secrets_key_mismatch?: boolean;
    canBackup?: boolean;
    realIP?: string;
    possibleProxyHeader?: string;
  };
}

export interface UserInfo {
  id: string;
  email: string;
  name: string;
  role: string;
}

export interface AuthResponse {
  token: string;
  user: UserInfo;
}

export interface SecretMetadata {
  id: string;
  name: string;
  kind: string;
  description: string;
  key_version: number;
  created: string;
  updated: string;
}

export interface AuditEntry {
  id: string;
  time: string;
  actor: string;
  action: string;
  target: string;
  result: "ok" | "error";
  detail: Record<string, unknown>;
  ip: string;
}

export interface AuditPage {
  page: number;
  perPage: number;
  totalItems: number;
  totalPages: number;
  items: AuditEntry[];
}

// ---------- M1 netdiag types ----------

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

export interface NetdiagSettings {
  echo_sources_v4: string[];
  echo_sources_v6: string[];
  dns_upstreams: string[];
  interval_minutes: number;
}

// ---------- M1 ddns types ----------

export interface DDNSMeta {
  fake_provider_enabled: boolean;
  provider_types: string[];
  ip_source_kinds: string[];
}

export interface DNSProviderDTO {
  id: string;
  name: string;
  type: string;
  credential: string;
  credential_name?: string;
  zones?: string[];
  enabled: boolean;
  created: string;
  updated: string;
}

export interface IPSourceDTO {
  id: string;
  name: string;
  kind: "interface" | "upnp_wan" | "http_echo" | "neighbor" | "static";
  family: 4 | 6;
  params: Record<string, unknown>;
  owned_by?: string;
  created: string;
  updated: string;
}

export interface DNSRecordDTO {
  id: string;
  provider: string;
  provider_name?: string;
  provider_type?: string;
  zone: string;
  name: string;
  type: "A" | "AAAA";
  source: string;
  source_name?: string;
  source_kind?: string;
  ttl: number;
  proxied: boolean;
  owned_by: string;
  enabled: boolean;
  verify_ns: boolean;
  last_ip: string;
  last_sync: string;
  last_error: string;
  remote_id: string;
  next_retry_at: string;
  fail_count: number;
  created: string;
  updated: string;
}

export interface RecordDraft {
  provider: string;
  zone: string;
  name: string;
  type: "A" | "AAAA";
  source: string;
  ttl: number;
  proxied: boolean;
  enabled?: boolean;
  verify_ns: boolean;
}

export interface ReconcileChange {
  module: string;
  target: string;
  op: "create" | "update" | "delete" | "noop";
  before?: Record<string, unknown> | null;
  after?: Record<string, unknown> | null;
  reversible: boolean;
}

export interface ReconcilePlan {
  id: string;
  source: string;
  changes: ReconcileChange[];
  warns?: string[];
}

export interface ManualAction {
  change: ReconcileChange;
  reason: string;
}

export interface PlanPreview {
  plan_id: string;
  action: "create" | "update" | "sync" | "delete";
  record_id?: string;
  expires_at: string;
  desired_ip?: string;
  delete_remote?: boolean;
  overwrite_existing?: boolean;
  existing_remote?: {
    id?: string;
    zone: string;
    name: string;
    type: string;
    value: string;
    ttl: number;
    proxied?: boolean;
  };
  plan: ReconcilePlan;
  draft?: RecordDraft;
}

export interface ApplyPlanResponse {
  success: boolean;
  action: string;
  record?: DNSRecordDTO;
  deleted_record_id?: string;
  local_persist_failed?: boolean;
  manual_actions?: ManualAction[];
  warnings?: string[];
  ns_verified?: boolean;
}

export interface SyncRecordResponse {
  changed: boolean;
  record: DNSRecordDTO;
  warnings?: string[];
  ns_verified?: boolean;
}

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) {
      window.localStorage.setItem(AUTH_TOKEN_KEY, token);
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_KEY);
    }
  } catch {
    // ignore
  }
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  auth = true,
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (auth) {
    const token = getStoredToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const res = await fetch(path, {
    ...init,
    headers,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: Record<string, unknown> | null = null;
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const msg =
      (parsed && typeof parsed.message === "string" && parsed.message) ||
      (parsed && typeof parsed.error === "string" && parsed.error) ||
      res.statusText ||
      `HTTP ${res.status}`;
    const retryAfter =
      parsed && typeof parsed.retry_after === "number"
        ? parsed.retry_after
        : undefined;
    throw new APIError(msg, res.status, retryAfter, parsed ?? undefined);
  }

  return (parsed ?? {}) as T;
}

export const api = {
  health(): Promise<HealthResponse> {
    return request<HealthResponse>("/api/health", {}, false);
  },

  authStatus(): Promise<{ initialized: boolean }> {
    return request<{ initialized: boolean }>("/api/auth/status", {}, false);
  },

  setup(body: {
    token: string;
    email: string;
    password: string;
    name?: string;
  }): Promise<AuthResponse> {
    return request<AuthResponse>(
      "/api/auth/setup",
      { method: "POST", body: JSON.stringify(body) },
      false,
    );
  },

  login(body: { email: string; password: string }): Promise<AuthResponse> {
    return request<AuthResponse>(
      "/api/auth/login",
      { method: "POST", body: JSON.stringify(body) },
      false,
    );
  },

  logout(): Promise<void> {
    return request<void>("/api/auth/logout", { method: "POST" }, true);
  },

  me(): Promise<UserInfo> {
    return request<UserInfo>("/api/auth/me", {}, true);
  },

  listSecrets(): Promise<{ items: SecretMetadata[] }> {
    return request<{ items: SecretMetadata[] }>("/api/secrets", {}, true);
  },

  createSecret(body: {
    name: string;
    kind: string;
    description: string;
    value: string;
  }): Promise<SecretMetadata> {
    return request<SecretMetadata>(
      "/api/secrets",
      { method: "POST", body: JSON.stringify(body) },
      true,
    );
  },

  updateSecret(
    id: string,
    body: {
      name?: string;
      kind?: string;
      description?: string;
      value?: string;
    },
  ): Promise<SecretMetadata> {
    return request<SecretMetadata>(
      `/api/secrets/${encodeURIComponent(id)}`,
      { method: "PATCH", body: JSON.stringify(body) },
      true,
    );
  },

  deleteSecret(id: string): Promise<void> {
    return request<void>(
      `/api/secrets/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      true,
    );
  },

  queryAudit(params: {
    page?: number;
    perPage?: number;
    action?: string;
    actor?: string;
    from?: string;
    to?: string;
  }): Promise<AuditPage> {
    const qs = new URLSearchParams();
    if (params.page) qs.set("page", String(params.page));
    if (params.perPage) qs.set("perPage", String(params.perPage));
    if (params.action) qs.set("action", params.action);
    if (params.actor) qs.set("actor", params.actor);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<AuditPage>(`/api/audit${suffix}`, {}, true);
  },

  // ---------- netdiag ----------
  netdiagLatest(): Promise<{ report: NetdiagReportRecord | null }> {
    return request<{ report: NetdiagReportRecord | null }>(
      "/api/netdiag/latest",
      {},
      true,
    );
  },

  netdiagReports(page = 1, perPage = 15): Promise<NetdiagReportPage> {
    const qs = new URLSearchParams({
      page: String(page),
      per_page: String(perPage),
    });
    return request<NetdiagReportPage>(
      `/api/netdiag/reports?${qs.toString()}`,
      {},
      true,
    );
  },

  netdiagRun(): Promise<{ report: NetdiagReportRecord }> {
    return request<{ report: NetdiagReportRecord }>(
      "/api/netdiag/run",
      { method: "POST" },
      true,
    );
  },

  netdiagGetSettings(): Promise<{
    settings: NetdiagSettings;
    warnings?: string[];
  }> {
    return request<{ settings: NetdiagSettings; warnings?: string[] }>(
      "/api/netdiag/settings",
      {},
      true,
    );
  },

  netdiagPutSettings(body: NetdiagSettings): Promise<{
    settings: NetdiagSettings;
    warnings?: string[];
  }> {
    return request<{ settings: NetdiagSettings; warnings?: string[] }>(
      "/api/netdiag/settings",
      { method: "PUT", body: JSON.stringify(body) },
      true,
    );
  },

  // ---------- ddns ----------
  ddnsMeta(): Promise<DDNSMeta> {
    return request<DDNSMeta>("/api/ddns/meta", {}, true);
  },

  ddnsListProviders(): Promise<{ items: DNSProviderDTO[] }> {
    return request<{ items: DNSProviderDTO[] }>("/api/ddns/providers", {}, true);
  },

  ddnsCreateProvider(body: {
    name: string;
    type: string;
    credential: string;
    zones?: string[];
    enabled?: boolean;
  }): Promise<DNSProviderDTO> {
    return request<DNSProviderDTO>(
      "/api/ddns/providers",
      { method: "POST", body: JSON.stringify(body) },
      true,
    );
  },

  ddnsUpdateProvider(
    id: string,
    body: {
      name: string;
      type: string;
      credential: string;
      zones?: string[];
      enabled?: boolean;
    },
  ): Promise<DNSProviderDTO> {
    return request<DNSProviderDTO>(
      `/api/ddns/providers/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
      true,
    );
  },

  ddnsDeleteProvider(id: string): Promise<void> {
    return request<void>(
      `/api/ddns/providers/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      true,
    );
  },

  ddnsValidateProvider(
    id: string,
  ): Promise<{ valid: boolean; error?: string }> {
    return request<{ valid: boolean; error?: string }>(
      `/api/ddns/providers/${encodeURIComponent(id)}/validate`,
      { method: "POST" },
      true,
    );
  },

  ddnsListIPSources(): Promise<{ items: IPSourceDTO[] }> {
    return request<{ items: IPSourceDTO[] }>("/api/ddns/ip-sources", {}, true);
  },

  ddnsCreateIPSource(body: {
    name: string;
    kind: string;
    family: 4 | 6;
    params: Record<string, unknown>;
  }): Promise<IPSourceDTO> {
    return request<IPSourceDTO>(
      "/api/ddns/ip-sources",
      { method: "POST", body: JSON.stringify(body) },
      true,
    );
  },

  ddnsUpdateIPSource(
    id: string,
    body: {
      name: string;
      kind: string;
      family: 4 | 6;
      params: Record<string, unknown>;
    },
  ): Promise<IPSourceDTO> {
    return request<IPSourceDTO>(
      `/api/ddns/ip-sources/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
      true,
    );
  },

  ddnsDeleteIPSource(id: string): Promise<void> {
    return request<void>(
      `/api/ddns/ip-sources/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      true,
    );
  },

  ddnsListRecords(): Promise<{ items: DNSRecordDTO[] }> {
    return request<{ items: DNSRecordDTO[] }>("/api/ddns/records", {}, true);
  },

  ddnsPatchRecordEnabled(id: string, enabled: boolean): Promise<DNSRecordDTO> {
    return request<DNSRecordDTO>(
      `/api/ddns/records/${encodeURIComponent(id)}`,
      { method: "PATCH", body: JSON.stringify({ enabled }) },
      true,
    );
  },

  ddnsPlanCreateRecord(draft: RecordDraft): Promise<PlanPreview> {
    return request<PlanPreview>(
      "/api/ddns/records/plan",
      { method: "POST", body: JSON.stringify(draft) },
      true,
    );
  },

  ddnsPlanRecord(
    id: string,
    body: {
      action: "sync" | "update" | "delete";
      delete_remote?: boolean;
      draft?: RecordDraft;
    },
  ): Promise<PlanPreview> {
    return request<PlanPreview>(
      `/api/ddns/records/${encodeURIComponent(id)}/plan`,
      { method: "POST", body: JSON.stringify(body) },
      true,
    );
  },

  ddnsApplyPlan(planId: string): Promise<ApplyPlanResponse> {
    return request<ApplyPlanResponse>(
      `/api/ddns/plans/${encodeURIComponent(planId)}/apply`,
      { method: "POST" },
      true,
    );
  },

  ddnsSyncRecord(id: string): Promise<SyncRecordResponse> {
    return request<SyncRecordResponse>(
      `/api/ddns/records/${encodeURIComponent(id)}/sync`,
      { method: "POST" },
      true,
    );
  },
};
