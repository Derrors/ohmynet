import { APIError, getStoredToken } from "./api";

async function agentRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body !== undefined && !headers.has("Content-Type")) {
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
    const obj = (parsed ?? {}) as Record<string, unknown>;
    const msg =
      (typeof obj.message === "string" && obj.message) ||
      (typeof obj.error === "string" && obj.error) ||
      `HTTP ${res.status}`;
    throw new APIError(msg, res.status, undefined, obj);
  }

  return parsed as T;
}

export interface AgentPublicIPInfo {
  ipv4?: string[];
  ipv6?: string[];
  ipv4_available: boolean;
  ipv6_available: boolean;
}

export interface FRPSAllowPort {
  single?: number;
  start?: number;
  end?: number;
}

export interface FRPSConfig {
  bind_port: number;
  vhost_http_port?: number;
  vhost_https_port?: number;
  sub_domain_host?: string;
  tls_force?: boolean;
  max_pool_count?: number;
  allow_ports?: FRPSAllowPort[];
  max_ports_per_client?: number;
  log_level?: string;
}

export interface FRPSProxyStatus {
  name: string;
  type: string;
  status: string;
  user?: string;
  client_id?: string;
  remote_port?: number;
  cur_conns: number;
  today_traffic_in: number;
  today_traffic_out: number;
  last_start_at?: number;
  last_close_at?: number;
}

export interface FRPSStatusResponse {
  running: boolean;
  config_version: string;
  generation: number;
  last_error?: string;
  bind_addr: string;
  bind_port: number;
  vhost_http_port?: number;
  vhost_https_port?: number;
  client_counts: number;
  cur_conns: number;
  today_traffic_in: number;
  today_traffic_out: number;
  proxy_type_counts?: Record<string, number>;
  active_tcp_ports?: number[];
  proxies?: FRPSProxyStatus[];
  metrics_scope_note?: string;
}

export interface DesiredFRPSConfigDTO {
  config: FRPSConfig;
  auth_token_secret_id: string;
  applied_config?: FRPSConfig;
  applied_auth_token_secret_id?: string;
  applied_version?: string;
  last_applied_at?: string;
}

export type AgentStatus =
  | "unknown"
  | "online"
  | "offline"
  | "fingerprint_mismatch"
  | "auth_failed";

export interface AgentDTO {
  id: string;
  name: string;
  url: string;
  spki_sha256: string;
  token_secret_id?: string;
  has_pending_token: boolean;
  enabled: boolean;
  status: AgentStatus;
  last_error?: string;
  last_seen?: string;
  version?: string;
  frp_version?: string;
  capabilities?: string[];
  public_ips: AgentPublicIPInfo;
  resolved_ips?: string[];
  resolved_at?: string;
  allow_private_probe_targets: boolean;
  self_addr_configured: boolean;
  in_container: boolean;
  frps_ca_cert_configured: boolean;
  frps_ca_changed_at?: string;
  last_frps_status?: FRPSStatusResponse;
  desired_frps_config?: DesiredFRPSConfigDTO;
  created: string;
  updated: string;
}

export interface PairAgentInput {
  name: string;
  url: string;
  spki_sha256: string;
  pair_code: string;
  enabled?: boolean;
}

export interface UpdateAgentInput {
  name?: string;
  enabled?: boolean;
  ack_frps_ca_changed?: boolean;
}

export interface DesiredFRPSConfigInput {
  config: FRPSConfig;
  auth_token_secret_id: string;
}

export interface ConfigFieldDiff {
  field: string;
  action: "add" | "update" | "remove" | "unchanged";
  before?: unknown;
  after?: unknown;
}

export interface FRPSPlanPreview {
  plan_id: string;
  agent_id: string;
  agent_name: string;
  target: string;
  mode: "apply" | "revert";
  snapshot_id?: string;
  current_version: string;
  current_configured: boolean;
  noop: boolean;
  diffs: ConfigFieldDiff[];
  warnings?: string[];
}

export interface AgentSnapshotMetadata {
  id: string;
  module: string;
  target: string;
  encrypted: boolean;
  created_by: string;
  applied_at?: string;
  note?: string;
  created: string;
}

export interface AgentApplyResult {
  plan_id: string;
  success: boolean;
  error?: string;
}

// ---------- Inbound Reachability (netdiag + agent) ----------

export interface InboundIngressCheck {
  listen_addr: string;
  target_ip: string;
  port: number;
  sni: string;
  status: string;
  cert_matched: boolean;
  expected_sha256?: string;
  observed_sha256?: string;
  duration_ms: number;
  error?: string;
}

export interface InboundFRPSPortCheck {
  agent_id: string;
  server_id: string;
  server_name: string;
  proxy_id: string;
  proxy_name: string;
  port: number;
  status: string;
  duration_ms: number;
  error?: string;
}

export interface CandidatePortResult {
  port: number;
  status:
    | "open"
    | "blocked"
    | "skipped_in_use"
    | "nonce_mismatch"
    | "unreachable"
    | "no_route_family"
    | "rejected"
    | "bind_error";
  probe_status?: string;
  nonce_matched: boolean;
  duration_ms: number;
  reason?: string;
}

export interface CandidatePortsReport {
  checked_at: string;
  agent_id: string;
  agent_name: string;
  target_ip: string;
  is_private_target: boolean;
  results: CandidatePortResult[];
  open_ports?: number[];
}

export interface InboundReport {
  status: "no_agent" | "ok" | "partial" | "failed";
  agent_id?: string;
  agent_name?: string;
  allow_private_probe_targets?: boolean;
  ingress_checks?: InboundIngressCheck[];
  frps_port_checks?: InboundFRPSPortCheck[];
  candidate_ports?: CandidatePortsReport;
  message?: string;
}

export interface LocalTargetOption {
  ip: string;
  family: "ipv6" | "ipv4";
  is_private: boolean;
  is_default: boolean;
}

export interface LocalTargetsResponse {
  targets: LocalTargetOption[];
  default_ipv6: string;
  default_ports: number[];
}

export interface CandidatePortCheckInput {
  agent_id?: string;
  target_ip?: string;
  ports?: number[];
}

export interface InboundPortProbeInput {
  agent_id?: string;
  target_ip?: string;
  port: number;
  mode: "tcp" | "tls" | "frps_port";
  sni?: string;
  timeout_sec?: number;
}

export interface ProbeResult {
  ip?: string;
  port: number;
  mode: string;
  status: string;
  duration_ms: number;
  error?: string;
  cert_sha256?: string;
  tls_version?: string;
  tls_negotiated?: string;
  nonce?: string;
}

export const agentApi = {
  list: () => agentRequest<{ items: AgentDTO[] }>("/api/agents"),
  get: (id: string) => agentRequest<AgentDTO>(`/api/agents/${id}`),
  pair: (body: PairAgentInput) =>
    agentRequest<AgentDTO>("/api/agents/pair", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  update: (id: string, body: UpdateAgentInput) =>
    agentRequest<AgentDTO>(`/api/agents/${id}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  remove: (id: string, force = false) =>
    agentRequest<void>(
      `/api/agents/${id}${force ? "?force=true" : ""}`,
      { method: "DELETE" },
    ),
  poll: (id: string) =>
    agentRequest<AgentDTO>(`/api/agents/${id}/poll`, { method: "POST" }),
  rotateToken: (id: string) =>
    agentRequest<AgentDTO>(`/api/agents/${id}/rotate-token`, {
      method: "POST",
    }),
  saveFRPSConfig: (id: string, body: DesiredFRPSConfigInput) =>
    agentRequest<DesiredFRPSConfigDTO>(`/api/agents/${id}/frps/config`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  previewFRPS: (id: string) =>
    agentRequest<FRPSPlanPreview>(`/api/agents/${id}/frps/preview`, {
      method: "POST",
    }),
  applyFRPS: (id: string, planId: string) =>
    agentRequest<AgentApplyResult>(`/api/agents/${id}/frps/apply`, {
      method: "POST",
      body: JSON.stringify({ plan_id: planId }),
    }),
  listSnapshots: (id: string) =>
    agentRequest<{ items: AgentSnapshotMetadata[] }>(
      `/api/agents/${id}/frps/snapshots`,
    ),
  previewRevert: (id: string, snapId: string) =>
    agentRequest<FRPSPlanPreview>(
      `/api/agents/${id}/frps/snapshots/${snapId}/preview-revert`,
      { method: "POST" },
    ),
};

export const inboundApi = {
  localTargets: () =>
    agentRequest<LocalTargetsResponse>("/api/netdiag/inbound/local-targets"),
  runCandidatePorts: (body: CandidatePortCheckInput) =>
    agentRequest<CandidatePortsReport>("/api/netdiag/inbound/candidate-ports", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  probe: (body: InboundPortProbeInput) =>
    agentRequest<ProbeResult>("/api/netdiag/inbound/probe", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};
