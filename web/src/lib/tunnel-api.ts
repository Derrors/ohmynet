import { request as tunnelRequest } from "./http-client";
import type { WarningItem } from "./reconcile-warnings";

export interface DisabledFeatureInfo {
  name: string;
  reason: string;
}

export interface TunnelCapabilities {
  allowed_protocols: string[];
  disabled_protocols: DisabledFeatureInfo[];
  allowed_auth_methods: string[];
  disabled_auth_methods: DisabledFeatureInfo[];
  allowed_proxy_types: string[];
  disabled_proxy_types: DisabledFeatureInfo[];
  allowed_visitor_types: string[];
  disabled_visitor_types: DisabledFeatureInfo[];
  allowed_plugins: string[];
  disabled_plugins: DisabledFeatureInfo[];
}

export interface ManagedStatusInstance {
  instance_id: string;
  instance_name: string;
  manage_config: boolean;
  auto_apply_owned: boolean;
  enabled: boolean;
  has_pending_changes: boolean;
  pending_change_count: number;
  warnings?: WarningItem[];
  error?: string;
}

export interface ManagedStatusSummary {
  total_instances: number;
  managed_instances: number;
  unmanaged_instances: number;
  pending_instances: number;
  has_any_pending_changes: boolean;
  instances: ManagedStatusInstance[];
}

export interface FRPTransportTLS {
  enable?: boolean;
  disable_custom_tls_first_byte?: boolean;
  server_name?: string;
}

export interface FRPTransportSpec {
  protocol?: string;
  tcp_mux?: boolean;
  heartbeat_interval?: number;
  heartbeat_timeout?: number;
  pool_count?: number;
  tls?: FRPTransportTLS;
}

export interface FRPLogSpec {
  level?: string;
  max_days?: number;
}

export interface FRPServerDTO {
  id: string;
  name: string;
  server_addr: string;
  server_port: number;
  user: string;
  auth_method: string;
  auth_secret: string;
  auth_config: Record<string, unknown>;
  transport: FRPTransportSpec;
  log_config: FRPLogSpec;
  metadatas: Record<string, string>;
  tls_client_key: string;
  tls_client_cert: string;
  tls_trusted_ca: string;
  tls_insecure_skip_verify: boolean;
  tls_unverified: boolean;
  warnings?: string[];
  description: string;
  enabled: boolean;
  auto_start: boolean;
  agent_id?: string;
  agent_name?: string;
  agent_frps_ca_changed_at?: string;
  status: "stopped" | "starting" | "running" | "error";
  last_error: string;
  resolved_ips: string[];
  resolved_at: string;
  bound_local_ip: string;
  proxy_count: number;
  online_proxy_count: number;
  visitor_count: number;
  published?: boolean;
  published_enabled?: boolean;
  pending_action?: FRPPendingAction;
  pending_changes_count?: number;
  unsupported_reason?: string;
  published_unsupported_reason?: string;
  created: string;
  updated: string;
}

export type FRPPendingAction = "" | "create" | "update" | "delete";

export interface FRPServerInput {
  name: string;
  agent_id?: string;
  server_addr: string;
  server_port: number;
  user?: string;
  auth_method: string;
  auth_secret?: string;
  auth_config?: Record<string, unknown>;
  transport?: FRPTransportSpec;
  log_config?: FRPLogSpec;
  metadatas?: Record<string, string>;
  tls_client_key?: string;
  tls_client_cert?: string;
  tls_trusted_ca?: string;
  tls_insecure_skip_verify?: boolean;
  description?: string;
  enabled?: boolean;
  auto_start?: boolean;
}

export interface FRPProxyDTO {
  id: string;
  server: string;
  name: string;
  proxy_type: string;
  local_ip: string;
  local_port: number;
  remote_port: number;
  subdomain: string;
  custom_domains: string[];
  transport: Record<string, unknown>;
  plugin: Record<string, unknown>;
  secret_key: string;
  http_password: string;
  plugin_password: string;
  plugin_tls_key: string;
  allow_users: string[];
  health_check: Record<string, unknown>;
  options: Record<string, unknown>;
  description: string;
  enabled: boolean;
  boot_status: "offline" | "online" | "error";
  last_error: string;
  owned_by: string;
  published?: boolean;
  pending_action?: FRPPendingAction;
  unsupported_reason?: string;
  created: string;
  updated: string;
}

export interface FRPProxyInput {
  name: string;
  proxy_type: string;
  local_ip?: string;
  local_port?: number;
  remote_port?: number;
  subdomain?: string;
  custom_domains?: string[];
  transport?: Record<string, unknown>;
  plugin?: Record<string, unknown>;
  secret_key?: string;
  http_password?: string;
  plugin_password?: string;
  plugin_tls_key?: string;
  allow_users?: string[];
  health_check?: Record<string, unknown>;
  options?: Record<string, unknown>;
  description?: string;
  enabled?: boolean;
}

export interface FRPVisitorDTO {
  id: string;
  server: string;
  name: string;
  visitor_type: string;
  server_name: string;
  server_user: string;
  secret_key: string;
  bind_addr: string;
  bind_port: number;
  keep_tunnel_open: boolean;
  fallback_to: string;
  fallback_timeout_ms: number;
  transport: Record<string, unknown>;
  description: string;
  enabled: boolean;
  published?: boolean;
  pending_action?: FRPPendingAction;
  unsupported_reason?: string;
  created: string;
  updated: string;
}

export interface FRPVisitorInput {
  name: string;
  visitor_type: string;
  server_name: string;
  server_user?: string;
  secret_key?: string;
  bind_addr?: string;
  bind_port?: number;
  keep_tunnel_open?: boolean;
  fallback_to?: string;
  fallback_timeout_ms?: number;
  transport?: Record<string, unknown>;
  description?: string;
  enabled?: boolean;
}

export interface FRPExportCertFile {
  rel_path: string;
  content: string;
}

export interface FRPExportResponse {
  server_id: string;
  server_name: string;
  include_secrets: boolean;
  toml: string;
  cert_files?: FRPExportCertFile[];
}

export interface FRPLogEntry {
  id: string;
  line: string;
}

export interface FRPLogsResponse {
  server_id: string;
  lines: string[];
  entries?: FRPLogEntry[];
}

export interface FRPLogTicketResponse {
  ticket: string;
  expires_in_seconds: number;
}

export interface FRPImportWarning {
  code: string;
  target?: string;
  detail?: string;
}

export interface FRPImportPreviewServer {
  name: string;
  server_addr: string;
  server_port: number;
  user: string;
  auth_method: string;
  protocol: string;
  tls_enabled: boolean;
  is_duplicate: boolean;
  name_conflict?: boolean;
  existing_id?: string;
  secret_fields: string[];
  will_disable: boolean;
  disable_reasons?: string[];
  will_reject?: boolean;
  reject_reasons?: string[];
}

export interface FRPImportPreviewProxy {
  name: string;
  original_name?: string;
  proxy_type: string;
  local_ip: string;
  local_port: number;
  remote_port: number;
  subdomain?: string;
  custom_domains?: string[];
  plugin_type?: string;
  is_duplicate: boolean;
  existing_id?: string;
  secret_fields: string[];
  will_disable: boolean;
  disable_reasons?: string[];
  will_reject?: boolean;
  reject_reasons?: string[];
}

export interface FRPImportPreviewVisitor {
  name: string;
  original_name?: string;
  visitor_type: string;
  server_name: string;
  original_server_name?: string;
  bind_addr: string;
  bind_port: number;
  is_duplicate: boolean;
  existing_id?: string;
  secret_fields: string[];
  will_disable: boolean;
  disable_reasons?: string[];
  will_reject?: boolean;
  reject_reasons?: string[];
}

export interface FRPImportPreviewResponse {
  format: "toml" | "zip";
  server: FRPImportPreviewServer;
  proxies: FRPImportPreviewProxy[];
  visitors: FRPImportPreviewVisitor[];
  warnings: FRPImportWarning[];
}

export type FRPImportConflictMode = "skip" | "rename";

export interface FRPImportConfirmResult {
  server_id: string;
  server_name: string;
  server_action: "created" | "renamed" | "skipped";
  proxies_created: number;
  proxies_renamed: number;
  proxies_skipped: number;
  proxies_disabled: number;
  visitors_created: number;
  visitors_renamed: number;
  visitors_skipped: number;
  visitors_disabled: number;
  secrets_created: number;
  warnings: FRPImportWarning[];
}

export interface FRPTunnelFieldDiff {
  field: string;
  before?: unknown;
  after?: unknown;
}

export interface FRPTunnelDiffItem {
  resource_kind: "server" | "proxy" | "visitor";
  resource_id: string;
  name: string;
  action: "create" | "update" | "delete" | "enable" | "disable";
  fields?: FRPTunnelFieldDiff[];
}

export interface FRPServerPlanPreview {
  server_id: string;
  server_name: string;
  op: "create" | "update" | "delete" | "noop";
  items: FRPTunnelDiffItem[];
  validation_error?: string;
}

export interface FRPTunnelPlanPreview {
  plan_id: string;
  expires_at?: string;
  noop: boolean;
  has_changes: boolean;
  servers: FRPServerPlanPreview[];
  warnings?: string[];
}

export interface FRPTunnelPlanStepChange {
  module: string;
  target: string;
  op: string;
  reversible?: boolean;
}

export interface FRPTunnelPlanStepResult {
  change?: FRPTunnelPlanStepChange;
  status:
    | "applied"
    | "failed"
    | "reverted"
    | "revert_failed"
    | "skipped"
    | string;
  error?: string;
  error_code?: string;
  error_params?: Record<string, string | number>;
  rollback_error?: string;
  warnings?: string[];
  warning_codes?: WarningItem[];
}

export interface FRPTunnelManualAction {
  change?: FRPTunnelPlanStepChange;
  reason: string;
  code?: string;
  params?: Record<string, string | number>;
}

export interface FRPTunnelPlanApplyResponse {
  plan_id: string;
  success: boolean;
  servers_applied: number;
  snapshot_ids?: Record<string, string>;
  manual_actions?: FRPTunnelManualAction[];
  result?: {
    plan_id?: string;
    source?: string;
    success?: boolean;
    steps?: FRPTunnelPlanStepResult[];
    manual_actions?: FRPTunnelManualAction[];
  };
}

export interface FRPDiscardPendingResult {
  discarded_servers: number;
  deleted_items: number;
  restored_items: number;
}

export interface FRPServerSnapshotSummary {
  id: string;
  target: string;
  content_hash: string;
  parent?: string;
  created_by?: string;
  actor_kind?: "system" | "admin" | "user" | "deleted_user" | "unknown" | string;
  actor_label?: string;
  applied_at?: string;
  note?: string;
  action?: "baseline" | "applied" | "deleted";
  created: string;
  server_name?: string;
  proxy_count: number;
  visitor_count: number;
  deleted?: boolean;
}

export interface FRPRollbackServerResult {
  server_id: string;
  snapshot_id: string;
  pending_changes_count: number;
}

export const tunnelApi = {
  getCapabilities() {
    return tunnelRequest<TunnelCapabilities>("/api/tunnel/capabilities");
  },
  getManagedStatus() {
    return tunnelRequest<ManagedStatusSummary>("/api/mihomo/managed/status");
  },
  listServers() {
    return tunnelRequest<{
      items: FRPServerDTO[];
      pending_changes_count?: number;
    }>("/api/tunnel/servers");
  },
  getServer(id: string) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}`,
    );
  },
  createServer(body: FRPServerInput) {
    return tunnelRequest<FRPServerDTO>("/api/tunnel/servers", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateServer(id: string, body: FRPServerInput) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  },
  deleteServer(id: string) {
    return tunnelRequest<void>(
      `/api/tunnel/servers/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },
  startServer(id: string) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/start`,
      { method: "POST" },
    );
  },
  stopServer(id: string) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/stop`,
      { method: "POST" },
    );
  },
  restartServer(id: string) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/restart`,
      { method: "POST" },
    );
  },
  resolveServer(id: string) {
    return tunnelRequest<FRPServerDTO>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/resolve`,
      { method: "POST" },
    );
  },
  exportServer(id: string, includeSecrets = false) {
    const q = includeSecrets ? "?include_secrets=true" : "";
    return tunnelRequest<FRPExportResponse>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/export${q}`,
    );
  },
  tailLogs(id: string, level = "", limit = 200) {
    const params = new URLSearchParams();
    if (level) params.set("level", level);
    params.set("limit", String(limit));
    return tunnelRequest<FRPLogsResponse>(
      `/api/tunnel/servers/${encodeURIComponent(id)}/logs?${params.toString()}`,
    );
  },
  issueLogTicket() {
    return tunnelRequest<FRPLogTicketResponse>("/api/tunnel/logs/ticket", {
      method: "POST",
    });
  },
  listProxies(serverId: string) {
    return tunnelRequest<{ items: FRPProxyDTO[] }>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/proxies`,
    );
  },
  createProxy(serverId: string, body: FRPProxyInput) {
    return tunnelRequest<FRPProxyDTO>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/proxies`,
      { method: "POST", body: JSON.stringify(body) },
    );
  },
  updateProxy(proxyId: string, body: FRPProxyInput) {
    return tunnelRequest<FRPProxyDTO>(
      `/api/tunnel/proxies/${encodeURIComponent(proxyId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteProxy(proxyId: string) {
    return tunnelRequest<void>(
      `/api/tunnel/proxies/${encodeURIComponent(proxyId)}`,
      { method: "DELETE" },
    );
  },
  batchProxies(ids: string[], enabled: boolean) {
    return tunnelRequest<{ updated: number }>("/api/tunnel/proxies/batch", {
      method: "POST",
      body: JSON.stringify({ ids, enabled }),
    });
  },
  listVisitors(serverId: string) {
    return tunnelRequest<{ items: FRPVisitorDTO[] }>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/visitors`,
    );
  },
  createVisitor(serverId: string, body: FRPVisitorInput) {
    return tunnelRequest<FRPVisitorDTO>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/visitors`,
      { method: "POST", body: JSON.stringify(body) },
    );
  },
  updateVisitor(visitorId: string, body: FRPVisitorInput) {
    return tunnelRequest<FRPVisitorDTO>(
      `/api/tunnel/visitors/${encodeURIComponent(visitorId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteVisitor(visitorId: string) {
    return tunnelRequest<void>(
      `/api/tunnel/visitors/${encodeURIComponent(visitorId)}`,
      { method: "DELETE" },
    );
  },
  batchVisitors(ids: string[], enabled: boolean) {
    return tunnelRequest<{ updated: number }>("/api/tunnel/visitors/batch", {
      method: "POST",
      body: JSON.stringify({ ids, enabled }),
    });
  },
  previewImportFile(file: File) {
    const fd = new FormData();
    fd.append("file", file);
    return tunnelRequest<FRPImportPreviewResponse>(
      "/api/tunnel/import/preview",
      { method: "POST", body: fd },
    );
  },
  previewImportToml(tomlContent: string, filename = "frpc.toml") {
    return tunnelRequest<FRPImportPreviewResponse>(
      "/api/tunnel/import/preview",
      {
        method: "POST",
        body: JSON.stringify({ toml_content: tomlContent, filename }),
      },
    );
  },
  confirmImportFile(
    file: File,
    opts: {
      conflict_mode: FRPImportConflictMode;
      server_name_override?: string;
      auto_start?: boolean;
    },
  ) {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("conflict_mode", opts.conflict_mode);
    if (opts.server_name_override) {
      fd.append("server_name_override", opts.server_name_override);
    }
    if (opts.auto_start) {
      fd.append("auto_start", "true");
    }
    return tunnelRequest<FRPImportConfirmResult>("/api/tunnel/import/confirm", {
      method: "POST",
      body: fd,
    });
  },
  confirmImportToml(
    tomlContent: string,
    opts: {
      conflict_mode: FRPImportConflictMode;
      server_name_override?: string;
      auto_start?: boolean;
      filename?: string;
    },
  ) {
    return tunnelRequest<FRPImportConfirmResult>("/api/tunnel/import/confirm", {
      method: "POST",
      body: JSON.stringify({
        toml_content: tomlContent,
        filename: opts.filename ?? "frpc.toml",
        conflict_mode: opts.conflict_mode,
        server_name_override: opts.server_name_override,
        auto_start: opts.auto_start,
      }),
    });
  },
  previewPlan(serverId?: string) {
    return tunnelRequest<FRPTunnelPlanPreview>("/api/tunnel/plans/preview", {
      method: "POST",
      body: JSON.stringify(serverId ? { server_id: serverId } : {}),
    });
  },
  applyPlan(planId: string) {
    return tunnelRequest<FRPTunnelPlanApplyResponse>(
      `/api/tunnel/plans/${encodeURIComponent(planId)}/apply`,
      { method: "POST" },
    );
  },
  discardPending(serverId?: string) {
    return tunnelRequest<FRPDiscardPendingResult>(
      "/api/tunnel/pending/discard",
      {
        method: "POST",
        body: JSON.stringify(serverId ? { server_id: serverId } : {}),
      },
    );
  },
  listServerSnapshots(serverId: string) {
    return tunnelRequest<{ items: FRPServerSnapshotSummary[] }>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/snapshots`,
    );
  },
  rollbackServerSnapshot(serverId: string, snapshotId: string) {
    return tunnelRequest<FRPRollbackServerResult>(
      `/api/tunnel/servers/${encodeURIComponent(serverId)}/snapshots/${encodeURIComponent(snapshotId)}/rollback`,
      { method: "POST" },
    );
  },
};
