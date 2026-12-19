import { request } from "./http-client";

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

export type DeploymentMode = "systemd" | "container" | "unknown";

export interface UpdateStatus {
  current_version: string;
  commit: string;
  build_time: string;
  deployment: DeploymentMode;
  update_policy: string;
  checked_at?: string;
  latest_version?: string;
  update_available: boolean;
  check_error?: string;
  note?: string;
  last_apply_at?: string;
  last_apply_from?: string;
  last_apply_to?: string;
  last_apply_result?: "ok" | "rolled_back" | "error" | string;
  last_apply_error?: string;
  last_snapshot_id?: string;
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

export const systemApi = {
  health(): Promise<HealthResponse> {
    return request<HealthResponse>("/api/health", { auth: false });
  },

  getUpdateStatus(): Promise<UpdateStatus> {
    return request<UpdateStatus>("/api/system/update-status");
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
    return request<AuditPage>(`/api/audit${suffix}`);
  },
};
