import { request } from "./http-client";
import type { ReconcileChange, ReconcilePlan } from "./reconcile-warnings";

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

export const ddnsApi = {
  meta(): Promise<DDNSMeta> {
    return request<DDNSMeta>("/api/ddns/meta");
  },

  listProviders(): Promise<{ items: DNSProviderDTO[] }> {
    return request<{ items: DNSProviderDTO[] }>("/api/ddns/providers");
  },

  createProvider(body: {
    name: string;
    type: string;
    credential: string;
    zones?: string[];
    enabled?: boolean;
  }): Promise<DNSProviderDTO> {
    return request<DNSProviderDTO>("/api/ddns/providers", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateProvider(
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
    );
  },

  deleteProvider(id: string): Promise<void> {
    return request<void>(`/api/ddns/providers/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },

  validateProvider(id: string): Promise<{ valid: boolean; error?: string }> {
    return request<{ valid: boolean; error?: string }>(
      `/api/ddns/providers/${encodeURIComponent(id)}/validate`,
      { method: "POST" },
    );
  },

  listIPSources(): Promise<{ items: IPSourceDTO[] }> {
    return request<{ items: IPSourceDTO[] }>("/api/ddns/ip-sources");
  },

  createIPSource(body: {
    name: string;
    kind: string;
    family: 4 | 6;
    params: Record<string, unknown>;
  }): Promise<IPSourceDTO> {
    return request<IPSourceDTO>("/api/ddns/ip-sources", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateIPSource(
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
    );
  },

  deleteIPSource(id: string): Promise<void> {
    return request<void>(`/api/ddns/ip-sources/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },

  listRecords(): Promise<{ items: DNSRecordDTO[] }> {
    return request<{ items: DNSRecordDTO[] }>("/api/ddns/records");
  },

  patchRecordEnabled(id: string, enabled: boolean): Promise<DNSRecordDTO> {
    return request<DNSRecordDTO>(`/api/ddns/records/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
  },

  planCreateRecord(draft: RecordDraft): Promise<PlanPreview> {
    return request<PlanPreview>("/api/ddns/records/plan", {
      method: "POST",
      body: JSON.stringify(draft),
    });
  },

  planRecord(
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
    );
  },

  applyPlan(planId: string): Promise<ApplyPlanResponse> {
    return request<ApplyPlanResponse>(
      `/api/ddns/plans/${encodeURIComponent(planId)}/apply`,
      { method: "POST" },
    );
  },

  syncRecord(id: string): Promise<SyncRecordResponse> {
    return request<SyncRecordResponse>(
      `/api/ddns/records/${encodeURIComponent(id)}/sync`,
      { method: "POST" },
    );
  },
};
