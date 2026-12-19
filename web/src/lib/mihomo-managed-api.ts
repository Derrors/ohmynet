import { request } from "./http-client";
import type {
  ReconcileExecutionResult,
  WarningItem,
} from "./reconcile-warnings";

// ---------- Mihomo 托管配置类型 ----------

export type ManagedEntryKind =
  | "rule_direct"
  | "fake_ip_filter"
  | "route_exclude";

export interface ManagedEntryDTO {
  id: string;
  instance: string;
  kind: ManagedEntryKind;
  value: string;
  owned_by: string;
  note: string;
  enabled: boolean;
  created: string;
  updated: string;
}

export interface ManagedEntryInput {
  kind: ManagedEntryKind;
  value: string;
  note?: string;
  enabled?: boolean;
}

export interface ManagedEntryChange {
  section: string;
  kind: ManagedEntryKind | string;
  action: "add" | "remove";
  value: string;
  rendered: string;
  owned_by?: string;
}

export interface ManagedItemDTO {
  section: string;
  kind: ManagedEntryKind | string;
  value: string;
  rendered: string;
  owned_by?: string;
  line: number;
}

export interface ManagedDriftItem {
  type: "missing_in_file" | "modified_externally" | "orphan_in_file";
  section: string;
  kind: ManagedEntryKind | string;
  value: string;
  rendered: string;
  owned_by?: string;
  code: string;
  params?: Record<string, string | number>;
  message?: string;
}

export interface ManagedObserveReport {
  instance_id: string;
  instance_name: string;
  config_path: string;
  manage_config: boolean;
  file_sha256?: string;
  file_entries: ManagedItemDTO[];
  drifts: ManagedDriftItem[];
  in_sync: boolean;
  warnings?: WarningItem[];
  error?: string;
}

export interface ManagedSnapshotSummary {
  id: string;
  target: string;
  content_hash: string;
  encrypted: boolean;
  parent: string;
  created_by: string;
  applied_at?: string;
  note: string;
  created: string;
}

export interface ManagedPlanPreview {
  plan_id: string;
  instance_id: string;
  instance_name: string;
  target: string;
  mode: "apply" | "rollback";
  rollback_snapshot_id?: string;
  before_sha256: string;
  after_sha256: string;
  noop: boolean;
  unmanaged_changed_lines?: number;
  changes: ManagedEntryChange[];
  warnings: WarningItem[];
}

export const mihomoManagedApi = {
  listManagedEntries(instanceId: string) {
    return request<{ items: ManagedEntryDTO[] }>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries`,
    );
  },
  createManagedEntry(instanceId: string, body: ManagedEntryInput) {
    return request<ManagedEntryDTO>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries`,
      { method: "POST", body: JSON.stringify(body) },
    );
  },
  updateManagedEntry(
    instanceId: string,
    entryId: string,
    body: ManagedEntryInput,
  ) {
    return request<ManagedEntryDTO>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries/${encodeURIComponent(entryId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteManagedEntry(instanceId: string, entryId: string) {
    return request<void>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries/${encodeURIComponent(entryId)}`,
      { method: "DELETE" },
    );
  },
  observeManagedDrift(instanceId: string) {
    return request<ManagedObserveReport>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/drift`,
    );
  },
  previewManagedApply(instanceId: string) {
    return request<ManagedPlanPreview>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/plan`,
      { method: "POST" },
    );
  },
  applyManagedPlan(instanceId: string, planId: string) {
    return request<ReconcileExecutionResult>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/apply`,
      { method: "POST", body: JSON.stringify({ plan_id: planId }) },
    );
  },
  listManagedSnapshots(instanceId: string) {
    return request<{ items: ManagedSnapshotSummary[] }>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/snapshots`,
    );
  },
  previewManagedRollback(instanceId: string, snapId: string) {
    return request<ManagedPlanPreview>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/snapshots/${encodeURIComponent(snapId)}/plan-rollback`,
      { method: "POST" },
    );
  },
};
