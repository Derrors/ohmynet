import { APIError, getStoredToken } from "./api";

async function m3aRequest<T>(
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
    const obj = (parsed ?? {}) as Record<string, unknown>;
    const msg =
      (typeof obj.message === "string" && obj.message) ||
      (typeof obj.error === "string" && obj.error) ||
      `HTTP ${res.status}`;
    throw new APIError(msg, res.status, undefined, obj);
  }

  return parsed as T;
}

// ---------- Shared Structured Warnings (M3a M13) ----------

export interface WarningItem {
  code: string;
  params?: Record<string, string | number>;
}

type TranslateFn = (
  key: string,
  options?: Record<string, unknown>,
) => string;

export function formatM3aWarning(
  t: TranslateFn,
  warning: WarningItem | string,
): string {
  if (typeof warning === "string") {
    return warning;
  }
  return t(`m3aWarnings.${warning.code}`, {
    ...(warning.params ?? {}),
    defaultValue: warning.code,
  });
}

export function formatM3aDrift(
  t: TranslateFn,
  drift: ManagedDriftItem,
): string {
  if (drift.code) {
    return t(`m3aWarnings.${drift.code}`, {
      ...(drift.params ?? {}),
      defaultValue: drift.message || drift.code,
    });
  }
  return drift.message || "";
}

export function formatReconcileError(
  t: TranslateFn,
  err: unknown,
): { summary: string; manualActions: string[] } {
  const manualActions: string[] = [];
  if (err instanceof APIError && err.data && typeof err.data === "object") {
    const data = err.data as {
      error_code?: string;
      error_params?: Record<string, string | number>;
      result?: ReconcileExecutionResult;
    };
    const steps = data.result?.steps ?? [];
    for (const ma of data.result?.manual_actions ?? []) {
      if (ma.code) {
        manualActions.push(
          formatM3aWarning(t, { code: ma.code, params: ma.params }),
        );
      } else if (ma.reason) {
        manualActions.push(ma.reason);
      }
    }
    const codedStep = steps.find((s) => Boolean(s.error_code));
    if (data.error_code) {
      return {
        summary: formatM3aWarning(t, {
          code: data.error_code,
          params: data.error_params,
        }),
        manualActions,
      };
    }
    if (codedStep?.error_code) {
      return {
        summary: formatM3aWarning(t, {
          code: codedStep.error_code,
          params: codedStep.error_params,
        }),
        manualActions,
      };
    }
    return { summary: err.message, manualActions };
  }
  return {
    summary: err instanceof Error ? err.message : String(err),
    manualActions,
  };
}

// ---------- Mihomo Managed Config Types (M3a §2) ----------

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

export interface ReconcileStepResult {
  change?: {
    module?: string;
    target?: string;
    op?: string;
  };
  change_id?: string;
  module?: string;
  target?: string;
  status: string;
  error?: string;
  error_code?: string;
  error_params?: Record<string, string | number>;
  rollback_error?: string;
  warnings?: string[];
  warning_codes?: WarningItem[];
  detail?: Record<string, unknown>;
}

export interface ReconcileManualAction {
  change?: unknown;
  reason: string;
  code?: string;
  params?: Record<string, string | number>;
}

export interface ReconcileExecutionResult {
  plan_id: string;
  source?: string;
  success?: boolean;
  status?: string;
  steps?: ReconcileStepResult[];
  manual_actions?: ReconcileManualAction[];
  error?: string;
}

// ---------- ACME Types (M3a §3) ----------

export type ACMECAType = "letsencrypt" | "letsencrypt_staging" | "custom";
export type ACMEKeyType = "ec256" | "ec384" | "rsa2048" | "rsa4096";
export type CertificateStatus =
  | "pending"
  | "valid"
  | "renewing"
  | "failed"
  | "expired";

export interface ACMEAccountDTO {
  id: string;
  ca: ACMECAType;
  directory_url: string;
  email: string;
  key: string;
  registration_uri: string;
  has_ca_bundle: boolean;
  created: string;
  updated: string;
}

export interface ACMEAccountInput {
  ca: ACMECAType;
  directory_url?: string;
  email?: string;
  ca_bundle?: string;
}

export interface CertificateDTO {
  id: string;
  domains: string[];
  account: string;
  account_ca?: ACMECAType | string;
  dns_provider: string;
  dns_provider_name?: string;
  dns_provider_type?: string;
  key_type: ACMEKeyType | string;
  status: CertificateStatus;
  cert_pem?: string;
  key?: string;
  not_before?: string;
  not_after?: string;
  last_error?: string;
  fail_count: number;
  next_attempt_at?: string;
  daily_attempts: number;
  daily_attempts_date?: string;
  deploy_ingress: boolean;
  export_dir?: string;
  owned_by?: string;
  ingress_routes?: string[];
  effective_on_next_issue?: boolean;
  created: string;
  updated: string;
}

export interface CertificateInput {
  domains: string[];
  account: string;
  dns_provider: string;
  key_type?: ACMEKeyType;
  deploy_ingress?: boolean;
  export_dir?: string;
}

export interface CertificateIssuePreview {
  plan_id: string;
  expires_at: string;
  certificate_id: string;
  domains: string[];
  ca: string;
  directory_url: string;
  dns_provider_id: string;
  dns_provider_name: string;
  dns_provider_type: string;
  challenge_records: string[];
  deploy_ingress: boolean;
  export_dir?: string;
  warnings?: WarningItem[];
}

export interface CertificateDeleteResponse {
  deleted: boolean;
  used_by_ingress_routes?: string[];
}

// ---------- Ingress Types (M3a §4) ----------

export type IngressAccessMode = "public" | "basic_auth" | "lan_only";
export type IngressCertStatus = "valid" | "expiring" | "missing" | "expired";

export interface IngressSettings {
  direct_listen: string[];
  frp_listen: string;
}

export interface IngressListenerStatus {
  type: "direct" | "frp";
  address: string;
  listening: boolean;
  bound_addr?: string;
  error?: string;
}

export interface IngressStatusResponse {
  settings: IngressSettings;
  listeners: IngressListenerStatus[];
  loaded_certs: number;
  route_count: number;
}

export interface IngressRouteDTO {
  id: string;
  hostname: string;
  upstream: string;
  upstream_tls_skip_verify: boolean;
  access: IngressAccessMode;
  basic_auth?: string;
  allow_admin_ui: boolean;
  enabled: boolean;
  owned_by?: string;
  cert_status: IngressCertStatus;
  cert_id?: string;
  cert_not_after?: string;
  created: string;
  updated: string;
}

export interface IngressRouteInput {
  hostname: string;
  upstream: string;
  upstream_tls_skip_verify?: boolean;
  access: IngressAccessMode;
  basic_auth?: string;
  allow_admin_ui?: boolean;
  enabled?: boolean;
}

export const m3aApi = {
  // Mihomo Managed Config
  listManagedEntries(instanceId: string) {
    return m3aRequest<{ items: ManagedEntryDTO[] }>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries`,
    );
  },
  createManagedEntry(instanceId: string, body: ManagedEntryInput) {
    return m3aRequest<ManagedEntryDTO>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries`,
      { method: "POST", body: JSON.stringify(body) },
    );
  },
  updateManagedEntry(
    instanceId: string,
    entryId: string,
    body: ManagedEntryInput,
  ) {
    return m3aRequest<ManagedEntryDTO>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries/${encodeURIComponent(entryId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteManagedEntry(instanceId: string, entryId: string) {
    return m3aRequest<void>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/entries/${encodeURIComponent(entryId)}`,
      { method: "DELETE" },
    );
  },
  observeManagedDrift(instanceId: string) {
    return m3aRequest<ManagedObserveReport>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/drift`,
    );
  },
  previewManagedApply(instanceId: string) {
    return m3aRequest<ManagedPlanPreview>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/plan`,
      { method: "POST" },
    );
  },
  applyManagedPlan(instanceId: string, planId: string) {
    return m3aRequest<ReconcileExecutionResult>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/apply`,
      { method: "POST", body: JSON.stringify({ plan_id: planId }) },
    );
  },
  listManagedSnapshots(instanceId: string) {
    return m3aRequest<{ items: ManagedSnapshotSummary[] }>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/snapshots`,
    );
  },
  previewManagedRollback(instanceId: string, snapId: string) {
    return m3aRequest<ManagedPlanPreview>(
      `/api/mihomo/instances/${encodeURIComponent(instanceId)}/managed/snapshots/${encodeURIComponent(snapId)}/plan-rollback`,
      { method: "POST" },
    );
  },

  // ACME Accounts
  listACMEAccounts() {
    return m3aRequest<{ items: ACMEAccountDTO[]; export_enabled: boolean }>(
      "/api/acme/accounts",
    );
  },
  createACMEAccount(body: ACMEAccountInput) {
    return m3aRequest<ACMEAccountDTO>("/api/acme/accounts", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  deleteACMEAccount(id: string) {
    return m3aRequest<void>(`/api/acme/accounts/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },

  // ACME Certificates
  listCertificates() {
    return m3aRequest<{ items: CertificateDTO[]; export_enabled: boolean }>(
      "/api/acme/certificates",
    );
  },
  createCertificate(body: CertificateInput) {
    return m3aRequest<CertificateDTO>("/api/acme/certificates", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateCertificate(id: string, body: CertificateInput) {
    return m3aRequest<CertificateDTO>(
      `/api/acme/certificates/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteCertificate(id: string) {
    return m3aRequest<CertificateDeleteResponse>(
      `/api/acme/certificates/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },
  previewCertificateIssue(id: string) {
    return m3aRequest<CertificateIssuePreview>(
      `/api/acme/certificates/${encodeURIComponent(id)}/preview`,
      { method: "POST" },
    );
  },
  applyCertificateIssue(id: string, planId: string) {
    return m3aRequest<ReconcileExecutionResult>(
      `/api/acme/certificates/${encodeURIComponent(id)}/apply`,
      { method: "POST", body: JSON.stringify({ plan_id: planId }) },
    );
  },
  renewCertificateNow(id: string) {
    return m3aRequest<ReconcileExecutionResult>(
      `/api/acme/certificates/${encodeURIComponent(id)}/renew`,
      { method: "POST" },
    );
  },

  // Ingress
  getIngressStatus() {
    return m3aRequest<IngressStatusResponse>("/api/ingress/status");
  },
  getIngressSettings() {
    return m3aRequest<IngressSettings>("/api/ingress/settings");
  },
  updateIngressSettings(body: IngressSettings) {
    return m3aRequest<IngressStatusResponse>("/api/ingress/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  listIngressRoutes() {
    return m3aRequest<{ items: IngressRouteDTO[] }>("/api/ingress/routes");
  },
  createIngressRoute(body: IngressRouteInput) {
    return m3aRequest<IngressRouteDTO>("/api/ingress/routes", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateIngressRoute(id: string, body: IngressRouteInput) {
    return m3aRequest<IngressRouteDTO>(
      `/api/ingress/routes/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteIngressRoute(id: string) {
    return m3aRequest<void>(`/api/ingress/routes/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },
};
