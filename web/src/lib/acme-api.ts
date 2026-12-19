import { request } from "./http-client";
import type {
  ReconcileExecutionResult,
  WarningItem,
} from "./reconcile-warnings";

// ---------- ACME 账户与证书类型 ----------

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
  warnings?: WarningItem[];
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
  warnings?: WarningItem[];
}

export const acmeApi = {
  listAccounts() {
    return request<{ items: ACMEAccountDTO[]; export_enabled: boolean }>(
      "/api/acme/accounts",
    );
  },
  createAccount(body: ACMEAccountInput) {
    return request<ACMEAccountDTO>("/api/acme/accounts", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  deleteAccount(id: string) {
    return request<void>(`/api/acme/accounts/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },

  listCertificates() {
    return request<{ items: CertificateDTO[]; export_enabled: boolean }>(
      "/api/acme/certificates",
    );
  },
  createCertificate(body: CertificateInput) {
    return request<CertificateDTO>("/api/acme/certificates", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateCertificate(id: string, body: CertificateInput) {
    return request<CertificateDTO>(
      `/api/acme/certificates/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteCertificate(id: string) {
    return request<CertificateDeleteResponse>(
      `/api/acme/certificates/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  },
  previewCertificateIssue(id: string) {
    return request<CertificateIssuePreview>(
      `/api/acme/certificates/${encodeURIComponent(id)}/preview`,
      { method: "POST" },
    );
  },
  applyCertificateIssue(id: string, planId: string) {
    return request<ReconcileExecutionResult>(
      `/api/acme/certificates/${encodeURIComponent(id)}/apply`,
      { method: "POST", body: JSON.stringify({ plan_id: planId }) },
    );
  },
  renewCertificateNow(id: string) {
    return request<ReconcileExecutionResult>(
      `/api/acme/certificates/${encodeURIComponent(id)}/renew`,
      { method: "POST" },
    );
  },
};
