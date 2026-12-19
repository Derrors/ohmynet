import { request } from "./http-client";

// ---------- Ingress 反向代理类型 ----------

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

export interface IngressFallbackUplinkWarning {
  code: "fallback_uplink_veth" | "fallback_uplink_l2_virtual" | string;
  uplink_kind: "veth" | "macvlan" | "ipvlan" | string;
  interface?: string;
  message: string;
}

export interface IngressStatusResponse {
  settings: IngressSettings;
  listeners: IngressListenerStatus[];
  loaded_certs: number;
  cert_load_error?: string;
  route_count: number;
  fallback_uplink_warning?: IngressFallbackUplinkWarning;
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

export const ingressApi = {
  getStatus() {
    return request<IngressStatusResponse>("/api/ingress/status");
  },
  getSettings() {
    return request<IngressSettings>("/api/ingress/settings");
  },
  updateSettings(body: IngressSettings) {
    return request<IngressStatusResponse>("/api/ingress/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  },
  listRoutes() {
    return request<{ items: IngressRouteDTO[] }>("/api/ingress/routes");
  },
  createRoute(body: IngressRouteInput) {
    return request<IngressRouteDTO>("/api/ingress/routes", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  updateRoute(id: string, body: IngressRouteInput) {
    return request<IngressRouteDTO>(
      `/api/ingress/routes/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(body) },
    );
  },
  deleteRoute(id: string) {
    return request<void>(`/api/ingress/routes/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },
};
