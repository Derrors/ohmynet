import type {
  ExposureAccessMode,
  ExposureDTO,
  ExposureStrategy,
  ExposureTLSMode,
  ServiceDTO,
} from "@/lib/api/exposure-api";

export interface WizardForm {
  service: string;
  hostname: string;
  dns_provider: string;
  dns_ttl: string;
  dns_proxied: boolean;
  ipv6_ip_source: string;
  pf_external_port: string;
  strategy: ExposureStrategy;
  frp_server: string;
  frp_public_ipv4: string;
  frp_public_ipv6: string;
  frp_enable_ipv6: boolean;
  frp_vhost_https_port: string;
  frp_vhost_http_port: string;
  mihomo_link: boolean;
  tls_mode: ExposureTLSMode;
  access: ExposureAccessMode;
  acme_account: string;
  basic_auth: string;
  allow_admin_ui: boolean;
}

export const NONE_VAL = "__none__";

export function buildInitialForm(
  editing: ExposureDTO | null,
  services: ServiceDTO[],
): WizardForm {
  if (editing) {
    return {
      service: editing.service,
      hostname: editing.hostname,
      dns_provider: editing.dns_provider,
      dns_ttl: String(editing.dns_ttl || 300),
      dns_proxied: editing.dns_proxied,
      ipv6_ip_source: editing.ipv6_ip_source ?? "",
      pf_external_port: editing.pf_external_port
        ? String(editing.pf_external_port)
        : "",
      strategy: editing.strategy,
      frp_server: editing.frp_server ?? "",
      frp_public_ipv4: editing.frp_public_ipv4 ?? "",
      frp_public_ipv6: editing.frp_public_ipv6 ?? "",
      frp_enable_ipv6: editing.frp_enable_ipv6,
      frp_vhost_https_port: editing.frp_vhost_https_port
        ? String(editing.frp_vhost_https_port)
        : "",
      frp_vhost_http_port: editing.frp_vhost_http_port
        ? String(editing.frp_vhost_http_port)
        : "",
      mihomo_link: editing.mihomo_link,
      tls_mode: editing.tls_mode,
      access: editing.access,
      acme_account: editing.acme_account ?? "",
      basic_auth: editing.basic_auth ?? "",
      allow_admin_ui: editing.allow_admin_ui,
    };
  }
  return {
    service: services[0]?.id ?? "",
    hostname: "",
    dns_provider: "",
    dns_ttl: "300",
    dns_proxied: false,
    ipv6_ip_source: "",
    pf_external_port: "",
    strategy: "auto",
    frp_server: "",
    frp_public_ipv4: "",
    frp_public_ipv6: "",
    frp_enable_ipv6: false,
    frp_vhost_https_port: "",
    frp_vhost_http_port: "",
    mihomo_link: true,
    tls_mode: "acme",
    access: "public",
    acme_account: "",
    basic_auth: "",
    allow_admin_ui: false,
  };
}
