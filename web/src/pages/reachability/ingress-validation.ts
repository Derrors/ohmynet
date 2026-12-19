import type { IngressAccessMode } from "@/lib/api/ingress-api";

const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;

export function validateIngressRouteForm(input: {
  hostname: string;
  upstream: string;
  access: IngressAccessMode;
  basicAuth: string;
  allowAdminUI: boolean;
  allowAdminUIConfirmed: boolean;
}): string | null {
  const host = input.hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!host) return "ingress.validation.hostnameRequired";
  if (/[\s/:;@,]/.test(host) || IPV4_REGEX.test(host) || host.includes(":")) {
    return "ingress.validation.hostnameInvalid";
  }
  const check = host.startsWith("*.") ? host.slice(2) : host;
  if (check.includes("*") || check.split(".").length < 2) {
    return "ingress.validation.hostnameInvalid";
  }

  const upstream = input.upstream.trim();
  if (!upstream) return "ingress.validation.upstreamRequired";
  try {
    const parsed = new URL(upstream);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "ingress.validation.upstreamInvalidScheme";
    }
    if (!parsed.hostname) {
      return "ingress.validation.upstreamInvalid";
    }
    if (parsed.username || parsed.password) {
      return "ingress.validation.upstreamNoCredentials";
    }
  } catch {
    return "ingress.validation.upstreamInvalid";
  }

  if (input.access === "basic_auth" && !input.basicAuth) {
    return "ingress.validation.basicAuthRequired";
  }

  if (input.allowAdminUI && !input.allowAdminUIConfirmed) {
    return "ingress.validation.adminUIConfirmRequired";
  }

  return null;
}
