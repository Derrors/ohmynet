import { request as proxyRequest } from "./http-client";
import type { CompileWarning, ProxyMode } from "./proxy-api";

// =============================================================================
// 按设备订阅（编译模板、令牌签发与预览）
// =============================================================================

export type DeviceSubFormat = "mihomo_profile" | "mihomo_provider";

export interface DeviceSubscriptionDTO {
  id: string;
  instance: string;
  instance_name?: string;
  name: string;
  device?: string;
  device_name?: string;
  token_prefix: string;
  enabled: boolean;
  format: DeviceSubFormat;
  template?: string;
  include_upstream_urls: boolean;
  include_groups: string[];
  exclude_rules_with_policies: string[];
  update_interval_hours: number;
  last_fetched_at?: string;
  last_fetched_ip?: string;
  fetch_count: number;
  rotated_at?: string;
  created?: string;
  updated?: string;
}

export interface DeviceSubscriptionWithTokenDTO extends DeviceSubscriptionDTO {
  token: string;
}

export interface DeviceSubscriptionInput {
  name: string;
  device?: string;
  enabled?: boolean;
  format: DeviceSubFormat;
  template?: string;
  include_upstream_urls: boolean;
  include_groups?: string[];
  exclude_rules_with_policies?: string[];
  update_interval_hours?: number;
}

export interface DeviceSubscriptionPreviewInput {
  format?: DeviceSubFormat;
  template?: string;
  include_upstream_urls?: boolean;
  include_groups?: string[];
  exclude_rules_with_policies?: string[];
}

export interface DeviceSubscriptionPreviewResponse {
  subscription_id: string;
  format: DeviceSubFormat;
  redacted_yaml: string;
  warnings: CompileWarning[];
  drift_warning?: string;
  deployed_at?: string;
  subscription_userinfo?: string;
  inline_proxy_count: number;
  kept_provider_count: number;
  group_count: number;
  rule_count: number;
  needs_apply?: boolean;
}

export interface DeviceSubscriptionListResponse {
  items: DeviceSubscriptionDTO[];
  proxy_mode: ProxyMode;
  has_deployed_artifact: boolean;
  deployed_at?: string;
  drift_warning?: string;
  deployed_groups: string[];
  default_template: string;
  forbidden_template_keys: string[];
  via_ingress?: boolean;
}

export interface DeviceLinkedSubscriptionDTO {
  id: string;
  instance: string;
  instance_name?: string;
  name: string;
  token_prefix: string;
  enabled: boolean;
  format: DeviceSubFormat;
  last_fetched_at?: string;
  fetch_count: number;
}

export function listDeviceSubscriptions(
  instanceId: string,
): Promise<DeviceSubscriptionListResponse> {
  return proxyRequest<DeviceSubscriptionListResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/device-subscriptions`,
  );
}

export function createDeviceSubscription(
  instanceId: string,
  input: DeviceSubscriptionInput,
): Promise<DeviceSubscriptionWithTokenDTO> {
  return proxyRequest<DeviceSubscriptionWithTokenDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/device-subscriptions`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateDeviceSubscription(
  subId: string,
  input: DeviceSubscriptionInput,
): Promise<DeviceSubscriptionDTO> {
  return proxyRequest<DeviceSubscriptionDTO>(
    `/api/proxy/device-subscriptions/${encodeURIComponent(subId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteDeviceSubscription(subId: string): Promise<void> {
  return proxyRequest<void>(
    `/api/proxy/device-subscriptions/${encodeURIComponent(subId)}`,
    {
      method: "DELETE",
    },
  );
}

export function rotateDeviceSubscription(
  subId: string,
): Promise<DeviceSubscriptionWithTokenDTO> {
  return proxyRequest<DeviceSubscriptionWithTokenDTO>(
    `/api/proxy/device-subscriptions/${encodeURIComponent(subId)}/rotate`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
  );
}

export function previewDeviceSubscription(
  subId: string,
  override?: DeviceSubscriptionPreviewInput,
): Promise<DeviceSubscriptionPreviewResponse> {
  return proxyRequest<DeviceSubscriptionPreviewResponse>(
    `/api/proxy/device-subscriptions/${encodeURIComponent(subId)}/preview`,
    {
      method: "POST",
      body: JSON.stringify(override ?? {}),
    },
  );
}

export async function listDeviceLinkedSubscriptions(
  deviceId: string,
): Promise<DeviceLinkedSubscriptionDTO[]> {
  const res = await proxyRequest<{ items: DeviceLinkedSubscriptionDTO[] }>(
    `/api/proxy/devices/${encodeURIComponent(deviceId)}/subscriptions`,
  );
  return res.items ?? [];
}

/**
 * 使用当前浏览器页面 origin 拼接设备订阅完整链接（绝不依赖服务端 Host 或 X-Forwarded-Host）。
 */
export function buildDeviceSubURL(token: string): string {
  return `${window.location.origin}/sub/${encodeURIComponent(token)}`;
}

export type SubAccessIssue = "loopback" | "ingress" | null;

/**
 * 判断当前访问方式下生成的 /sub/{token} 链接是否无法被局域网设备直接使用：
 * 仅依据后端验证后的 via_ingress 标记（经内置 ingress 转发会被 403 拒绝）及回环访问 origin，
 * 不再把所有 https: 页面一律视作经 ingress 访问。
 */
export function detectSubAccessIssue(
  loc: Pick<Location, "protocol" | "hostname">,
  viaIngress?: boolean,
): SubAccessIssue {
  if (viaIngress === true) {
    return "ingress";
  }
  const host = loc.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .replace(/\.$/, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host === "::" ||
    /^127(?:\.\d{1,3}){3}$/.test(host)
  ) {
    return "loopback";
  }
  return null;
}
