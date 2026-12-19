import { request as proxyRequest } from "./http-client";

// =============================================================================
// 运行时控制台（只读监控、节点切换与延迟测速）
// =============================================================================

export type ConsoleLogLevel = "debug" | "info" | "warning" | "error" | "silent";

export interface ConsoleProxyItem {
  name: string;
  type: string;
  now?: string;
  all?: string[];
  delay: number;
  alive: boolean;
  udp: boolean;
  provider?: string;
}

export interface ConsoleProxiesResponse {
  instance_id: string;
  effective_speedtest_url: string;
  groups: ConsoleProxyItem[];
  nodes: ConsoleProxyItem[];
  proxies: Record<string, ConsoleProxyItem>;
}

export interface ConsoleSelectResult {
  group: string;
  old: string;
  now: string;
}

export interface ConsoleDelayRequest {
  url?: string;
  timeout?: number;
}

export interface ConsoleDelayProxyResult {
  name: string;
  delay: number;
  url: string;
  timeout: number;
}

export interface ConsoleDelayGroupResult {
  group: string;
  delays: Record<string, number>;
  url: string;
  timeout: number;
}

export interface ConsoleProviderItem {
  name: string;
  vehicle_type: string;
  updated_at?: string;
  count: number;
  proxies: ConsoleProxyItem[];
}

export interface ConsoleProviderRefreshResult {
  name: string;
  old_count: number;
  new_count: number;
  old_updated_at?: string;
  updated_at?: string;
}

export interface ConsoleConnectionMetadata {
  network: string;
  type: string;
  source_ip: string;
  source_port: string;
  destination_ip: string;
  destination_port: string;
  host: string;
  sniff_host?: string;
  dns_mode?: string;
  process?: string;
  inbound_name?: string;
}

export interface ConsoleConnectionItem {
  id: string;
  metadata: ConsoleConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rule_payload?: string;
}

export interface ConsoleConnectionsSnapshot {
  instance_id: string;
  captured_at: string;
  download_total: number;
  upload_total: number;
  memory?: number;
  connections: ConsoleConnectionItem[];
}

export interface ConsoleLogEntry {
  seq: number;
  time: string;
  type: string;
  payload: string;
}

export type ConsoleLogWSMessage =
  | {
      type: "snapshot";
      instance_id: string;
      level: ConsoleLogLevel;
      entries: ConsoleLogEntry[];
    }
  | {
      type: "log";
      entry: ConsoleLogEntry;
    };

export interface ConsoleLogTicketResponse {
  ticket: string;
  expires_in: number;
}

export function getConsoleProxies(
  instanceId: string,
): Promise<ConsoleProxiesResponse> {
  return proxyRequest<ConsoleProxiesResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/proxies`,
  );
}

export function selectConsoleProxy(
  instanceId: string,
  group: string,
  member: string,
): Promise<ConsoleSelectResult> {
  return proxyRequest<ConsoleSelectResult>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/proxies/${encodeURIComponent(group)}`,
    {
      method: "PUT",
      body: JSON.stringify({ name: member }),
    },
  );
}

export function delayConsoleProxy(
  instanceId: string,
  name: string,
  opts: ConsoleDelayRequest = {},
): Promise<ConsoleDelayProxyResult> {
  return proxyRequest<ConsoleDelayProxyResult>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/proxies/${encodeURIComponent(name)}/delay`,
    {
      method: "POST",
      body: JSON.stringify(opts),
    },
  );
}

export function delayConsoleGroup(
  instanceId: string,
  group: string,
  opts: ConsoleDelayRequest = {},
): Promise<ConsoleDelayGroupResult> {
  return proxyRequest<ConsoleDelayGroupResult>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/groups/${encodeURIComponent(group)}/delay`,
    {
      method: "POST",
      body: JSON.stringify(opts),
    },
  );
}

export async function listConsoleProviders(
  instanceId: string,
): Promise<ConsoleProviderItem[]> {
  const res = await proxyRequest<{ items: ConsoleProviderItem[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/providers`,
  );
  return res.items ?? [];
}

export function refreshConsoleProvider(
  instanceId: string,
  name: string,
): Promise<ConsoleProviderRefreshResult> {
  return proxyRequest<ConsoleProviderRefreshResult>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/providers/${encodeURIComponent(name)}/refresh`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
  );
}

export function healthCheckConsoleProvider(
  instanceId: string,
  name: string,
): Promise<{ name: string; ok: boolean }> {
  return proxyRequest<{ name: string; ok: boolean }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/providers/${encodeURIComponent(name)}/healthcheck`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
  );
}

export function getConsoleConnections(
  instanceId: string,
): Promise<ConsoleConnectionsSnapshot> {
  return proxyRequest<ConsoleConnectionsSnapshot>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/connections`,
  );
}

export function closeConsoleConnection(
  instanceId: string,
  connId: string,
): Promise<{ id: string; closed: boolean }> {
  return proxyRequest<{ id: string; closed: boolean }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/connections/${encodeURIComponent(connId)}`,
    {
      method: "DELETE",
    },
  );
}

export function closeAllConsoleConnections(
  instanceId: string,
): Promise<{ closed_all: boolean; previous_count: number }> {
  return proxyRequest<{ closed_all: boolean; previous_count: number }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/connections`,
    {
      method: "DELETE",
      body: JSON.stringify({ confirm: true }),
    },
  );
}

export function issueConsoleLogTicket(
  instanceId: string,
): Promise<ConsoleLogTicketResponse> {
  return proxyRequest<ConsoleLogTicketResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/console/logs/ticket`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
  );
}

export const CONSOLE_WS_TICKET_SUBPROTOCOL_PREFIX = "ohmynet-ticket.";

export function buildConsoleLogsWSURL(
  instanceId: string,
  level: ConsoleLogLevel,
): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const params = new URLSearchParams({ level });
  return `${proto}//${window.location.host}/api/proxy/instances/${encodeURIComponent(instanceId)}/console/logs/ws?${params.toString()}`;
}

export function buildConsoleLogsWSProtocols(ticket: string): string[] {
  return [`${CONSOLE_WS_TICKET_SUBPROTOCOL_PREFIX}${ticket}`];
}
