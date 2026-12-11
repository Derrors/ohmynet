import { APIError, getStoredToken } from "./api";
import type { ReconcileExecutionResult } from "./m3a-api";

async function proxyRequest<T>(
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
    if (res.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
    }
    const obj = (parsed ?? {}) as Record<string, unknown>;
    const msg =
      (typeof obj.message === "string" && obj.message) ||
      (typeof obj.error === "string" && obj.error) ||
      `HTTP ${res.status}`;
    throw new APIError(msg, res.status, undefined, obj);
  }

  return parsed as T;
}

export type ProxyMode = "off" | "full";
export type ProxySourceKind = "subscription" | "passthrough_http" | "local_file";
export type ProxyGroupType =
  | "select"
  | "url-test"
  | "fallback"
  | "load-balance"
  | "relay";
export type RollbackScope = "proxy_keys" | "full_file";

export interface RenameRule {
  pattern: string;
  replacement: string;
}

export interface SubscriptionUserInfo {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}

export interface ImportCounts {
  manual_nodes: number;
  sources: number;
  groups: number;
  rule_providers: number;
  rules: number;
  managed_rules: number;
}

export interface InstanceProxyStatus {
  instance_id: string;
  instance_name: string;
  manage_config: boolean;
  proxy_mode: ProxyMode;
  auto_apply_subscriptions: boolean;
  speedtest_url?: string;
  effective_speedtest_url?: string;
  last_proxy_apply_sha256?: string;
  current_config_sha256?: string;
  externally_modified: boolean;
  can_enable_full: boolean;
  latest_import_id?: string;
  latest_import_at?: string;
  latest_round_trip_ok: boolean;
  counts: ImportCounts;
  has_pending_changes: boolean;
  pending_error?: string;
}

export interface RoundTripDiffItem {
  kind: string;
  path: string;
  message: string;
  original?: string;
  compiled?: string;
}

export interface RoundTripResult {
  equivalent: boolean;
  allowed_diffs?: RoundTripDiffItem[];
  disallowed_diffs?: RoundTripDiffItem[];
}

export interface CompileWarning {
  code: string;
  message: string;
  detail?: Record<string, unknown>;
}

export interface ImportReport {
  source_sha256: string;
  counts: ImportCounts;
  unreferenced_files?: string[];
  preserved_extra_fields?: string[];
  stripped_forbidden_fields?: string[];
  ignored_fields?: string[];
  lost_comment_count: number;
  is_git_repo: boolean;
  git_repo_warning?: string;
  round_trip?: RoundTripResult;
  compile_warnings?: CompileWarning[];
}

export interface ImportRecordDTO {
  id: string;
  instance: string;
  imported_at: string;
  source_sha256: string;
  round_trip_ok: boolean;
  report: ImportReport;
  created: string;
}

export interface SourceDTO {
  id: string;
  instance: string;
  name: string;
  kind: ProxySourceKind;
  url_secret?: string;
  headers_secret?: string;
  has_url: boolean;
  has_headers: boolean;
  user_agent: string;
  allow_private: boolean;
  refresh_interval_sec: number;
  filter: string;
  exclude_filter: string;
  rename_rules: RenameRule[];
  name_prefix: string;
  health_check?: Record<string, unknown>;
  override?: Record<string, unknown>;
  raw_options?: Record<string, unknown>;
  local_path?: string;
  enabled: boolean;
  order: number;
  last_fetch_at?: string;
  last_success_snapshot?: string;
  last_error?: string;
  consecutive_failures: number;
  node_count: number;
  userinfo?: SubscriptionUserInfo;
  created: string;
  updated: string;
}

export interface SourceInput {
  name: string;
  kind: ProxySourceKind;
  url?: string;
  url_secret?: string;
  headers?: Record<string, unknown>;
  headers_secret?: string;
  clear_headers?: boolean;
  user_agent?: string;
  allow_private?: boolean;
  refresh_interval_sec?: number;
  filter?: string;
  exclude_filter?: string;
  rename_rules?: RenameRule[];
  name_prefix?: string;
  health_check?: Record<string, unknown>;
  override?: Record<string, unknown>;
  raw_options?: Record<string, unknown>;
  local_path?: string;
  enabled?: boolean;
  order?: number;
}

export interface SnapshotDTO {
  id: string;
  source: string;
  fetched_at: string;
  status: "ok" | "failed";
  sha256?: string;
  node_count: number;
  parse_warnings?: string[];
  error?: string;
  created: string;
}

export interface AutoApplyCheckResult {
  enabled: boolean;
  eligible: boolean;
  applied: boolean;
  reason?: string;
  plan_id?: string;
  warnings?: string[];
}

export interface RefreshResult {
  source_id: string;
  source_name: string;
  snapshot_id: string;
  status: "ok" | "failed";
  node_count: number;
  prev_node_count: number;
  changed: boolean;
  consecutive_failures: number;
  notified: boolean;
  warnings?: string[];
  error?: string;
  userinfo?: SubscriptionUserInfo;
  auto_apply?: AutoApplyCheckResult;
}

export type ProxyNodeMap = Record<string, unknown>;

export interface ManualNodeDTO {
  id: string;
  instance: string;
  name: string;
  type: string;
  server: string;
  port: number;
  definition: ProxyNodeMap;
  order: number;
  enabled: boolean;
  created: string;
  updated: string;
}

export interface ManualNodeInput {
  name: string;
  definition: ProxyNodeMap;
  order?: number;
  enabled?: boolean;
}

export interface GroupDTO {
  id: string;
  instance: string;
  name: string;
  type: ProxyGroupType;
  members: string[];
  use: string[];
  filter: string;
  exclude_filter: string;
  options?: Record<string, unknown>;
  order: number;
  created: string;
  updated: string;
}

export interface GroupInput {
  name: string;
  type: ProxyGroupType;
  members: string[];
  use: string[];
  filter?: string;
  exclude_filter?: string;
  options?: Record<string, unknown>;
  order?: number;
}

export interface RuleProviderDTO {
  id: string;
  instance: string;
  name: string;
  url_secret?: string;
  headers_secret?: string;
  has_url: boolean;
  has_headers: boolean;
  definition?: Record<string, unknown>;
  order: number;
  created: string;
  updated: string;
}

export interface RuleProviderInput {
  name: string;
  url?: string;
  url_secret?: string;
  headers?: Record<string, unknown>;
  headers_secret?: string;
  definition?: Record<string, unknown>;
  order?: number;
}

export interface RuleDTO {
  id: string;
  instance: string;
  order: number;
  raw: string;
  enabled: boolean;
  note: string;
  created: string;
  updated: string;
}

export interface RuleInput {
  raw: string;
  enabled?: boolean;
  note?: string;
  order?: number;
}

export interface ManagedDirectRule {
  value: string;
  owned_by: string;
}

export interface RegionPreset {
  code: string;
  display_name: string;
  regex: string;
}

export interface RuleValidationResult {
  valid: boolean;
  error?: string;
  parsed?: {
    raw: string;
    type: string;
    payload?: string;
    policy: string;
    params?: string[];
  };
}

export interface SourceDiffSummary {
  source_id?: string;
  source_name: string;
  filename: string;
  action: "create" | "update" | "delete" | "unchanged";
  before_count: number;
  after_count: number;
  added_nodes?: string[];
  removed_nodes?: string[];
}

export interface SectionChangeSummary {
  sources: SourceDiffSummary[];
  groups_added?: string[];
  groups_removed?: string[];
  groups_changed?: string[];
  rules_diff?: string;
  rule_count_from: number;
  rule_count_to: number;
}

export interface PreviewResponse {
  plan_id: string;
  instance_id: string;
  instance_name: string;
  mode: "apply" | "rollback";
  scope: RollbackScope;
  rollback_snapshot_id?: string;
  noop: boolean;
  before_config_sha256: string;
  after_config_sha256: string;
  externally_modified: boolean;
  external_edit_diff?: string;
  summary: SectionChangeSummary;
  redacted_config_diff: string;
  warnings?: CompileWarning[];
  auto_apply?: AutoApplyCheckResult;
  expires_at: string;
}

export interface ApplyResponse {
  plan_id: string;
  instance_id: string;
  mode: string;
  success: boolean;
  after_config_sha256: string;
  warnings?: string[];
  reconcile_result?: ReconcileExecutionResult;
}

export interface ConfigSnapshotSummary {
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

// ---------- Instance status, mode, settings, import ----------

export function getProxyInstanceStatus(
  instanceId: string,
): Promise<InstanceProxyStatus> {
  return proxyRequest<InstanceProxyStatus>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/status`,
  );
}

export function switchProxyMode(
  instanceId: string,
  proxyMode: ProxyMode,
): Promise<InstanceProxyStatus> {
  return proxyRequest<InstanceProxyStatus>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/mode`,
    {
      method: "PUT",
      body: JSON.stringify({ proxy_mode: proxyMode }),
    },
  );
}

export interface ProxyInstanceSettingsInput {
  auto_apply_subscriptions?: boolean;
  speedtest_url?: string;
}

export function updateProxyInstanceSettings(
  instanceId: string,
  input: boolean | ProxyInstanceSettingsInput,
): Promise<InstanceProxyStatus> {
  const payload: ProxyInstanceSettingsInput =
    typeof input === "boolean" ? { auto_apply_subscriptions: input } : input;
  return proxyRequest<InstanceProxyStatus>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/settings`,
    {
      method: "PUT",
      body: JSON.stringify(payload),
    },
  );
}

export function importProxyInstanceConfig(
  instanceId: string,
  opts: { strip_forbidden_group_fields?: boolean } = {},
): Promise<ImportRecordDTO> {
  return proxyRequest<ImportRecordDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/import`,
    {
      method: "POST",
      body: JSON.stringify(opts),
    },
  );
}

export async function listProxyImports(
  instanceId: string,
): Promise<ImportRecordDTO[]> {
  const res = await proxyRequest<{ items: ImportRecordDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/imports`,
  );
  return res.items ?? [];
}

// ---------- Sources & snapshots & source nodes ----------

export async function listProxySources(
  instanceId: string,
): Promise<SourceDTO[]> {
  const res = await proxyRequest<{ items: SourceDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/sources`,
  );
  return res.items ?? [];
}

export function createProxySource(
  instanceId: string,
  input: SourceInput,
): Promise<SourceDTO> {
  return proxyRequest<SourceDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/sources`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateProxySource(
  sourceId: string,
  input: SourceInput,
): Promise<SourceDTO> {
  return proxyRequest<SourceDTO>(
    `/api/proxy/sources/${encodeURIComponent(sourceId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteProxySource(sourceId: string): Promise<void> {
  return proxyRequest<void>(
    `/api/proxy/sources/${encodeURIComponent(sourceId)}`,
    {
      method: "DELETE",
    },
  );
}

export function refreshProxySource(sourceId: string): Promise<RefreshResult> {
  return proxyRequest<RefreshResult>(
    `/api/proxy/sources/${encodeURIComponent(sourceId)}/refresh`,
    {
      method: "POST",
    },
  );
}

export async function listProxySourceSnapshots(
  sourceId: string,
): Promise<SnapshotDTO[]> {
  const res = await proxyRequest<{ items: SnapshotDTO[] }>(
    `/api/proxy/sources/${encodeURIComponent(sourceId)}/snapshots`,
  );
  return res.items ?? [];
}

export async function listProxySourceNodes(
  sourceId: string,
): Promise<ProxyNodeMap[]> {
  const res = await proxyRequest<{ items: ProxyNodeMap[] }>(
    `/api/proxy/sources/${encodeURIComponent(sourceId)}/nodes`,
  );
  return res.items ?? [];
}

// ---------- Manual nodes ----------

export async function listProxyManualNodes(
  instanceId: string,
): Promise<ManualNodeDTO[]> {
  const res = await proxyRequest<{ items: ManualNodeDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/manual-nodes`,
  );
  return res.items ?? [];
}

export function createProxyManualNode(
  instanceId: string,
  input: ManualNodeInput,
): Promise<ManualNodeDTO> {
  return proxyRequest<ManualNodeDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/manual-nodes`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateProxyManualNode(
  nodeId: string,
  input: ManualNodeInput,
): Promise<ManualNodeDTO> {
  return proxyRequest<ManualNodeDTO>(
    `/api/proxy/manual-nodes/${encodeURIComponent(nodeId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteProxyManualNode(nodeId: string): Promise<void> {
  return proxyRequest<void>(
    `/api/proxy/manual-nodes/${encodeURIComponent(nodeId)}`,
    {
      method: "DELETE",
    },
  );
}

// ---------- Groups & region presets ----------

export async function listProxyGroups(instanceId: string): Promise<GroupDTO[]> {
  const res = await proxyRequest<{ items: GroupDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/groups`,
  );
  return res.items ?? [];
}

export function createProxyGroup(
  instanceId: string,
  input: GroupInput,
): Promise<GroupDTO> {
  return proxyRequest<GroupDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/groups`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateProxyGroup(
  groupId: string,
  input: GroupInput,
): Promise<GroupDTO> {
  return proxyRequest<GroupDTO>(
    `/api/proxy/groups/${encodeURIComponent(groupId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteProxyGroup(groupId: string): Promise<void> {
  return proxyRequest<void>(
    `/api/proxy/groups/${encodeURIComponent(groupId)}`,
    {
      method: "DELETE",
    },
  );
}

export function reorderProxyGroups(
  instanceId: string,
  ids: string[],
): Promise<{ ok: boolean }> {
  return proxyRequest<{ ok: boolean }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/groups/reorder`,
    {
      method: "PUT",
      body: JSON.stringify({ ids }),
    },
  );
}

export function previewProxyGroupMembers(
  instanceId: string,
  req: { use: string[]; filter?: string; exclude_filter?: string },
): Promise<{ members: string[]; count: number }> {
  return proxyRequest<{ members: string[]; count: number }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/groups/preview-members`,
    {
      method: "POST",
      body: JSON.stringify(req),
    },
  );
}

export async function listProxyRegionPresets(): Promise<RegionPreset[]> {
  const res = await proxyRequest<{ items: RegionPreset[] }>(
    "/api/proxy/region-presets",
  );
  return res.items ?? [];
}

// ---------- Rule providers, rules & managed rules ----------

export async function listProxyRuleProviders(
  instanceId: string,
): Promise<RuleProviderDTO[]> {
  const res = await proxyRequest<{ items: RuleProviderDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/rule-providers`,
  );
  return res.items ?? [];
}

export function createProxyRuleProvider(
  instanceId: string,
  input: RuleProviderInput,
): Promise<RuleProviderDTO> {
  return proxyRequest<RuleProviderDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/rule-providers`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateProxyRuleProvider(
  providerId: string,
  input: RuleProviderInput,
): Promise<RuleProviderDTO> {
  return proxyRequest<RuleProviderDTO>(
    `/api/proxy/rule-providers/${encodeURIComponent(providerId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteProxyRuleProvider(providerId: string): Promise<void> {
  return proxyRequest<void>(
    `/api/proxy/rule-providers/${encodeURIComponent(providerId)}`,
    {
      method: "DELETE",
    },
  );
}

export async function listProxyRules(instanceId: string): Promise<RuleDTO[]> {
  const res = await proxyRequest<{ items: RuleDTO[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/rules`,
  );
  return res.items ?? [];
}

export function createProxyRule(
  instanceId: string,
  input: RuleInput,
): Promise<RuleDTO> {
  return proxyRequest<RuleDTO>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/rules`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export function updateProxyRule(
  ruleId: string,
  input: RuleInput,
): Promise<RuleDTO> {
  return proxyRequest<RuleDTO>(
    `/api/proxy/rules/${encodeURIComponent(ruleId)}`,
    {
      method: "PUT",
      body: JSON.stringify(input),
    },
  );
}

export function deleteProxyRule(ruleId: string): Promise<void> {
  return proxyRequest<void>(`/api/proxy/rules/${encodeURIComponent(ruleId)}`, {
    method: "DELETE",
  });
}

export function reorderProxyRules(
  instanceId: string,
  ids: string[],
): Promise<{ ok: boolean }> {
  return proxyRequest<{ ok: boolean }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/rules/reorder`,
    {
      method: "PUT",
      body: JSON.stringify({ ids }),
    },
  );
}

export async function listProxyManagedRules(
  instanceId: string,
): Promise<ManagedDirectRule[]> {
  const res = await proxyRequest<{ items: ManagedDirectRule[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/managed-rules`,
  );
  return res.items ?? [];
}

export function validateProxyRule(rule: string): Promise<RuleValidationResult> {
  return proxyRequest<RuleValidationResult>("/api/proxy/rules/validate", {
    method: "POST",
    body: JSON.stringify({ rule }),
  });
}

// ---------- Preview, Apply, Config Snapshots & Rollback ----------

export function previewProxyApply(
  instanceId: string,
): Promise<PreviewResponse> {
  return proxyRequest<PreviewResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/preview`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
  );
}

export function applyProxyPlan(
  instanceId: string,
  planId: string,
): Promise<ApplyResponse> {
  return proxyRequest<ApplyResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/apply`,
    {
      method: "POST",
      body: JSON.stringify({ plan_id: planId }),
    },
  );
}

export async function listProxyConfigSnapshots(
  instanceId: string,
): Promise<ConfigSnapshotSummary[]> {
  const res = await proxyRequest<{ items: ConfigSnapshotSummary[] }>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/config-snapshots`,
  );
  return res.items ?? [];
}

export function previewProxyRollback(
  instanceId: string,
  snapshotId: string,
  scope: RollbackScope = "proxy_keys",
): Promise<PreviewResponse> {
  return proxyRequest<PreviewResponse>(
    `/api/proxy/instances/${encodeURIComponent(instanceId)}/config-snapshots/${encodeURIComponent(snapshotId)}/preview-rollback`,
    {
      method: "POST",
      body: JSON.stringify({ scope }),
    },
  );
}

// =============================================================================
// M4b: 运行时控制台（D1 / D2 / D3 / A1 / A2）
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

export function buildConsoleLogsWSURL(
  instanceId: string,
  ticket: string,
  level: ConsoleLogLevel,
): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const params = new URLSearchParams({ ticket, level });
  return `${proto}//${window.location.host}/api/proxy/instances/${encodeURIComponent(instanceId)}/console/logs/ws?${params.toString()}`;
}

// =============================================================================
// M4b: 按设备订阅（D4 / D5 / D6 / D7 / §3）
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
 * 使用当前浏览器页面 origin 拼接设备订阅完整链接（§3.4：绝不依赖服务端 Host 或 X-Forwarded-Host）。
 */
export function buildDeviceSubURL(token: string): string {
  return `${window.location.origin}/sub/${encodeURIComponent(token)}`;
}
