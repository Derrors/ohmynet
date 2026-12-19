import * as React from "react";
import type {
  ConnectionStatus,
  TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { isSameTimeRange } from "@/lib/hooks/use-stable-time-range";
import type {
  CountryStats,
  DeviceDTO,
  DeviceKind,
  MihomoInstanceDTO,
  StatsSummary,
  TimePreset,
  TimeRange,
} from "@/lib/api/traffic-types";

/**
 * 流量工作区单条 WebSocket 协议中的独立功能槽位。
 * 每个槽位在同一时刻只能持有一组相容参数，避免后注册消费者默默覆盖先注册消费者的查询条件。
 */
type TrafficWsSlot =
  | "trend"
  | "domainsPage"
  | "ipsPage"
  | "deviceDetails"
  | "proxyDetails"
  | "ruleDetails"
  | "ruleChainFlow";

/**
 * 子页面向 TrafficLayout 单例 WebSocket 复用的附加订阅参数。
 * 复用同一条连接下发合并后的 subscribe 帧，避免流量子视图重复建立多条 WS 连接。
 */
export interface TrafficWsSubscriptionPatch {
  includeRuleDetails?: boolean;
  ruleName?: string;
  ruleDetailLimit?: number;
  includeRuleChainFlow?: boolean;
  includeTrend?: boolean;
  trendMinutes?: number;
  trendBucketMinutes?: number;
  tzOffsetMinutes?: number;
  includeDeviceDetails?: boolean;
  deviceSourceIP?: string;
  deviceDetailLimit?: number;
  includeProxyDetails?: boolean;
  proxyChain?: string;
  proxyDetailLimit?: number;
  includeDomainsPage?: boolean;
  domainsPageOffset?: number;
  domainsPageLimit?: number;
  domainsPageSortBy?: string;
  domainsPageSortOrder?: "asc" | "desc";
  domainsPageSearch?: string;
  domainsPageOwnService?: boolean;
  includeIPsPage?: boolean;
  ipsPageOffset?: number;
  ipsPageLimit?: number;
  ipsPageSortBy?: string;
  ipsPageSortOrder?: "asc" | "desc";
  ipsPageSearch?: string;
}

export interface TrafficWsSubscriptionEntry {
  slot: TrafficWsSlot;
  priority?: number;
  expectedInstance?: string;
  expectedRange?: TimeRange;
  patch: TrafficWsSubscriptionPatch;
  onMessage?: (data: StatsSummary, meta: TrafficWsFrameMeta) => void;
}

interface TrafficWsResolution {
  mergedPatch: TrafficWsSubscriptionPatch;
  grantedKeys: ReadonlySet<string>;
}

const SLOT_FIELDS: Record<TrafficWsSlot, readonly (keyof TrafficWsSubscriptionPatch)[]> = {
  trend: [
    "includeTrend",
    "trendMinutes",
    "trendBucketMinutes",
    "tzOffsetMinutes",
  ],
  domainsPage: [
    "includeDomainsPage",
    "domainsPageOffset",
    "domainsPageLimit",
    "domainsPageSortBy",
    "domainsPageSortOrder",
    "domainsPageSearch",
    "domainsPageOwnService",
  ],
  ipsPage: [
    "includeIPsPage",
    "ipsPageOffset",
    "ipsPageLimit",
    "ipsPageSortBy",
    "ipsPageSortOrder",
    "ipsPageSearch",
  ],
  deviceDetails: [
    "includeDeviceDetails",
    "deviceSourceIP",
    "deviceDetailLimit",
  ],
  proxyDetails: [
    "includeProxyDetails",
    "proxyChain",
    "proxyDetailLimit",
  ],
  ruleDetails: [
    "includeRuleDetails",
    "ruleName",
    "ruleDetailLimit",
  ],
  ruleChainFlow: ["includeRuleChainFlow"],
};

function pickSlotPatch(
  slot: TrafficWsSlot,
  patch: TrafficWsSubscriptionPatch,
): TrafficWsSubscriptionPatch {
  const picked: TrafficWsSubscriptionPatch = {};
  for (const field of SLOT_FIELDS[slot]) {
    if (patch[field] !== undefined) {
      (picked as Record<string, unknown>)[field] = patch[field];
    }
  }
  return picked;
}

function canonicalSlotPatchKey(
  slot: TrafficWsSlot,
  patch: TrafficWsSubscriptionPatch,
): string {
  const normalized: Record<string, unknown> = {};
  for (const field of SLOT_FIELDS[slot]) {
    const val = patch[field];
    if (val !== undefined) {
      normalized[field] = val;
    }
  }
  return JSON.stringify(normalized);
}

/**
 * 确定性裁定单条流量 WS 的各槽位归属：
 * - 实例或时间窗口与工作区不匹配的消费者不占用 WS，回退至各自 HTTP 查询；
 * - 同一槽位存在多个消费者时，按优先级（同优先级按先注册保活顺序）选定活动消费者，
 *   参数完全相容的消费者可共同共享，不相容的消费者不获得 WS 授权而沿用 HTTP，不建第二条 socket。
 */
export function resolveTrafficWsSubscriptions(
  entries: ReadonlyMap<string, TrafficWsSubscriptionEntry>,
  workspaceInstance?: string,
  workspaceRange?: TimeRange,
): TrafficWsResolution {
  const bySlot = new Map<
    TrafficWsSlot,
    Array<{ key: string; entry: TrafficWsSubscriptionEntry; order: number }>
  >();

  let order = 0;
  for (const [key, entry] of entries.entries()) {
    order += 1;
    if (
      entry.expectedInstance !== undefined &&
      workspaceInstance !== undefined &&
      entry.expectedInstance !== workspaceInstance
    ) {
      continue;
    }
    if (
      entry.expectedRange !== undefined &&
      !isSameTimeRange(entry.expectedRange, workspaceRange)
    ) {
      continue;
    }
    const list = bySlot.get(entry.slot);
    if (list) {
      list.push({ key, entry, order });
    } else {
      bySlot.set(entry.slot, [{ key, entry, order }]);
    }
  }

  const mergedPatch: TrafficWsSubscriptionPatch = {};
  const grantedKeys = new Set<string>();

  for (const [slot, candidates] of bySlot.entries()) {
    candidates.sort((a, b) => {
      const prioDiff = (b.entry.priority ?? 0) - (a.entry.priority ?? 0);
      if (prioDiff !== 0) return prioDiff;
      return a.order - b.order;
    });

    const winner = candidates[0];
    const winnerPatch = pickSlotPatch(slot, winner.entry.patch);
    const winnerSig = canonicalSlotPatchKey(slot, winnerPatch);

    Object.assign(mergedPatch, winnerPatch);
    for (const candidate of candidates) {
      const candidateSig = canonicalSlotPatchKey(
        slot,
        pickSlotPatch(slot, candidate.entry.patch),
      );
      if (candidateSig === winnerSig) {
        grantedKeys.add(candidate.key);
      }
    }
  }

  return { mergedPatch, grantedKeys };
}

export interface TrafficContextValue {
  instances: MihomoInstanceDTO[];
  activeInstance: MihomoInstanceDTO | undefined;
  activeInstanceId: string | undefined;
  setActiveInstanceId: (id: string) => void;
  timeRange: TimeRange;
  stableRange: TimeRange | undefined;
  timePreset: TimePreset;
  setTimeRange: (range: TimeRange, preset: TimePreset) => void;
  autoRefresh: boolean;
  setAutoRefresh: React.Dispatch<React.SetStateAction<boolean>>;
  wsStatus: ConnectionStatus;
  wsGrantedKeys: ReadonlySet<string>;
  backendStatus: "healthy" | "unhealthy" | "unknown";
  summary: StatsSummary | null;
  countryData: CountryStats[];
  summaryError: string | null;
  isLoading: boolean;
  isRefreshing: boolean;
  refreshNow: () => void;
  managedDevices: DeviceDTO[];
  allowedDeviceKinds: DeviceKind[];
  deviceIPMap: ReadonlyMap<string, DeviceDTO>;
  registerWsSubscription: (
    key: string,
    entry: TrafficWsSubscriptionEntry,
  ) => () => void;
}

export const TrafficContext = React.createContext<
  TrafficContextValue | undefined
>(undefined);

export function useTrafficContext(): TrafficContextValue {
  const ctx = React.useContext(TrafficContext);
  if (!ctx) {
    throw new Error("useTrafficContext must be used within TrafficLayout");
  }
  return ctx;
}

interface SharedTrafficWsOptions {
  priority?: number;
  expectedInstance?: string;
  expectedRange?: TimeRange;
}

/**
 * 将子组件的流量 WS 订阅复用到 TrafficLayout 的共享连接上。
 * 若脱离 TrafficLayout 渲染、窗口/实例不匹配、或槽位被不相容的高优先级消费者占用，
 * 则安全返回 disconnected（由调用方沿用既有 HTTP 查询）。
 */
export function useSharedTrafficWsSubscription(
  slot: TrafficWsSlot,
  enabled: boolean,
  patch: TrafficWsSubscriptionPatch,
  onMessage: (data: StatsSummary, meta: TrafficWsFrameMeta) => void,
  options?: SharedTrafficWsOptions,
): ConnectionStatus {
  const ctx = React.useContext(TrafficContext);
  const registerWsSubscription = ctx?.registerWsSubscription;
  const instanceUid = React.useId();
  const registrationKey = `${slot}:${instanceUid}`;

  const onMessageRef = React.useRef(onMessage);
  onMessageRef.current = onMessage;

  const serializedPatch = JSON.stringify(pickSlotPatch(slot, patch));
  const priority = options?.priority;
  const expectedInstance = options?.expectedInstance;
  const expectedStart = options?.expectedRange?.start;
  const expectedEnd = options?.expectedRange?.end;

  React.useEffect(() => {
    if (!enabled || !registerWsSubscription) return;
    const parsedPatch = JSON.parse(serializedPatch) as TrafficWsSubscriptionPatch;
    const expectedRange =
      expectedStart !== undefined && expectedEnd !== undefined
        ? { start: expectedStart, end: expectedEnd }
        : undefined;
    return registerWsSubscription(registrationKey, {
      slot,
      priority,
      expectedInstance,
      expectedRange,
      patch: parsedPatch,
      onMessage: (payload, meta) => onMessageRef.current(payload, meta),
    });
  }, [
    enabled,
    slot,
    priority,
    expectedInstance,
    expectedStart,
    expectedEnd,
    registrationKey,
    registerWsSubscription,
    serializedPatch,
  ]);

  if (!enabled || !ctx || !ctx.wsGrantedKeys.has(registrationKey)) {
    return "disconnected";
  }
  return ctx.wsStatus;
}
