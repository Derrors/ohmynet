import * as React from "react";
import type { ConnectionStatus } from "@/lib/use-traffic-ws";
import type {
  CountryStats,
  DeviceDTO,
  DeviceKind,
  MihomoInstanceDTO,
  StatsSummary,
  TimePreset,
  TimeRange,
} from "@/lib/traffic-types";

/**
 * 子页面向 TrafficLayout 单例 WebSocket 复用的附加订阅参数。
 * 复用同一条连接下发合并后的 subscribe 帧，避免 /traffic/rules 等视图重复建立多条 WS 连接。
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
  includeIPsPage?: boolean;
  ipsPageOffset?: number;
  ipsPageLimit?: number;
  ipsPageSortBy?: string;
  ipsPageSortOrder?: "asc" | "desc";
  ipsPageSearch?: string;
}

export interface TrafficWsSubscriptionEntry {
  patch: TrafficWsSubscriptionPatch;
  onMessage?: (data: StatsSummary) => void;
}

export interface TrafficContextValue {
  instances: MihomoInstanceDTO[];
  activeInstance: MihomoInstanceDTO | undefined;
  activeInstanceId: string | undefined;
  setActiveInstanceId: (id: string) => void;
  timeRange: TimeRange;
  timePreset: TimePreset;
  setTimeRange: (range: TimeRange, preset: TimePreset) => void;
  autoRefresh: boolean;
  setAutoRefresh: React.Dispatch<React.SetStateAction<boolean>>;
  wsStatus: ConnectionStatus;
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

/**
 * 将子组件的流量 WS 订阅复用到 TrafficLayout 的共享连接上。
 * 若组件在独立测试中脱离 TrafficLayout 渲染，则安全降级为 disconnected（触发 HTTP 轮询兜底）。
 */
export function useSharedTrafficWsSubscription(
  key: string,
  enabled: boolean,
  patch: TrafficWsSubscriptionPatch,
  onMessage: (data: StatsSummary) => void,
): ConnectionStatus {
  const ctx = React.useContext(TrafficContext);
  const registerWsSubscription = ctx?.registerWsSubscription;
  const onMessageRef = React.useRef(onMessage);
  onMessageRef.current = onMessage;

  const serializedPatch = JSON.stringify(patch);

  React.useEffect(() => {
    if (!enabled || !registerWsSubscription) return;
    const parsedPatch = JSON.parse(serializedPatch) as TrafficWsSubscriptionPatch;
    return registerWsSubscription(key, {
      patch: parsedPatch,
      onMessage: (payload) => onMessageRef.current(payload),
    });
  }, [enabled, key, registerWsSubscription, serializedPatch]);

  return enabled && ctx ? ctx.wsStatus : "disconnected";
}
