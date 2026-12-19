import { queryOptions } from "@tanstack/react-query";
import { trafficApi } from "./traffic-api";
import type { MihomoInstanceDTO } from "./traffic-types";

/**
 * mihomo 实例列表的唯一规范 React Query 键。
 * 所有页面统一缓存 `{ items: MihomoInstanceDTO[] }` 结构，
 * 避免跨路由（/traffic、/proxy、/settings/mihomo、/）切换时缓存结构冲突。
 */
export const MIHOMO_INSTANCES_QUERY_KEY = ["mihomo", "instances"] as const;

/**
 * 流量工作区与首页概览共用的已选实例本地存储键。
 */
export const TRAFFIC_INSTANCE_STORAGE_KEY = "ohmynet-traffic-instance";

export function getSavedTrafficInstanceId(): string {
  if (typeof window === "undefined") return "";
  try {
    return window.localStorage.getItem(TRAFFIC_INSTANCE_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function saveTrafficInstanceId(id: string): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(TRAFFIC_INSTANCE_STORAGE_KEY, id);
  } catch {
    // 忽略受限环境下的存储异常
  }
}

/**
 * 概览页与流量工作区共用的默认实例选择规则：
 * 有效的已保存选择 -> 启用且采集 -> 启用 -> 首个可用条目 -> undefined。
 * 显式选中的有效实例不会被后台实例刷新强行切走。
 */
export function selectDefaultMihomoInstance(
  instances: readonly MihomoInstanceDTO[],
  savedId?: string | null,
): MihomoInstanceDTO | undefined {
  if (instances.length === 0) return undefined;
  if (savedId) {
    const saved = instances.find((inst) => inst.id === savedId);
    if (saved) return saved;
  }
  return (
    instances.find((inst) => inst.enabled && inst.collect_traffic) ??
    instances.find((inst) => inst.enabled) ??
    instances[0]
  );
}

export interface MihomoInstancesQueryConfig {
  enabled?: boolean;
  staleTime?: number;
}

/**
 * 构造 mihomo 实例列表查询配置，确保所有调用方共享同一规范缓存形态。
 */
export function mihomoInstancesQueryOptions(
  config: MihomoInstancesQueryConfig = {},
) {
  return queryOptions({
    queryKey: MIHOMO_INSTANCES_QUERY_KEY,
    queryFn: () => trafficApi.listMihomoInstances(),
    ...config,
  });
}
