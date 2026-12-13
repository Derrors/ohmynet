import { queryOptions } from "@tanstack/react-query";
import { trafficApi } from "./traffic-api";

/**
 * mihomo 实例列表的唯一规范 React Query 键。
 * 所有页面统一缓存 `{ items: MihomoInstanceDTO[] }` 结构，
 * 避免跨路由（/traffic、/proxy、/settings/mihomo、/）切换时缓存结构冲突。
 */
export const MIHOMO_INSTANCES_QUERY_KEY = ["mihomo", "instances"] as const;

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
