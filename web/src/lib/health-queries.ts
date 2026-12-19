import { queryOptions } from "@tanstack/react-query";
import { systemApi } from "./system-api";

export const HEALTH_QUERY_KEY = ["health"] as const;

export interface HealthQueryConfig {
  enabled?: boolean;
  refetchInterval?: number | false;
  retry?: number | boolean;
  staleTime?: number;
}

/** 统一 `/api/health` 查询声明，各布局/概览/设置页共用同一 queryKey 与缓存。 */
export function healthQueryOptions(config?: HealthQueryConfig) {
  return queryOptions({
    queryKey: HEALTH_QUERY_KEY,
    queryFn: () => systemApi.health(),
    retry: config?.retry ?? 1,
    ...(config?.enabled !== undefined ? { enabled: config.enabled } : {}),
    ...(config?.refetchInterval !== undefined
      ? { refetchInterval: config.refetchInterval }
      : {}),
    ...(config?.staleTime !== undefined ? { staleTime: config.staleTime } : {}),
  });
}
