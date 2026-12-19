import { queryOptions, type QueryClient } from "@tanstack/react-query";
import { tunnelApi } from "./tunnel-api";

export const TUNNEL_QUERY_PREFIX = ["tunnel"] as const;
export const TUNNEL_SERVERS_QUERY_KEY = ["tunnel", "servers"] as const;

export interface TunnelServersQueryConfig {
  enabled?: boolean;
  refetchInterval?: number | false;
  staleTime?: number;
  retry?: number | boolean;
}

/** 统一 FRP 服务器列表查询声明。 */
export function tunnelServersQueryOptions(config?: TunnelServersQueryConfig) {
  return queryOptions({
    queryKey: TUNNEL_SERVERS_QUERY_KEY,
    queryFn: () => tunnelApi.listServers(),
    ...(config?.enabled !== undefined ? { enabled: config.enabled } : {}),
    ...(config?.refetchInterval !== undefined
      ? { refetchInterval: config.refetchInterval }
      : {}),
    ...(config?.staleTime !== undefined ? { staleTime: config.staleTime } : {}),
    ...(config?.retry !== undefined ? { retry: config.retry } : {}),
  });
}

export function invalidateTunnelServersQuery(queryClient: QueryClient) {
  return queryClient.invalidateQueries({ queryKey: TUNNEL_SERVERS_QUERY_KEY });
}
