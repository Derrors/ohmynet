import { queryOptions, type QueryClient } from "@tanstack/react-query";
import { agentApi } from "./agent-api";

export const AGENTS_QUERY_KEY = ["agents"] as const;

export function getAgentSnapshotsQueryKey(agentId: string | null) {
  return ["agent-snapshots", agentId] as const;
}

export interface AgentsQueryConfig {
  enabled?: boolean;
  refetchInterval?: number | false;
  staleTime?: number;
}

/**
 * 统一远程 Agent 列表查询声明。
 * 列表页对已登录用户可读；仅用于管理员配置/探测弹窗的选择项应由调用方控制 `enabled`。
 */
export function agentsQueryOptions(config?: AgentsQueryConfig) {
  return queryOptions({
    queryKey: AGENTS_QUERY_KEY,
    queryFn: () => agentApi.list(),
    ...(config?.enabled !== undefined ? { enabled: config.enabled } : {}),
    ...(config?.refetchInterval !== undefined
      ? { refetchInterval: config.refetchInterval }
      : {}),
    ...(config?.staleTime !== undefined ? { staleTime: config.staleTime } : {}),
  });
}

export function invalidateAgentsQuery(
  queryClient: QueryClient,
  selectedId?: string | null,
) {
  const tasks: Array<Promise<void>> = [
    queryClient.invalidateQueries({ queryKey: AGENTS_QUERY_KEY }),
  ];
  if (selectedId) {
    tasks.push(
      queryClient.invalidateQueries({
        queryKey: getAgentSnapshotsQueryKey(selectedId),
      }),
    );
  }
  return Promise.all(tasks);
}
