import { queryOptions, type QueryClient } from "@tanstack/react-query";
import { secretsApi } from "./secrets-api";

/** 下拉选择框中表示“未选择/不绑定密钥”的统一哨兵值。 */
export const SECRET_NONE = "__none__";

export const SECRETS_QUERY_KEY = ["secrets"] as const;

export interface SecretsQueryConfig {
  enabled?: boolean;
  staleTime?: number;
}

/**
 * 统一密钥元数据列表查询声明。
 * 调用方应按实际用途传入 `enabled`：只读列表页对 viewer 开放，仅用于管理员写表单的选择项应传 `enabled: isAdmin`。
 */
export function secretsQueryOptions(config?: SecretsQueryConfig) {
  return queryOptions({
    queryKey: SECRETS_QUERY_KEY,
    queryFn: () => secretsApi.listSecrets(),
    ...(config?.enabled !== undefined ? { enabled: config.enabled } : {}),
    ...(config?.staleTime !== undefined ? { staleTime: config.staleTime } : {}),
  });
}

export function invalidateSecretsQuery(queryClient: QueryClient) {
  return queryClient.invalidateQueries({ queryKey: SECRETS_QUERY_KEY });
}
