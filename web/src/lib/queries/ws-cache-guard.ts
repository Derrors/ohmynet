import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { hashKey } from "@tanstack/react-query";

const clientVersionMap = new WeakMap<QueryClient, Map<string, number>>();

function getVersionStore(queryClient: QueryClient): Map<string, number> {
  let store = clientVersionMap.get(queryClient);
  if (!store) {
    store = new Map<string, number>();
    clientVersionMap.set(queryClient, store);
  }
  return store;
}

function getWsCacheVersion(
  queryClient: QueryClient,
  queryKey: QueryKey,
): number {
  return getVersionStore(queryClient).get(hashKey(queryKey)) ?? 0;
}

/**
 * 写入已验证归属的 WS 数据并取消同 key 在途 HTTP 请求：
 * 1. 先递增单调版本，防止忽略 AbortSignal 的旧 HTTP 响应在稍后覆盖新 WS 值；
 * 2. 先 setQueryData（使 Query.#revertState 同步为最新 WS 值），再以 { revert: true, silent: true }
 *    取消同 exact key 的在途 fetch，既将 fetchStatus 置回 idle 又不会回滚 WS 新值。
 */
export function applyWsQueryData<TData>(
  queryClient: QueryClient,
  queryKey: QueryKey,
  data: TData,
): void {
  const store = getVersionStore(queryClient);
  const hashed = hashKey(queryKey);
  store.set(hashed, (store.get(hashed) ?? 0) + 1);
  queryClient.setQueryData(queryKey, data);
  void queryClient.cancelQueries(
    { queryKey, exact: true },
    { revert: true, silent: true },
  );
}

/**
 * 包装同 key 的 HTTP queryFn：若发起之后已有匹配 WS 帧写入，则在 HTTP 返回时保留缓存中的 WS 新值，
 * 避免迟到 HTTP 响应倒退覆盖实时推送。
 */
export async function fetchWithWsPrecedence<TData>(
  queryClient: QueryClient,
  queryKey: QueryKey,
  fetcher: () => Promise<TData>,
): Promise<TData> {
  const startVersion = getWsCacheVersion(queryClient, queryKey);
  const result = await fetcher();
  if (getWsCacheVersion(queryClient, queryKey) !== startVersion) {
    const latest = queryClient.getQueryData<TData>(queryKey);
    if (latest !== undefined) {
      return latest;
    }
  }
  return result;
}
