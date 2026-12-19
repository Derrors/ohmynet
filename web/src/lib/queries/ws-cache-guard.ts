import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { hashKey } from "@tanstack/react-query";

interface InFlightFetch {
  superseded: boolean;
}

/**
 * 仅在 HTTP 请求实际在途期间按 QueryClient + exact key 登记活跃令牌，
 * 请求结束（成功或失败）时在 finally 中立即移除并清理空集合。
 * 纯 WS 写入或已结束/已清理的查询不会在内存中残留任何强引用键。
 */
const clientInFlightMap = new WeakMap<
  QueryClient,
  Map<string, Set<InFlightFetch>>
>();

/**
 * 写入已验证归属的 WS 数据并取消同 key 在途 HTTP 请求：
 * 1. 若同 key 当前存在在途 HTTP 请求，仅标记这些在途请求已被 WS 接管，
 *    防止忽略 AbortSignal 的旧 HTTP 响应在稍后覆盖新 WS 值；
 * 2. 先 setQueryData（使 Query.#revertState 同步为最新 WS 值），再以 { revert: true, silent: true }
 *    取消同 exact key 的在途 fetch，既将 fetchStatus 置回 idle 又不会回滚 WS 新值。
 */
export function applyWsQueryData<TData>(
  queryClient: QueryClient,
  queryKey: QueryKey,
  data: TData,
): void {
  const activeForKey = clientInFlightMap
    .get(queryClient)
    ?.get(hashKey(queryKey));
  if (activeForKey) {
    for (const req of activeForKey) {
      req.superseded = true;
    }
  }
  queryClient.setQueryData(queryKey, data);
  void queryClient.cancelQueries(
    { queryKey, exact: true },
    { revert: true, silent: true },
  );
}

/**
 * 包装同 key 的 HTTP queryFn：若发起之后、返回之前已有匹配 WS 帧写入，
 * 则在 HTTP 返回时保留缓存中的 WS 新值，避免迟到 HTTP 响应倒退覆盖实时推送。
 */
export async function fetchWithWsPrecedence<TData>(
  queryClient: QueryClient,
  queryKey: QueryKey,
  fetcher: () => Promise<TData>,
): Promise<TData> {
  let store = clientInFlightMap.get(queryClient);
  if (!store) {
    store = new Map<string, Set<InFlightFetch>>();
    clientInFlightMap.set(queryClient, store);
  }
  const hashed = hashKey(queryKey);
  let active = store.get(hashed);
  if (!active) {
    active = new Set<InFlightFetch>();
    store.set(hashed, active);
  }
  const token: InFlightFetch = { superseded: false };
  active.add(token);

  try {
    const result = await fetcher();
    if (token.superseded) {
      const latest = queryClient.getQueryData<TData>(queryKey);
      if (latest !== undefined) {
        return latest;
      }
    }
    return result;
  } finally {
    active.delete(token);
    if (active.size === 0) {
      store.delete(hashed);
      if (store.size === 0) {
        clientInFlightMap.delete(queryClient);
      }
    }
  }
}
