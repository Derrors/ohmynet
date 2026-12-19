/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/websocket.ts
 * Adapted for ohmynet:
 *   - Issues one-time ticket via POST /api/traffic/ws-ticket
 *   - Passes ticket ONLY in Sec-WebSocket-Protocol: ohmynet-ticket.<ticket> (never in URL)
 *   - Re-issues a fresh ticket on every full-jitter exponential-backoff reconnect
 *   - Uses effect-local disposal state so StrictMode double-mount and instance switches never leak sockets
 *   - Resets backoff counter only after stable open window
 *   - Handles close code 4003 by stopping reconnect and redirecting to /login
 *   - Throttles message delivery to <= 2 renders/sec (500ms) and pauses while document.hidden
 *   - Stops immediately when disabled or logged out
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getStoredToken, UNAUTHORIZED_EVENT } from "../http-client";
import { trafficApi } from "../api/traffic-api";
import type { StatsSummary, TimeRange, WSTicketResponse } from "../api/traffic-types";

export type ConnectionStatus =
  | "connecting"
  | "connected"
  | "disconnected"
  | "error";

type SummaryField =
  | "totals"
  | "topDomains"
  | "topIPs"
  | "proxyStats"
  | "countryStats"
  | "deviceStats"
  | "ruleStats"
  | "hourlyStats";

const SUMMARY_FIELD_SET = new Set<SummaryField>([
  "totals",
  "topDomains",
  "topIPs",
  "proxyStats",
  "countryStats",
  "deviceStats",
  "ruleStats",
  "hourlyStats",
]);

export const WS_CLOSE_UNAUTHORIZED = 4003;
const WS_TICKET_SUBPROTOCOL_PREFIX = "ohmynet-ticket.";
const WS_THROTTLE_INTERVAL_MS = 500; // <= 2 renders/sec
const WS_INITIAL_BACKOFF_MS = 1000;
const WS_MAX_BACKOFF_MS = 30_000;
const WS_MIN_JITTER_MS = 250;
const WS_STABLE_OPEN_RESET_MS = 5_000;

interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: CloseEvent) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export interface TrafficWsFrameMeta {
  instance?: string;
  start?: string;
  end?: string;
  trendMinutes?: number;
  trendBucketMinutes?: number;
  tzOffsetMinutes?: number;
}

interface WSServerMessage extends TrafficWsFrameMeta {
  type: "stats" | "ping" | "pong";
  data?: StatsSummary;
  timestamp?: string;
}

interface UseTrafficWebSocketOptions {
  instance?: string;
  range?: TimeRange;
  minPushIntervalMs?: number;
  includeSummary?: boolean;
  summaryFields?: SummaryField[];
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
  includeRuleDetails?: boolean;
  ruleName?: string;
  ruleDetailLimit?: number;
  includeRuleChainFlow?: boolean;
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
  enabled?: boolean;
  onMessage?: (data: StatsSummary, meta: TrafficWsFrameMeta) => void;
  onConnect?: () => void;
  onDisconnect?: () => void;
  onUnauthorized?: () => void;
  /** Test seam: override ticket issuer */
  issueTicket?: () => Promise<WSTicketResponse>;
  /** Test seam: override WebSocket constructor */
  createWebSocket?: (url: string, protocols: string[]) => WebSocketLike;
  /** Test seam: override random generator for full-jitter backoff */
  random?: () => number;
}

function sameInstant(a?: string, b?: string): boolean {
  if (!a || !b) return false;
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  return Number.isFinite(ta) && Number.isFinite(tb) && ta === tb;
}

function isOtherInstance(
  message: Pick<WSServerMessage, "instance" | "data">,
  instance?: string,
): boolean {
  if (!instance) return true;
  const envelopeInst = message.instance;
  const payloadInst = message.data?.instance?.id;
  if (!envelopeInst && !payloadInst) {
    return true;
  }
  if (envelopeInst && envelopeInst !== instance) {
    return true;
  }
  if (payloadInst && payloadInst !== instance) {
    return true;
  }
  return false;
}

function isOtherRange(
  message: Pick<WSServerMessage, "start" | "end">,
  range?: TimeRange,
): boolean {
  const wantBounded = Boolean(range?.start || range?.end);
  const hasStart = typeof message.start === "string" && message.start.length > 0;
  const hasEnd = typeof message.end === "string" && message.end.length > 0;

  if (!wantBounded) {
    // 无界订阅只接受同样省略 start/end 的无界帧
    return hasStart || hasEnd;
  }

  // 有界订阅必须同时回显 start 与 end 且均与当前窗口一致（缺任一边界即拒绝）
  if (!range?.start || !range?.end || !hasStart || !hasEnd) {
    return true;
  }
  return (
    !sameInstant(message.start, range.start) ||
    !sameInstant(message.end, range.end)
  );
}

/**
 * 校验单条 stats 帧是否明确归属于期望实例与时间窗口（缺实例或缺任一窗口边界一律拒绝）。
 */
export function isMatchingTrafficWsFrame(
  meta: Pick<TrafficWsFrameMeta, "instance" | "start" | "end">,
  expectedInstance?: string,
  expectedRange?: TimeRange,
  payloadInstanceId?: string,
): boolean {
  if (!expectedInstance) return false;
  if (
    isOtherInstance(
      {
        instance: meta.instance,
        data: payloadInstanceId
          ? ({ instance: { id: payloadInstanceId } } as StatsSummary)
          : undefined,
      },
      expectedInstance,
    )
  ) {
    return false;
  }
  return !isOtherRange(meta, expectedRange);
}

function normalizeSummaryFields(
  fields?: SummaryField[],
): SummaryField[] | undefined {
  if (!fields || fields.length === 0) return undefined;
  const normalized = Array.from(
    new Set(
      fields.filter((field): field is SummaryField =>
        SUMMARY_FIELD_SET.has(field),
      ),
    ),
  ).sort();
  return normalized.length > 0 ? normalized : undefined;
}

function buildTrafficWSUrl(): string {
  if (typeof window === "undefined") {
    return "ws://127.0.0.1:8787/api/traffic/ws";
  }
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${window.location.host}/api/traffic/ws`;
}

export function computeReconnectDelayMs(
  attempt: number,
  rng: () => number = Math.random,
): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  const cap = Math.min(
    WS_INITIAL_BACKOFF_MS * Math.pow(2, safeAttempt),
    WS_MAX_BACKOFF_MS,
  );
  // Full jitter in [WS_MIN_JITTER_MS, cap] to avoid thundering-herd 429s on restart
  const sample = rng();
  const clampedSample = Number.isFinite(sample)
    ? Math.min(1, Math.max(0, sample))
    : 1;
  const jittered = Math.floor(clampedSample * cap);
  return Math.max(WS_MIN_JITTER_MS, Math.min(cap, jittered));
}

export function useTrafficWebSocket(options: UseTrafficWebSocketOptions) {
  const {
    instance,
    range,
    minPushIntervalMs = 2000,
    includeSummary = true,
    summaryFields,
    includeTrend = false,
    trendMinutes,
    trendBucketMinutes,
    tzOffsetMinutes,
    includeDeviceDetails = false,
    deviceSourceIP,
    deviceDetailLimit,
    includeProxyDetails = false,
    proxyChain,
    proxyDetailLimit,
    includeRuleDetails = false,
    ruleName,
    ruleDetailLimit,
    includeRuleChainFlow = false,
    includeDomainsPage = false,
    domainsPageOffset,
    domainsPageLimit,
    domainsPageSortBy,
    domainsPageSortOrder,
    domainsPageSearch,
    domainsPageOwnService,
    includeIPsPage = false,
    ipsPageOffset,
    ipsPageLimit,
    ipsPageSortBy,
    ipsPageSortOrder,
    ipsPageSearch,
    enabled = true,
    onMessage,
    onConnect,
    onDisconnect,
    onUnauthorized,
    issueTicket = trafficApi.issueWSTicket,
    createWebSocket,
    random,
  } = options;

  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);

  const normalizedSummaryFields = useMemo(
    () => normalizeSummaryFields(summaryFields),
    [summaryFields],
  );

  const subscribePayload = useMemo(
    () => ({
      type: "subscribe",
      instance,
      start: range?.start,
      end: range?.end,
      minPushIntervalMs,
      includeSummary,
      summaryFields: normalizedSummaryFields,
      includeTrend,
      trendMinutes,
      trendBucketMinutes,
      tzOffsetMinutes,
      includeDeviceDetails,
      deviceSourceIP,
      deviceDetailLimit,
      includeProxyDetails,
      proxyChain,
      proxyDetailLimit,
      includeRuleDetails,
      ruleName,
      ruleDetailLimit,
      includeRuleChainFlow,
      includeDomainsPage,
      domainsPageOffset,
      domainsPageLimit,
      domainsPageSortBy,
      domainsPageSortOrder,
      domainsPageSearch,
      domainsPageOwnService,
      includeIPsPage,
      ipsPageOffset,
      ipsPageLimit,
      ipsPageSortBy,
      ipsPageSortOrder,
      ipsPageSearch,
    }),
    [
      instance,
      range?.start,
      range?.end,
      minPushIntervalMs,
      includeSummary,
      normalizedSummaryFields,
      includeTrend,
      trendMinutes,
      trendBucketMinutes,
      tzOffsetMinutes,
      includeDeviceDetails,
      deviceSourceIP,
      deviceDetailLimit,
      includeProxyDetails,
      proxyChain,
      proxyDetailLimit,
      includeRuleDetails,
      ruleName,
      ruleDetailLimit,
      includeRuleChainFlow,
      includeDomainsPage,
      domainsPageOffset,
      domainsPageLimit,
      domainsPageSortBy,
      domainsPageSortOrder,
      domainsPageSearch,
      domainsPageOwnService,
      includeIPsPage,
      ipsPageOffset,
      ipsPageLimit,
      ipsPageSortBy,
      ipsPageSortOrder,
      ipsPageSearch,
    ],
  );

  const wsRef = useRef<WebSocketLike | null>(null);
  const throttleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastDeliveredAtRef = useRef<number>(0);
  const pendingPayloadRef = useRef<{
    data: StatsSummary;
    meta: TrafficWsFrameMeta;
  } | null>(null);
  const reconnectAttemptRef = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);
  const enabledRef = useRef<boolean>(enabled);
  enabledRef.current = enabled;

  const subscribePayloadRef = useRef(subscribePayload);
  subscribePayloadRef.current = subscribePayload;
  const instanceRef = useRef(instance);
  instanceRef.current = instance;
  const rangeRef = useRef(range);
  rangeRef.current = range;
  const onMessageRef = useRef(onMessage);
  onMessageRef.current = onMessage;
  const onConnectRef = useRef(onConnect);
  onConnectRef.current = onConnect;
  const onDisconnectRef = useRef(onDisconnect);
  onDisconnectRef.current = onDisconnect;
  const onUnauthorizedRef = useRef(onUnauthorized);
  onUnauthorizedRef.current = onUnauthorized;
  const issueTicketRef = useRef(issueTicket);
  issueTicketRef.current = issueTicket;
  const createWebSocketRef = useRef(createWebSocket);
  createWebSocketRef.current = createWebSocket;
  const randomRef = useRef(random);
  randomRef.current = random;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const flushPending = useCallback(() => {
    if (!mountedRef.current || !enabledRef.current) return;
    if (typeof document !== "undefined" && document.hidden) {
      return;
    }
    const pending = pendingPayloadRef.current;
    if (!pending) return;
    pendingPayloadRef.current = null;
    if (
      isOtherInstance(
        { instance: pending.meta.instance, data: pending.data },
        instanceRef.current,
      ) ||
      isOtherRange(pending.meta, rangeRef.current)
    ) {
      return;
    }
    lastDeliveredAtRef.current = Date.now();
    setLastUpdatedAt(lastDeliveredAtRef.current);
    onMessageRef.current?.(pending.data, pending.meta);
  }, []);

  const scheduleDelivery = useCallback(
    (pending: { data: StatsSummary; meta: TrafficWsFrameMeta }) => {
      pendingPayloadRef.current = pending;

      // 标签页处于后台时暂停渲染，仅保留最新帧等待恢复可见时刷出
      if (typeof document !== "undefined" && document.hidden) {
        return;
      }

      const now = Date.now();
      const elapsed = now - lastDeliveredAtRef.current;
      if (elapsed >= WS_THROTTLE_INTERVAL_MS) {
        if (throttleTimerRef.current) {
          clearTimeout(throttleTimerRef.current);
          throttleTimerRef.current = null;
        }
        flushPending();
        return;
      }

      if (!throttleTimerRef.current) {
        const remaining = WS_THROTTLE_INTERVAL_MS - elapsed;
        throttleTimerRef.current = setTimeout(() => {
          throttleTimerRef.current = null;
          flushPending();
        }, remaining);
      }
    },
    [flushPending],
  );

  // 标签页恢复可见时，如积压有最新帧立即刷出一次
  useEffect(() => {
    if (typeof document === "undefined") return;
    const onVisibility = () => {
      if (!document.hidden && pendingPayloadRef.current) {
        flushPending();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, [flushPending]);

  // 订阅参数变更时，清空待刷旧帧；如连接已开启直接下发新 subscribe，不重建连接
  useEffect(() => {
    pendingPayloadRef.current = null;
    if (throttleTimerRef.current) {
      clearTimeout(throttleTimerRef.current);
      throttleTimerRef.current = null;
    }
    const ws = wsRef.current;
    if (ws && ws.readyState === 1 /* OPEN */) {
      try {
        ws.send(JSON.stringify(subscribePayload));
      } catch {
        // ignore send errors on closing socket
      }
    }
  }, [subscribePayload]);

  // 连接生命周期管理：使用 effect 局部变量 disposed / activeWS / timers 隔离每一轮挂载与实例切换
  useEffect(() => {
    let disposed = false;
    let activeWS: WebSocketLike | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let stabilityTimer: ReturnType<typeof setTimeout> | null = null;
    reconnectAttemptRef.current = 0;

    const clearEffectTimers = () => {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (stabilityTimer) {
        clearTimeout(stabilityTimer);
        stabilityTimer = null;
      }
    };

    const closeActiveSocket = () => {
      if (!activeWS) return;
      const sock = activeWS;
      activeWS = null;
      if (wsRef.current === sock) {
        wsRef.current = null;
      }
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      try {
        sock.close(1000, "client cleanup");
      } catch {
        // ignore
      }
    };

    const cleanupEffect = () => {
      clearEffectTimers();
      if (throttleTimerRef.current) {
        clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
      pendingPayloadRef.current = null;
      closeActiveSocket();
    };

    if (!enabled || !instance) {
      cleanupEffect();
      setStatus("disconnected");
      return;
    }

    const triggerUnauthorized = () => {
      disposed = true;
      cleanupEffect();
      setStatus("disconnected");
      if (onUnauthorizedRef.current) {
        onUnauthorizedRef.current();
      } else if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
      }
    };

    const scheduleReconnect = (minDelayMs = 0) => {
      if (disposed) return;
      if (!getStoredToken() && !createWebSocketRef.current) {
        setStatus("disconnected");
        return;
      }
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      const jittered = computeReconnectDelayMs(
        reconnectAttemptRef.current,
        randomRef.current ?? Math.random,
      );
      const delay = Math.max(jittered, minDelayMs);
      reconnectAttemptRef.current += 1;
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (disposed) return;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (disposed) return;
      setStatus("connecting");

      let ticketRes: WSTicketResponse;
      try {
        ticketRes = await issueTicketRef.current();
      } catch (err: unknown) {
        if (disposed) return;
        const statusCode =
          typeof err === "object" && err !== null && "status" in err
            ? Number((err as { status?: unknown }).status)
            : 0;
        if (statusCode === 401 || statusCode === 403) {
          triggerUnauthorized();
          return;
        }
        setStatus("error");
        if (statusCode === 429) {
          const retryAfterSec =
            typeof err === "object" && err !== null && "retryAfter" in err
              ? Number((err as { retryAfter?: unknown }).retryAfter)
              : NaN;
          const minDelayMs =
            Number.isFinite(retryAfterSec) && retryAfterSec > 0
              ? retryAfterSec * 1000
              : 15_000;
          scheduleReconnect(minDelayMs);
          return;
        }
        scheduleReconnect();
        return;
      }

      if (disposed) return;
      if (!ticketRes?.ticket) {
        setStatus("error");
        scheduleReconnect();
        return;
      }

      const url = buildTrafficWSUrl();
      // 票据仅通过 Sec-WebSocket-Protocol 传递，严禁出现在 URL 中
      const protocols = [`${WS_TICKET_SUBPROTOCOL_PREFIX}${ticketRes.ticket}`];

      let ws: WebSocketLike;
      try {
        ws = createWebSocketRef.current
          ? createWebSocketRef.current(url, protocols)
          : new WebSocket(url, protocols);
      } catch {
        if (disposed) return;
        setStatus("error");
        scheduleReconnect();
        return;
      }

      if (disposed) {
        try {
          ws.close(1000, "client cleanup");
        } catch {
          // ignore
        }
        return;
      }

      closeActiveSocket();
      activeWS = ws;
      wsRef.current = ws;

      ws.onopen = () => {
        if (disposed || activeWS !== ws) return;
        // 连接需保持稳定打开至少 WS_STABLE_OPEN_RESET_MS 后才重置退避计数，避免「接受即关闭」循环
        if (stabilityTimer) {
          clearTimeout(stabilityTimer);
        }
        stabilityTimer = setTimeout(() => {
          stabilityTimer = null;
          if (!disposed && activeWS === ws) {
            reconnectAttemptRef.current = 0;
          }
        }, WS_STABLE_OPEN_RESET_MS);

        setStatus("connected");
        try {
          ws.send(JSON.stringify(subscribePayloadRef.current));
        } catch {
          // ignore
        }
        onConnectRef.current?.();
      };

      ws.onmessage = (event: MessageEvent) => {
        if (disposed || activeWS !== ws) return;
        if (typeof event.data !== "string") return;
        try {
          const msg = JSON.parse(event.data) as WSServerMessage;
          if (msg.type === "ping") {
            ws.send(JSON.stringify({ type: "pong" }));
            return;
          }
          if (msg.type === "stats" && msg.data) {
            if (
              isOtherInstance(msg, instanceRef.current) ||
              isOtherRange(msg, rangeRef.current)
            ) {
              return;
            }
            scheduleDelivery({
              data: msg.data,
              meta: {
                instance: msg.instance,
                start: msg.start,
                end: msg.end,
                trendMinutes: msg.trendMinutes,
                trendBucketMinutes: msg.trendBucketMinutes,
                tzOffsetMinutes: msg.tzOffsetMinutes,
              },
            });
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onerror = () => {
        if (disposed || activeWS !== ws) return;
        setStatus("error");
      };

      ws.onclose = (event: CloseEvent) => {
        if (stabilityTimer) {
          clearTimeout(stabilityTimer);
          stabilityTimer = null;
        }
        if (activeWS === ws) {
          activeWS = null;
        }
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        if (disposed) return;

        onDisconnectRef.current?.();

        if (event.code === WS_CLOSE_UNAUTHORIZED) {
          triggerUnauthorized();
          return;
        }

        setStatus("disconnected");
        scheduleReconnect();
      };
    };

    void connect();

    return () => {
      disposed = true;
      cleanupEffect();
    };
  }, [enabled, instance, scheduleDelivery]);

  return { status, lastUpdatedAt };
}
