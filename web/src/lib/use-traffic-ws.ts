/*
 * Adapted from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/websocket.ts
 * Adapted for ohmynet (M2b §2.5 & §7.4):
 *   - Issues one-time ticket via POST /api/traffic/ws-ticket
 *   - Passes ticket ONLY in Sec-WebSocket-Protocol: ohmynet-ticket.<ticket> (never in URL)
 *   - Re-issues a fresh ticket on every exponential-backoff reconnect
 *   - Handles close code 4003 by stopping reconnect and redirecting to /login
 *   - Throttles message delivery to <= 2 renders/sec (500ms) and pauses while document.hidden
 *   - Stops immediately when disabled or logged out
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getStoredToken } from "./api";
import { trafficApi } from "./traffic-api";
import type { StatsSummary, TimeRange, WSTicketResponse } from "./traffic-types";

export type ConnectionStatus =
  | "connecting"
  | "connected"
  | "disconnected"
  | "error";

export type SummaryField =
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
export const WS_TICKET_SUBPROTOCOL_PREFIX = "ohmynet-ticket.";
export const WS_THROTTLE_INTERVAL_MS = 500; // <= 2 renders/sec (M2b §7.4)
export const WS_INITIAL_BACKOFF_MS = 1000;
export const WS_MAX_BACKOFF_MS = 30_000;

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: CloseEvent) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

interface WSServerMessage {
  type: "stats" | "ping" | "pong";
  instance?: string;
  start?: string;
  end?: string;
  data?: StatsSummary;
  timestamp?: string;
}

export interface UseTrafficWebSocketOptions {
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
  includeIPsPage?: boolean;
  ipsPageOffset?: number;
  ipsPageLimit?: number;
  ipsPageSortBy?: string;
  ipsPageSortOrder?: "asc" | "desc";
  ipsPageSearch?: string;
  enabled?: boolean;
  onMessage?: (data: StatsSummary) => void;
  onConnect?: () => void;
  onDisconnect?: () => void;
  onUnauthorized?: () => void;
  /** Test seam: override ticket issuer */
  issueTicket?: () => Promise<WSTicketResponse>;
  /** Test seam: override WebSocket constructor */
  createWebSocket?: (url: string, protocols: string[]) => WebSocketLike;
}

function sameInstant(a?: string, b?: string): boolean {
  if (!a || !b) return a === b;
  return new Date(a).getTime() === new Date(b).getTime();
}

function isOtherRange(message: WSServerMessage, range?: TimeRange): boolean {
  if (!range || (message.start === undefined && message.end === undefined)) {
    return false;
  }
  return (
    !sameInstant(message.start, range.start) ||
    !sameInstant(message.end, range.end)
  );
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

export function buildTrafficWSUrl(): string {
  if (typeof window === "undefined") {
    return "ws://127.0.0.1:8787/api/traffic/ws";
  }
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${window.location.host}/api/traffic/ws`;
}

export function computeReconnectDelayMs(attempt: number): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  return Math.min(
    WS_INITIAL_BACKOFF_MS * Math.pow(2, safeAttempt),
    WS_MAX_BACKOFF_MS,
  );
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
      includeIPsPage,
      ipsPageOffset,
      ipsPageLimit,
      ipsPageSortBy,
      ipsPageSortOrder,
      ipsPageSearch,
    ],
  );

  const wsRef = useRef<WebSocketLike | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const throttleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastDeliveredAtRef = useRef<number>(0);
  const pendingPayloadRef = useRef<StatsSummary | null>(null);
  const reconnectAttemptRef = useRef<number>(0);
  const disposedRef = useRef<boolean>(false);

  const subscribePayloadRef = useRef(subscribePayload);
  subscribePayloadRef.current = subscribePayload;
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

  const flushPending = useCallback(() => {
    if (disposedRef.current) return;
    if (typeof document !== "undefined" && document.hidden) {
      return;
    }
    const payload = pendingPayloadRef.current;
    if (!payload) return;
    pendingPayloadRef.current = null;
    lastDeliveredAtRef.current = Date.now();
    setLastUpdatedAt(lastDeliveredAtRef.current);
    onMessageRef.current?.(payload);
  }, []);

  const scheduleDelivery = useCallback(
    (payload: StatsSummary) => {
      pendingPayloadRef.current = payload;

      // 标签页处于后台时暂停渲染，仅保留最新帧等待恢复可见时刷出（M2b §7.4）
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

  // 订阅参数变更时，如连接已开启直接下发新 subscribe，不重建连接
  useEffect(() => {
    const ws = wsRef.current;
    if (ws && ws.readyState === 1 /* OPEN */) {
      try {
        ws.send(JSON.stringify(subscribePayload));
      } catch {
        // ignore send errors on closing socket
      }
    }
  }, [subscribePayload]);

  // 连接生命周期管理（enabled / instance 切换或登出时立即清理）
  useEffect(() => {
    disposedRef.current = false;

    const cleanup = () => {
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      if (throttleTimerRef.current) {
        clearTimeout(throttleTimerRef.current);
        throttleTimerRef.current = null;
      }
      pendingPayloadRef.current = null;
      if (wsRef.current) {
        const sock = wsRef.current;
        wsRef.current = null;
        sock.onopen = null;
        sock.onmessage = null;
        sock.onerror = null;
        sock.onclose = null;
        try {
          sock.close(1000, "client cleanup");
        } catch {
          // ignore
        }
      }
    };

    if (!enabled || !instance) {
      cleanup();
      setStatus("disconnected");
      return;
    }

    const triggerUnauthorized = () => {
      disposedRef.current = true;
      cleanup();
      setStatus("disconnected");
      if (onUnauthorizedRef.current) {
        onUnauthorizedRef.current();
      } else if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
      }
    };

    const scheduleReconnect = (minDelayMs = 0) => {
      if (disposedRef.current) return;
      if (!getStoredToken() && !createWebSocketRef.current) {
        setStatus("disconnected");
        return;
      }
      const delay = Math.max(
        computeReconnectDelayMs(reconnectAttemptRef.current),
        minDelayMs,
      );
      reconnectAttemptRef.current += 1;
      reconnectTimerRef.current = setTimeout(() => {
        reconnectTimerRef.current = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (disposedRef.current) return;
      setStatus("connecting");

      let ticketRes: WSTicketResponse;
      try {
        ticketRes = await issueTicketRef.current();
      } catch (err: unknown) {
        if (disposedRef.current) return;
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
              : 0;
          scheduleReconnect(
            Math.max(15_000, Number.isFinite(retryAfterSec) ? retryAfterSec * 1000 : 0),
          );
          return;
        }
        scheduleReconnect();
        return;
      }

      if (disposedRef.current) return;
      if (!ticketRes?.ticket) {
        setStatus("error");
        scheduleReconnect();
        return;
      }

      const url = buildTrafficWSUrl();
      // 票据仅通过 Sec-WebSocket-Protocol 传递，严禁出现在 URL 中（M2b §2.5）
      const protocols = [`${WS_TICKET_SUBPROTOCOL_PREFIX}${ticketRes.ticket}`];

      let ws: WebSocketLike;
      try {
        ws = createWebSocketRef.current
          ? createWebSocketRef.current(url, protocols)
          : new WebSocket(url, protocols);
      } catch {
        setStatus("error");
        scheduleReconnect();
        return;
      }

      wsRef.current = ws;

      ws.onopen = () => {
        if (disposedRef.current || wsRef.current !== ws) return;
        reconnectAttemptRef.current = 0;
        setStatus("connected");
        try {
          ws.send(JSON.stringify(subscribePayloadRef.current));
        } catch {
          // ignore
        }
        onConnectRef.current?.();
      };

      ws.onmessage = (event: MessageEvent) => {
        if (disposedRef.current || wsRef.current !== ws) return;
        if (typeof event.data !== "string") return;
        try {
          const msg = JSON.parse(event.data) as WSServerMessage;
          if (msg.type === "ping") {
            ws.send(JSON.stringify({ type: "pong" }));
            return;
          }
          if (msg.type === "stats" && msg.data) {
            if (isOtherRange(msg, rangeRef.current)) return;
            scheduleDelivery(msg.data);
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onerror = () => {
        if (disposedRef.current || wsRef.current !== ws) return;
        setStatus("error");
      };

      ws.onclose = (event: CloseEvent) => {
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        if (disposedRef.current) return;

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
      disposedRef.current = true;
      cleanup();
    };
  }, [enabled, instance, scheduleDelivery]);

  return { status, lastUpdatedAt };
}
