import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type MutableRefObject,
  type SetStateAction,
} from "react";
import { useTranslation } from "react-i18next";
import { Pause, Play, RefreshCw, Search, Trash2 } from "lucide-react";
import {
  buildConsoleLogsWSProtocols,
  buildConsoleLogsWSURL,
  issueConsoleLogTicket,
  type ConsoleLogEntry,
  type ConsoleLogLevel,
} from "@/lib/api/proxy-console-api";
import { formatApiError } from "@/lib/format-api-error";
import { UNAUTHORIZED_EVENT } from "@/lib/http-client";
import { WS_CLOSE_UNAUTHORIZED } from "@/lib/hooks/use-traffic-ws";
import { cn, formatTimestamp } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const MAX_LOG_LINES = 1000;
const LOG_BATCH_FLUSH_MS = 100;

function logLevelClass(level: string): string {
  switch (level.toLowerCase()) {
    case "error":
      return "text-destructive";
    case "warning":
    case "warn":
      return "text-amber-600 dark:text-amber-400";
    case "debug":
      return "text-muted-foreground";
    default:
      return "text-sky-600 dark:text-sky-400";
  }
}

export interface ConsoleLogsPrefs {
  level: ConsoleLogLevel;
  paused: boolean;
  keyword: string;
}

export interface ConsoleLogsHistorySnapshot {
  instanceId: string;
  level: ConsoleLogLevel;
  entries: ConsoleLogEntry[];
}

const DEFAULT_CONSOLE_LOGS_PREFS: ConsoleLogsPrefs = {
  level: "info",
  paused: false,
  keyword: "",
};

interface ProxyConsoleLogsPanelProps {
  instanceId: string;
  locale: string;
  prefs?: ConsoleLogsPrefs;
  onPrefsChange?: Dispatch<SetStateAction<ConsoleLogsPrefs>>;
  /** 父页持有的当前实例+级别有界快照 ref，仅用于在同实例 Tab 往返时恢复已提交历史，不触发父页重渲染 */
  historyRef?: MutableRefObject<ConsoleLogsHistorySnapshot | null>;
}

/**
 * 独立的控制台实时日志面板与 WebSocket 生命周期。
 * - 将高频日志帧先合入有界队列，再按 <=250ms 固定窗口批量提交一次状态更新，避免逐行触发整页渲染；
 * - 切实例、切日志级别、切 Tab 或卸载时递增代数并取消待发批次，彻底杜绝旧代日志污染；
 * - 语言切换仅更新展示文案，不重新取票或重建连接。
 */
export function ProxyConsoleLogsPanel({
  instanceId,
  locale,
  prefs: controlledPrefs,
  onPrefsChange: onControlledPrefsChange,
  historyRef,
}: ProxyConsoleLogsPanelProps) {
  const { t } = useTranslation();

  const [localPrefs, setLocalPrefs] = useState<ConsoleLogsPrefs>(
    DEFAULT_CONSOLE_LOGS_PREFS,
  );
  const prefs = controlledPrefs ?? localPrefs;
  const setPrefs = onControlledPrefsChange ?? setLocalPrefs;

  const { level: logLevel, paused: logPaused, keyword: logKeyword } = prefs;

  const setLogLevel = useCallback(
    (level: ConsoleLogLevel) => setPrefs((p) => ({ ...p, level })),
    [setPrefs],
  );
  const setLogPaused = useCallback(
    (paused: boolean) => setPrefs((p) => ({ ...p, paused })),
    [setPrefs],
  );
  const setLogKeyword = useCallback(
    (keyword: string) => setPrefs((p) => ({ ...p, keyword })),
    [setPrefs],
  );

  const [logEntries, setLogEntries] = useState<ConsoleLogEntry[]>(() => {
    const saved = historyRef?.current;
    if (
      saved &&
      saved.instanceId === instanceId &&
      saved.level === logLevel
    ) {
      return saved.entries;
    }
    return [];
  });
  const committedEntriesRef = useRef<ConsoleLogEntry[]>(logEntries);
  const scopeRef = useRef({ instanceId, level: logLevel });
  scopeRef.current = { instanceId, level: logLevel };

  const [logStatus, setLogStatus] = useState<
    "disconnected" | "connecting" | "connected" | "error"
  >("disconnected");
  const [logErrorState, setLogErrorState] = useState<
    { kind: "ws" } | { kind: "api"; error: unknown } | null
  >(null);
  const [logReconnectKey, setLogReconnectKey] = useState(0);

  const logPausedRef = useRef(logPaused);
  logPausedRef.current = logPaused;

  const generationRef = useRef(0);
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSnapshotRef = useRef<ConsoleLogEntry[] | null>(null);
  const pendingQueueRef = useRef<ConsoleLogEntry[]>([]);

  const clearPendingBatch = useCallback(() => {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    pendingSnapshotRef.current = null;
    pendingQueueRef.current = [];
  }, []);

  const commitEntries = useCallback(
    (next: ConsoleLogEntry[]) => {
      const bounded =
        next.length > MAX_LOG_LINES
          ? next.slice(next.length - MAX_LOG_LINES)
          : next;
      committedEntriesRef.current = bounded;
      if (historyRef) {
        historyRef.current =
          bounded.length > 0
            ? {
                instanceId: scopeRef.current.instanceId,
                level: scopeRef.current.level,
                entries: bounded,
              }
            : null;
      }
      setLogEntries(bounded);
    },
    [historyRef],
  );

  const flushBatch = useCallback(
    (expectedGeneration: number) => {
      flushTimerRef.current = null;
      if (expectedGeneration !== generationRef.current) {
        pendingSnapshotRef.current = null;
        pendingQueueRef.current = [];
        return;
      }
      const snapshot = pendingSnapshotRef.current;
      const queued = pendingQueueRef.current;
      pendingSnapshotRef.current = null;
      pendingQueueRef.current = [];

      if (snapshot === null && queued.length === 0) return;

      const base = snapshot !== null ? snapshot : committedEntriesRef.current;
      const combined = queued.length > 0 ? [...base, ...queued] : base;
      commitEntries(combined);
    },
    [commitEntries],
  );

  const scheduleFlush = useCallback(
    (expectedGeneration: number) => {
      if (flushTimerRef.current !== null) return;
      flushTimerRef.current = setTimeout(() => {
        flushBatch(expectedGeneration);
      }, LOG_BATCH_FLUSH_MS);
    },
    [flushBatch],
  );

  // 实时日志 WebSocket 生命周期（仅在本面板挂载期间存活，不依赖 i18n t 引用）
  useEffect(() => {
    const generation = ++generationRef.current;
    clearPendingBatch();
    const saved = historyRef?.current;
    if (
      saved &&
      saved.instanceId === instanceId &&
      saved.level === logLevel
    ) {
      committedEntriesRef.current = saved.entries;
      setLogEntries(saved.entries);
    } else {
      if (historyRef) {
        historyRef.current = null;
      }
      committedEntriesRef.current = [];
      setLogEntries([]);
    }
    setLogErrorState(null);

    if (!instanceId) {
      setLogStatus("disconnected");
      return;
    }

    let cancelled = false;
    let ws: WebSocket | null = null;
    setLogStatus("connecting");

    void issueConsoleLogTicket(instanceId)
      .then((res) => {
        if (cancelled || generation !== generationRef.current) return;
        const url = buildConsoleLogsWSURL(instanceId, logLevel);
        ws = new WebSocket(url, buildConsoleLogsWSProtocols(res.ticket));

        ws.onopen = () => {
          if (cancelled || generation !== generationRef.current) return;
          setLogStatus("connected");
          setLogErrorState(null);
        };

        ws.onmessage = (ev) => {
          if (
            cancelled ||
            generation !== generationRef.current ||
            logPausedRef.current
          ) {
            return;
          }
          try {
            const parsed = JSON.parse(String(ev.data)) as {
              type?: string;
              entries?: ConsoleLogEntry[];
              entry?: ConsoleLogEntry;
              payload?: string;
            } | null;
            if (!parsed || typeof parsed !== "object") return;

            if (parsed.type === "snapshot" && Array.isArray(parsed.entries)) {
              const valid = parsed.entries.filter(
                (item): item is ConsoleLogEntry =>
                  Boolean(item) && typeof item.payload === "string",
              );
              pendingSnapshotRef.current =
                valid.length > MAX_LOG_LINES
                  ? valid.slice(valid.length - MAX_LOG_LINES)
                  : valid;
              pendingQueueRef.current = [];
              scheduleFlush(generation);
            } else if (
              parsed.type === "log" &&
              parsed.entry &&
              typeof parsed.entry.payload === "string"
            ) {
              const queue = pendingQueueRef.current;
              queue.push(parsed.entry);
              if (queue.length > MAX_LOG_LINES) {
                pendingQueueRef.current = queue.slice(
                  queue.length - MAX_LOG_LINES,
                );
              }
              scheduleFlush(generation);
            }
          } catch {
            // 忽略非 JSON 帧
          }
        };

        ws.onerror = () => {
          if (cancelled || generation !== generationRef.current) return;
          setLogStatus("error");
          setLogErrorState({ kind: "ws" });
        };

        ws.onclose = (ev) => {
          if (ev.code === WS_CLOSE_UNAUTHORIZED) {
            window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
          }
          if (cancelled || generation !== generationRef.current) return;
          setLogStatus((prev) => (prev === "error" ? "error" : "disconnected"));
        };
      })
      .catch((err: unknown) => {
        if (cancelled || generation !== generationRef.current) return;
        setLogStatus("error");
        setLogErrorState({ kind: "api", error: err });
      });

    return () => {
      cancelled = true;
      generationRef.current += 1;
      clearPendingBatch();
      if (
        ws &&
        (ws.readyState === WebSocket.OPEN ||
          ws.readyState === WebSocket.CONNECTING)
      ) {
        ws.close();
      }
    };
  }, [
    instanceId,
    logLevel,
    logReconnectKey,
    historyRef,
    clearPendingBatch,
    scheduleFlush,
  ]);

  const handleTogglePause = useCallback(() => {
    const next = !logPausedRef.current;
    logPausedRef.current = next;
    if (next) {
      // 暂停不是清空：先取消节流定时器并立即刷出截至暂停前已接收的当前代快照与日志，
      // 再忽略暂停期间到达的新行。
      if (flushTimerRef.current !== null) {
        clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      flushBatch(generationRef.current);
    }
    setLogPaused(next);
  }, [flushBatch, setLogPaused]);

  const handleClear = useCallback(() => {
    clearPendingBatch();
    commitEntries([]);
  }, [clearPendingBatch, commitEntries]);

  const filteredLogs = useMemo(() => {
    const kw = logKeyword.trim().toLowerCase();
    if (!kw) return logEntries;
    return logEntries.filter(
      (l) =>
        l.payload.toLowerCase().includes(kw) ||
        l.type.toLowerCase().includes(kw),
    );
  }, [logEntries, logKeyword]);

  const logErrorText =
    logErrorState === null
      ? ""
      : logErrorState.kind === "ws"
        ? t("proxy.console.logs.wsError")
        : formatApiError(t, logErrorState.error);

  return (
    <Card>
      <CardHeader className="space-y-3 pb-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2">
            <CardTitle className="text-base">
              {t("proxy.console.logs.title")}
            </CardTitle>
            <Badge
              variant={
                logStatus === "connected"
                  ? "default"
                  : logStatus === "error"
                    ? "destructive"
                    : "secondary"
              }
              className="text-xs"
            >
              {t(`proxy.console.logs.status.${logStatus}`)}
            </Badge>
            <span className="text-xs text-muted-foreground tabular-nums">
              {filteredLogs.length}/{logEntries.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={logLevel}
              onValueChange={(v) => {
                setLogLevel(v as ConsoleLogLevel);
              }}
            >
              <SelectTrigger
                className="w-[120px] h-8 text-xs"
                aria-label={t("proxy.console.logs.levelLabel")}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="debug">debug</SelectItem>
                <SelectItem value="info">info</SelectItem>
                <SelectItem value="warning">warning</SelectItem>
                <SelectItem value="error">error</SelectItem>
                <SelectItem value="silent">silent</SelectItem>
              </SelectContent>
            </Select>

            <Button
              size="sm"
              variant="outline"
              className="h-8 text-xs gap-1"
              onClick={handleTogglePause}
            >
              {logPaused ? (
                <>
                  <Play className="w-3.5 h-3.5" />
                  {t("proxy.console.logs.resume")}
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5" />
                  {t("proxy.console.logs.pause")}
                </>
              )}
            </Button>

            <Button
              size="sm"
              variant="outline"
              className="h-8 text-xs gap-1"
              onClick={handleClear}
            >
              <Trash2 className="w-3.5 h-3.5" />
              {t("proxy.console.logs.clear")}
            </Button>

            {logStatus !== "connected" && (
              <Button
                size="sm"
                variant="outline"
                className="h-8 text-xs gap-1"
                onClick={() => setLogReconnectKey((k) => k + 1)}
              >
                <RefreshCw className="w-3.5 h-3.5" />
                {t("proxy.console.logs.reconnect")}
              </Button>
            )}
          </div>
        </div>

        <div className="relative">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={logKeyword}
            onChange={(e) => setLogKeyword(e.target.value)}
            placeholder={t("proxy.console.logs.keywordPlaceholder")}
            className="pl-9 h-8 text-xs"
          />
        </div>
      </CardHeader>

      <CardContent className="space-y-2">
        {logErrorText && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive space-y-1">
            <div>{logErrorText}</div>
            {logErrorState?.kind === "ws" &&
              typeof window !== "undefined" &&
              window.location.protocol === "https:" && (
                <div className="text-[11px] text-destructive/85">
                  {t("proxy.console.logs.wsHttpsProxyHint")}
                </div>
              )}
          </div>
        )}
        <div className="rounded-lg border bg-muted/30 p-3 font-mono text-xs h-[420px] overflow-y-auto space-y-1">
          {filteredLogs.length === 0 ? (
            <div className="h-full flex items-center justify-center text-muted-foreground">
              {t("proxy.console.logs.empty")}
            </div>
          ) : (
            filteredLogs.map((entry, idx) => (
              <div
                key={`${entry.seq}-${idx}`}
                className="flex gap-2 leading-relaxed break-all"
              >
                <span className="text-muted-foreground shrink-0 select-none">
                  {entry.time
                    ? formatTimestamp(entry.time, locale)
                    : `#${entry.seq}`}
                </span>
                <span
                  className={cn(
                    "uppercase font-semibold shrink-0 w-16",
                    logLevelClass(entry.type),
                  )}
                >
                  [{entry.type}]
                </span>
                <span className="text-foreground">{entry.payload}</span>
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}
