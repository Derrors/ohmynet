import * as React from "react";
import { useTranslation } from "react-i18next";
import {
  Pause,
  Play,
  Trash2,
} from "lucide-react";
import {
  tunnelApi,
  type FRPServerDTO,
} from "@/lib/tunnel-api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

// ==================== Live SSE Logs Dialog ====================

export interface ServerLogsDialogProps {
  server: FRPServerDTO | null;
  onClose: () => void;
}

const LOG_SSE_INITIAL_BACKOFF_MS = 1000;
const LOG_SSE_MAX_BACKOFF_MS = 30_000;
const LOG_SSE_MAX_RETRIES = 10;
const LOG_MAX_LINES = 500;

/**
 * 将重连后服务端回放的尾部日志与界面已有日志做最长后缀-前缀重叠去重，
 * 避免重复追加回放行，同时保留断线期间新增的日志行。
 */
export function mergeReplayLines(
  prev: string[],
  replay: string[],
  maxLines = LOG_MAX_LINES,
): string[] {
  if (replay.length === 0) return prev;
  const maxOverlap = Math.min(prev.length, replay.length);
  let overlap = 0;
  for (let k = maxOverlap; k >= 1; k--) {
    let match = true;
    const prevStart = prev.length - k;
    for (let i = 0; i < k; i++) {
      if (prev[prevStart + i] !== replay[i]) {
        match = false;
        break;
      }
    }
    if (match) {
      overlap = k;
      break;
    }
  }
  const merged =
    overlap === replay.length ? prev : [...prev, ...replay.slice(overlap)];
  return merged.length > maxLines
    ? merged.slice(merged.length - maxLines)
    : merged;
}

export function ServerLogsDialog({ server, onClose }: ServerLogsDialogProps) {
  const { t } = useTranslation();
  const [lines, setLines] = React.useState<string[]>([]);
  const [paused, setPaused] = React.useState(false);
  const [level, setLevel] = React.useState("info");
  const [connected, setConnected] = React.useState(false);
  const pausedRef = React.useRef(paused);
  pausedRef.current = paused;

  React.useEffect(() => {
    if (!server) {
      setLines([]);
      setConnected(false);
      return;
    }
    let closed = false;
    let es: EventSource | null = null;
    let replayEndHandler: (() => void) | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let retryAttempt = 0;
    let tailLoaded = false;

    const closeEventSource = () => {
      if (!es) return;
      if (replayEndHandler) {
        es.removeEventListener("replay-end", replayEndHandler);
        replayEndHandler = null;
      }
      es.onopen = null;
      es.onmessage = null;
      es.onerror = null;
      es.close();
      es = null;
    };

    const scheduleReconnect = () => {
      if (closed || retryAttempt >= LOG_SSE_MAX_RETRIES) return;
      const delay = Math.min(
        LOG_SSE_INITIAL_BACKOFF_MS * Math.pow(2, retryAttempt),
        LOG_SSE_MAX_BACKOFF_MS,
      );
      retryAttempt += 1;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
      }
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (closed) return;
      try {
        if (!tailLoaded) {
          const tail = await tunnelApi.tailLogs(server.id, level, 200);
          if (closed) return;
          setLines(tail.lines ?? []);
          tailLoaded = true;
        }
        // 每次建连都申请全新一次性 ticket，避免浏览器原生重连复用过期票据
        const ticket = await tunnelApi.issueLogTicket();
        if (closed) return;
        const url = `/api/tunnel/servers/${encodeURIComponent(server.id)}/logs/stream?ticket=${encodeURIComponent(ticket.ticket)}&level=${encodeURIComponent(level)}`;
        const source = new EventSource(url);
        es = source;
        let inReplay = true;
        let replayBuf: string[] = [];

        const handleReplayEnd = () => {
          if (closed || es !== source) return;
          inReplay = false;
          const batch = replayBuf;
          replayBuf = [];
          if (pausedRef.current || batch.length === 0) return;
          setLines((prev) => mergeReplayLines(prev, batch, LOG_MAX_LINES));
        };
        replayEndHandler = handleReplayEnd;
        source.addEventListener("replay-end", handleReplayEnd);

        source.onopen = () => {
          if (closed || es !== source) return;
          retryAttempt = 0;
          setConnected(true);
        };
        source.onmessage = (ev) => {
          if (closed || es !== source || pausedRef.current) return;
          const line = String(ev.data);
          if (inReplay) {
            replayBuf.push(line);
            return;
          }
          setLines((prev) => {
            const next = [...prev, line];
            return next.length > LOG_MAX_LINES
              ? next.slice(next.length - LOG_MAX_LINES)
              : next;
          });
        };
        source.onerror = () => {
          if (es === source) {
            closeEventSource();
          } else {
            source.close();
          }
          if (!closed) {
            setConnected(false);
            scheduleReconnect();
          }
        };
      } catch {
        if (!closed) {
          setConnected(false);
          scheduleReconnect();
        }
      }
    };

    void connect();
    return () => {
      closed = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      closeEventSource();
    };
  }, [server, level]);

  return (
    <Dialog open={Boolean(server)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-3xl max-h-[90vh] flex flex-col">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {t("tunnel.logsTitle", { name: server?.name ?? "" })}
            <Badge variant={connected ? "default" : "secondary"} className="text-[10px]">
              {connected ? t("tunnel.logsLive") : t("tunnel.logsDisconnected")}
            </Badge>
          </DialogTitle>
          <DialogDescription>{t("tunnel.logsDesc")}</DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Select value={level} onValueChange={setLevel}>
              <SelectTrigger className="w-28 h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="debug">debug</SelectItem>
                <SelectItem value="info">info</SelectItem>
                <SelectItem value="warn">warn</SelectItem>
                <SelectItem value="error">error</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPaused((p) => !p)}
              className="gap-1.5"
            >
              {paused ? (
                <>
                  <Play className="w-3.5 h-3.5" />
                  {t("tunnel.logsResume")}
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5" />
                  {t("tunnel.logsPause")}
                </>
              )}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setLines([])}
              className="gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              {t("tunnel.logsClear")}
            </Button>
          </div>
        </div>

        <pre className="flex-1 min-h-[280px] max-h-[55vh] overflow-auto rounded-lg border border-border bg-zinc-950 text-zinc-100 p-3 text-xs font-mono whitespace-pre-wrap break-all">
          {lines.length > 0 ? lines.join("\n") : t("tunnel.logsEmpty")}
        </pre>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
