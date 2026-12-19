import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  ChevronLeft,
  ChevronRight,
  Loader2,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import {
  closeAllConsoleConnections,
  closeConsoleConnection,
  getConsoleConnections,
  type ConsoleConnectionItem,
} from "@/lib/api/proxy-console-api";
import { formatApiError } from "@/lib/format-api-error";
import { cn, formatBytes, formatTimestamp } from "@/lib/utils";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

type ConnectionSortKey = "default" | "traffic" | "download" | "upload" | "host";
const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;

export interface ConsoleConnectionsPrefs {
  hostFilter: string;
  ruleFilter: string;
  groupFilter: string;
  sort: ConnectionSortKey;
  autoRefresh: boolean;
  pageSize: number;
  currentPage: number;
}

const DEFAULT_CONSOLE_CONNECTIONS_PREFS: ConsoleConnectionsPrefs = {
  hostFilter: "",
  ruleFilter: "",
  groupFilter: "",
  sort: "default",
  autoRefresh: true,
  pageSize: 50,
  currentPage: 1,
};

function connectionHostLabel(conn: ConsoleConnectionItem): string {
  return (
    conn.metadata.host ||
    conn.metadata.sniff_host ||
    conn.metadata.destination_ip ||
    ""
  );
}

interface ProxyConsoleConnectionsPanelProps {
  instanceId: string;
  isAdmin: boolean;
  locale: string;
  prefs?: ConsoleConnectionsPrefs;
  onPrefsChange?: Dispatch<SetStateAction<ConsoleConnectionsPrefs>>;
}

export function ProxyConsoleConnectionsPanel({
  instanceId,
  isAdmin,
  locale,
  prefs: controlledPrefs,
  onPrefsChange: onControlledPrefsChange,
}: ProxyConsoleConnectionsPanelProps) {
  const { t } = useTranslation();
  const qc = useQueryClient();

  const [localPrefs, setLocalPrefs] = useState<ConsoleConnectionsPrefs>(
    DEFAULT_CONSOLE_CONNECTIONS_PREFS,
  );
  const prefs = controlledPrefs ?? localPrefs;
  const setPrefs = onControlledPrefsChange ?? setLocalPrefs;

  const {
    hostFilter: connHostFilter,
    ruleFilter: connRuleFilter,
    groupFilter: connGroupFilter,
    sort: connSort,
    autoRefresh: connAutoRefresh,
    pageSize,
    currentPage,
  } = prefs;

  const setConnHostFilter = useCallback(
    (value: string) => setPrefs((p) => ({ ...p, hostFilter: value })),
    [setPrefs],
  );
  const setConnRuleFilter = useCallback(
    (value: string) => setPrefs((p) => ({ ...p, ruleFilter: value })),
    [setPrefs],
  );
  const setConnGroupFilter = useCallback(
    (value: string) => setPrefs((p) => ({ ...p, groupFilter: value })),
    [setPrefs],
  );
  const setConnSort = useCallback(
    (value: ConnectionSortKey) => setPrefs((p) => ({ ...p, sort: value })),
    [setPrefs],
  );
  const setConnAutoRefresh = useCallback(
    (value: boolean) => setPrefs((p) => ({ ...p, autoRefresh: value })),
    [setPrefs],
  );
  const setPageSize = useCallback(
    (value: number) => setPrefs((p) => ({ ...p, pageSize: value })),
    [setPrefs],
  );
  const setCurrentPage = useCallback(
    (next: number | ((prev: number) => number)) =>
      setPrefs((p) => ({
        ...p,
        currentPage:
          typeof next === "function" ? next(p.currentPage) : next,
      })),
    [setPrefs],
  );

  const [closeAllOpen, setCloseAllOpen] = useState(false);

  // 切换实例时关闭弹窗；非受控模式下同步回到第 1 页（受控模式由父级在切换实例时重置页码，切 Tab 不重置）
  useEffect(() => {
    setCloseAllOpen(false);
    if (!onControlledPrefsChange) {
      setLocalPrefs((p) => ({ ...p, currentPage: 1 }));
    }
  }, [instanceId, onControlledPrefsChange]);

  const connectionsQuery = useQuery({
    queryKey: ["proxy", "console", "connections", instanceId],
    queryFn: () => getConsoleConnections(instanceId),
    enabled: Boolean(instanceId),
    refetchInterval: connAutoRefresh ? 5_000 : false,
  });

  const closeConnMut = useMutation({
    mutationFn: (connId: string) => closeConsoleConnection(instanceId, connId),
    onSuccess: () => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "connections", instanceId],
      });
      toast.success(t("proxy.console.connections.closedOne"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const closeAllConnsMut = useMutation({
    mutationFn: () => closeAllConsoleConnections(instanceId),
    onSuccess: (res) => {
      setCloseAllOpen(false);
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "connections", instanceId],
      });
      toast.success(
        t("proxy.console.connections.closedAll", { count: res.previous_count }),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const connections = useMemo(
    () => connectionsQuery.data?.connections ?? [],
    [connectionsQuery.data?.connections],
  );

  // 过滤与排序始终在全量连接集合上执行，再做前端分页渲染以控制 DOM 行数
  const filteredAndSortedConnections = useMemo(() => {
    const hq = connHostFilter.trim().toLowerCase();
    const rq = connRuleFilter.trim().toLowerCase();
    const gq = connGroupFilter.trim().toLowerCase();
    const filtered = connections.filter((c) => {
      if (hq) {
        const hostText = [
          c.metadata.host,
          c.metadata.sniff_host,
          c.metadata.destination_ip,
          c.metadata.source_ip,
          c.metadata.process,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hostText.includes(hq)) return false;
      }
      if (rq) {
        const ruleText = `${c.rule} ${c.rule_payload ?? ""}`.toLowerCase();
        if (!ruleText.includes(rq)) return false;
      }
      if (gq) {
        const chainText = (c.chains ?? []).join(" ").toLowerCase();
        if (!chainText.includes(gq)) return false;
      }
      return true;
    });

    if (connSort === "default") return filtered;

    return [...filtered].sort((a, b) => {
      switch (connSort) {
        case "traffic":
          return b.download + b.upload - (a.download + a.upload);
        case "download":
          return b.download - a.download;
        case "upload":
          return b.upload - a.upload;
        case "host":
          return connectionHostLabel(a).localeCompare(connectionHostLabel(b));
      }
    });
  }, [connections, connGroupFilter, connHostFilter, connRuleFilter, connSort]);

  const totalFiltered = filteredAndSortedConnections.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / pageSize));
  const safePage = Math.min(currentPage, totalPages);

  useEffect(() => {
    if (currentPage > totalPages) {
      setCurrentPage(totalPages);
    }
  }, [currentPage, totalPages, setCurrentPage]);

  const visibleConnections = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredAndSortedConnections.slice(start, start + pageSize);
  }, [filteredAndSortedConnections, safePage, pageSize]);

  const pageStart = totalFiltered === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const pageEnd = Math.min(totalFiltered, safePage * pageSize);

  return (
    <>
      <Card>
        <CardHeader className="space-y-3 pb-3">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <CardTitle className="text-base">
                {t("proxy.console.connections.title")} ({totalFiltered}/
                {connections.length})
              </CardTitle>
              <CardDescription className="flex flex-wrap gap-3 pt-1 text-xs">
                <span>
                  ↑ {formatBytes(connectionsQuery.data?.upload_total ?? 0)}
                </span>
                <span>
                  ↓ {formatBytes(connectionsQuery.data?.download_total ?? 0)}
                </span>
                {connectionsQuery.data?.captured_at && (
                  <span className="font-mono">
                    {formatTimestamp(
                      connectionsQuery.data.captured_at,
                      locale,
                    )}
                  </span>
                )}
              </CardDescription>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Switch
                  id="console-conn-autorefresh"
                  checked={connAutoRefresh}
                  onCheckedChange={setConnAutoRefresh}
                />
                <Label
                  htmlFor="console-conn-autorefresh"
                  className="text-xs cursor-pointer"
                >
                  {t("proxy.console.connections.autoRefresh")}
                </Label>
              </div>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void connectionsQuery.refetch()}
                disabled={connectionsQuery.isFetching}
                className="gap-1"
              >
                <RefreshCw
                  className={cn(
                    "w-3.5 h-3.5",
                    connectionsQuery.isFetching && "animate-spin",
                  )}
                />
                {t("common.refresh")}
              </Button>
              {isAdmin && (
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={
                    connections.length === 0 || closeAllConnsMut.isPending
                  }
                  onClick={() => setCloseAllOpen(true)}
                  className="gap-1"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {t("proxy.console.connections.closeAll")}
                </Button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
            <Input
              value={connHostFilter}
              onChange={(e) => {
                setConnHostFilter(e.target.value);
                setCurrentPage(1);
              }}
              placeholder={t("proxy.console.connections.filterHost")}
              className="h-8 text-xs"
            />
            <Input
              value={connRuleFilter}
              onChange={(e) => {
                setConnRuleFilter(e.target.value);
                setCurrentPage(1);
              }}
              placeholder={t("proxy.console.connections.filterRule")}
              className="h-8 text-xs"
            />
            <Input
              value={connGroupFilter}
              onChange={(e) => {
                setConnGroupFilter(e.target.value);
                setCurrentPage(1);
              }}
              placeholder={t("proxy.console.connections.filterGroup")}
              className="h-8 text-xs"
            />
            <Select
              value={connSort}
              onValueChange={(v) => {
                setConnSort(v as ConnectionSortKey);
                setCurrentPage(1);
              }}
            >
              <SelectTrigger
                className="h-8 text-xs"
                aria-label={t("proxy.console.connections.sortLabel")}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">
                  {t("proxy.console.connections.sortDefault")}
                </SelectItem>
                <SelectItem value="traffic">
                  {t("proxy.console.connections.sortTraffic")}
                </SelectItem>
                <SelectItem value="download">
                  {t("proxy.console.connections.sortDownload")}
                </SelectItem>
                <SelectItem value="upload">
                  {t("proxy.console.connections.sortUpload")}
                </SelectItem>
                <SelectItem value="host">
                  {t("proxy.console.connections.sortHost")}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {connectionsQuery.isLoading ? (
            <div className="py-10 flex items-center justify-center gap-2 text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span className="text-sm">{t("app.loading")}</span>
            </div>
          ) : connectionsQuery.error ? (
            <div className="py-8 text-center text-sm text-destructive">
              {formatApiError(t, connectionsQuery.error)}
            </div>
          ) : totalFiltered === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              {t("proxy.console.connections.empty")}
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>
                        {t("proxy.console.connections.colHost")}
                      </TableHead>
                      <TableHead>
                        {t("proxy.console.connections.colRule")}
                      </TableHead>
                      <TableHead>
                        {t("proxy.console.connections.colChains")}
                      </TableHead>
                      <TableHead>
                        {t("proxy.console.connections.colTraffic")}
                      </TableHead>
                      {isAdmin && (
                        <TableHead className="text-right">
                          {t("common.actions")}
                        </TableHead>
                      )}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleConnections.map((conn) => {
                      const hostDisplay = connectionHostLabel(conn) || "—";
                      return (
                        <TableRow key={conn.id}>
                          <TableCell className="max-w-[260px]">
                            <div className="font-mono text-xs font-medium truncate">
                              {hostDisplay}
                              {conn.metadata.destination_port
                                ? `:${conn.metadata.destination_port}`
                                : ""}
                            </div>
                            <div className="text-[11px] text-muted-foreground font-mono truncate">
                              {conn.metadata.network?.toUpperCase()}{" "}
                              {conn.metadata.source_ip}
                              {conn.metadata.source_port
                                ? `:${conn.metadata.source_port}`
                                : ""}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs max-w-[200px]">
                            <div className="font-medium truncate">
                              {conn.rule || "—"}
                            </div>
                            {conn.rule_payload && (
                              <div className="text-[11px] text-muted-foreground font-mono truncate">
                                {conn.rule_payload}
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {(conn.chains ?? []).map((ch, idx) => (
                                <Badge
                                  key={`${conn.id}-${idx}`}
                                  variant="secondary"
                                  className="text-[10px]"
                                >
                                  {ch}
                                </Badge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs font-mono whitespace-nowrap tabular-nums">
                            <div>↑ {formatBytes(conn.upload)}</div>
                            <div className="text-muted-foreground">
                              ↓ {formatBytes(conn.download)}
                            </div>
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 px-2 text-xs text-destructive hover:text-destructive gap-1"
                                disabled={closeConnMut.isPending}
                                onClick={() => closeConnMut.mutate(conn.id)}
                              >
                                <X className="w-3.5 h-3.5" />
                                {t("proxy.console.connections.closeOne")}
                              </Button>
                            </TableCell>
                          )}
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* 前端分页栏 */}
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pt-2 border-t border-border/50 text-xs text-muted-foreground">
                <span className="tabular-nums">
                  {t("proxy.console.connections.pageSummary", {
                    start: pageStart,
                    end: pageEnd,
                    total: totalFiltered,
                    page: safePage,
                    totalPages,
                  })}
                </span>
                <div className="flex items-center gap-2">
                  <Select
                    value={String(pageSize)}
                    onValueChange={(v) => {
                      setPageSize(Number(v));
                      setCurrentPage(1);
                    }}
                  >
                    <SelectTrigger
                      className="h-7 w-[112px] text-xs"
                      aria-label={t("proxy.console.connections.pageSizeLabel")}
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PAGE_SIZE_OPTIONS.map((size) => (
                        <SelectItem key={size} value={String(size)}>
                          {t("proxy.console.connections.pageSizeOption", {
                            count: size,
                          })}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs gap-1"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    {t("proxy.console.connections.prevPage")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs gap-1"
                    disabled={safePage >= totalPages}
                    onClick={() =>
                      setCurrentPage((p) => Math.min(totalPages, p + 1))
                    }
                  >
                    {t("proxy.console.connections.nextPage")}
                    <ChevronRight className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* 关闭全部连接二次确认弹窗 */}
      <AlertDialog open={closeAllOpen} onOpenChange={setCloseAllOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.console.connections.closeAllTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.console.connections.closeAllDesc", {
                count: connections.length,
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                closeAllConnsMut.mutate();
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {closeAllConnsMut.isPending ? (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              ) : null}
              {t("proxy.console.connections.closeAllConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
