import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  Activity,
  AlertTriangle,
  Check,
  Gauge,
  HeartPulse,
  Info,
  Layers,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  Rss,
  Save,
  Search,
  Terminal,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import {
  buildConsoleLogsWSProtocols,
  buildConsoleLogsWSURL,
  closeAllConsoleConnections,
  closeConsoleConnection,
  delayConsoleGroup,
  delayConsoleProxy,
  getConsoleConnections,
  getConsoleProxies,
  healthCheckConsoleProvider,
  issueConsoleLogTicket,
  listConsoleProviders,
  refreshConsoleProvider,
  selectConsoleProxy,
  updateProxyInstanceSettings,
  type ConsoleLogEntry,
  type ConsoleLogLevel,
  type ConsoleProxyItem,
} from "@/lib/proxy-api";
import { cn, formatBytes, formatTimestamp } from "@/lib/utils";
import { useProxyContext } from "./proxy-context";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type ConsoleTab = "groups" | "providers" | "connections" | "logs";

const BUILTIN_POLICIES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "PASS",
  "COMPATIBLE",
  "GLOBAL",
]);

const MAX_LOG_LINES = 1000;

function isSelectorType(type: string): boolean {
  return type.trim().toLowerCase() === "selector";
}

function delayBadgeClass(delay: number | undefined): string {
  if (delay === undefined || delay <= 0) {
    return "border-border text-muted-foreground";
  }
  if (delay < 150) {
    return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
  }
  if (delay < 400) {
    return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  return "border-destructive/40 bg-destructive/10 text-destructive";
}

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

export function ProxyConsolePage() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const { instanceId, selectedInstance, status, refetchStatus, isAdmin } =
    useProxyContext();

  const [activeTab, setActiveTab] = useState<ConsoleTab>("groups");
  const [groupSearch, setGroupSearch] = useState("");
  const [speedtestTimeout, setSpeedtestTimeout] = useState("5000");
  const [speedtestUrlDraft, setSpeedtestUrlDraft] = useState<string | null>(
    null,
  );
  const [localDelays, setLocalDelays] = useState<Record<string, number>>({});
  const [testingNode, setTestingNode] = useState<string | null>(null);
  const [testingGroup, setTestingGroup] = useState<string | null>(null);

  // Connections state
  const [connHostFilter, setConnHostFilter] = useState("");
  const [connRuleFilter, setConnRuleFilter] = useState("");
  const [connGroupFilter, setConnGroupFilter] = useState("");
  const [connAutoRefresh, setConnAutoRefresh] = useState(true);
  const [closeAllOpen, setCloseAllOpen] = useState(false);

  // Logs state
  const [logLevel, setLogLevel] = useState<ConsoleLogLevel>("info");
  const [logPaused, setLogPaused] = useState(false);
  const [logKeyword, setLogKeyword] = useState("");
  const [logEntries, setLogEntries] = useState<ConsoleLogEntry[]>([]);
  const [logStatus, setLogStatus] = useState<
    "disconnected" | "connecting" | "connected" | "error"
  >("disconnected");
  const [logError, setLogError] = useState("");
  const [logReconnectKey, setLogReconnectKey] = useState(0);
  const logPausedRef = useRef(logPaused);
  logPausedRef.current = logPaused;

  // Reset instance-scoped UI state when switching instance
  useEffect(() => {
    setLocalDelays({});
    setSpeedtestUrlDraft(null);
    setLogEntries([]);
    setLogError("");
  }, [instanceId]);

  const proxiesQuery = useQuery({
    queryKey: ["proxy", "console", "proxies", instanceId],
    queryFn: () => getConsoleProxies(instanceId),
    enabled: Boolean(instanceId),
  });

  const providersQuery = useQuery({
    queryKey: ["proxy", "console", "providers", instanceId],
    queryFn: () => listConsoleProviders(instanceId),
    enabled: Boolean(instanceId) && activeTab === "providers",
  });

  const connectionsQuery = useQuery({
    queryKey: ["proxy", "console", "connections", instanceId],
    queryFn: () => getConsoleConnections(instanceId),
    enabled: Boolean(instanceId) && activeTab === "connections",
    refetchInterval:
      activeTab === "connections" && connAutoRefresh ? 5_000 : false,
  });

  // Live logs WebSocket lifecycle (only while Logs tab is active)
  useEffect(() => {
    if (!instanceId || activeTab !== "logs") {
      setLogStatus("disconnected");
      return;
    }
    let cancelled = false;
    let ws: WebSocket | null = null;
    setLogStatus("connecting");
    setLogError("");

    void issueConsoleLogTicket(instanceId)
      .then((res) => {
        if (cancelled) return;
        const url = buildConsoleLogsWSURL(instanceId, logLevel);
        ws = new WebSocket(url, buildConsoleLogsWSProtocols(res.ticket));
        ws.onopen = () => {
          if (!cancelled) {
            setLogStatus("connected");
            setLogError("");
          }
        };
        ws.onmessage = (ev) => {
          if (cancelled || logPausedRef.current) return;
          try {
            const parsed = JSON.parse(String(ev.data)) as
              | { type?: string; entries?: ConsoleLogEntry[]; entry?: ConsoleLogEntry; payload?: string }
              | null;
            if (!parsed || typeof parsed !== "object") return;
            if (parsed.type === "snapshot" && Array.isArray(parsed.entries)) {
              const valid = parsed.entries.filter(
                (item): item is ConsoleLogEntry =>
                  Boolean(item) && typeof item.payload === "string",
              );
              setLogEntries(
                valid.length > MAX_LOG_LINES
                  ? valid.slice(valid.length - MAX_LOG_LINES)
                  : valid,
              );
            } else if (
              parsed.type === "log" &&
              parsed.entry &&
              typeof parsed.entry.payload === "string"
            ) {
              const entry = parsed.entry;
              setLogEntries((prev) => {
                const next = [...prev, entry];
                return next.length > MAX_LOG_LINES
                  ? next.slice(next.length - MAX_LOG_LINES)
                  : next;
              });
            }
          } catch {
            // ignore non-JSON frames
          }
        };
        ws.onerror = () => {
          if (!cancelled) {
            setLogStatus("error");
            setLogError(t("proxy.console.logs.wsError"));
          }
        };
        ws.onclose = (ev) => {
          if (ev.code === 4003) {
            window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
          }
          if (!cancelled) {
            setLogStatus((prev) => (prev === "error" ? "error" : "disconnected"));
          }
        };
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLogStatus("error");
          setLogError(err instanceof Error ? err.message : String(err));
        }
      });

    return () => {
      cancelled = true;
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
    };
  }, [activeTab, instanceId, logLevel, logReconnectKey, t]);

  const parsedTimeout = useMemo(() => {
    const n = Number(speedtestTimeout);
    if (!Number.isFinite(n) || n < 1000 || n > 10000) return 5000;
    return Math.round(n);
  }, [speedtestTimeout]);

  const effectiveSpeedtestUrl =
    proxiesQuery.data?.effective_speedtest_url ||
    status?.effective_speedtest_url ||
    "";
  const currentSpeedtestUrlInput =
    speedtestUrlDraft !== null ? speedtestUrlDraft : (status?.speedtest_url ?? "");

  const saveSpeedtestUrlMut = useMutation({
    mutationFn: (url: string) =>
      updateProxyInstanceSettings(instanceId, { speedtest_url: url.trim() }),
    onSuccess: () => {
      setSpeedtestUrlDraft(null);
      refetchStatus();
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(t("proxy.console.speedtestUrlSaved"));
    },
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const selectProxyMut = useMutation({
    mutationFn: ({ group, member }: { group: string; member: string }) =>
      selectConsoleProxy(instanceId, group, member),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.groups.switchSuccess", {
          group: res.group,
          now: res.now,
        }),
      );
    },
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const handleTestProxy = useCallback(
    async (name: string) => {
      setTestingNode(name);
      try {
        const res = await delayConsoleProxy(instanceId, name, {
          timeout: parsedTimeout,
        });
        setLocalDelays((prev) => ({ ...prev, [name]: res.delay }));
        toast.success(
          t("proxy.console.groups.nodeDelayResult", {
            name: res.name,
            delay: res.delay,
          }),
        );
      } catch (err: unknown) {
        setLocalDelays((prev) => ({ ...prev, [name]: 0 }));
        toast.error(err instanceof Error ? err.message : String(err));
      } finally {
        setTestingNode((prev) => (prev === name ? null : prev));
      }
    },
    [instanceId, parsedTimeout, t],
  );

  const handleTestGroup = useCallback(
    async (groupName: string) => {
      setTestingGroup(groupName);
      try {
        const res = await delayConsoleGroup(instanceId, groupName, {
          timeout: parsedTimeout,
        });
        setLocalDelays((prev) => ({ ...prev, ...(res.delays ?? {}) }));
        void qc.invalidateQueries({
          queryKey: ["proxy", "console", "proxies", instanceId],
        });
        toast.success(
          t("proxy.console.groups.groupDelayResult", {
            group: res.group,
            count: Object.keys(res.delays ?? {}).length,
          }),
        );
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : String(err));
      } finally {
        setTestingGroup((prev) => (prev === groupName ? null : prev));
      }
    },
    [instanceId, parsedTimeout, qc, t],
  );

  const refreshProviderMut = useMutation({
    mutationFn: (name: string) => refreshConsoleProvider(instanceId, name),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "providers", instanceId],
      });
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.providers.refreshSuccess", {
          name: res.name,
          oldCount: res.old_count,
          newCount: res.new_count,
        }),
      );
    },
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const healthCheckProviderMut = useMutation({
    mutationFn: (name: string) => healthCheckConsoleProvider(instanceId, name),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "providers", instanceId],
      });
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.providers.healthCheckSuccess", { name: res.name }),
      );
    },
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const closeConnMut = useMutation({
    mutationFn: (connId: string) => closeConsoleConnection(instanceId, connId),
    onSuccess: () => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "connections", instanceId],
      });
      toast.success(t("proxy.console.connections.closedOne"));
    },
    onError: (err: Error) => {
      toast.error(err.message);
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
    onError: (err: Error) => {
      toast.error(err.message);
    },
  });

  const proxyMap = useMemo(
    () => proxiesQuery.data?.proxies ?? {},
    [proxiesQuery.data?.proxies],
  );

  const filteredGroups = useMemo(() => {
    const groups = proxiesQuery.data?.groups ?? [];
    const q = groupSearch.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) =>
        g.name.toLowerCase().includes(q) ||
        (g.now ?? "").toLowerCase().includes(q) ||
        (g.all ?? []).some((m) => m.toLowerCase().includes(q)),
    );
  }, [groupSearch, proxiesQuery.data?.groups]);

  const connections = useMemo(
    () => connectionsQuery.data?.connections ?? [],
    [connectionsQuery.data?.connections],
  );

  const filteredConnections = useMemo(() => {
    const hq = connHostFilter.trim().toLowerCase();
    const rq = connRuleFilter.trim().toLowerCase();
    const gq = connGroupFilter.trim().toLowerCase();
    return connections.filter((c) => {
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
  }, [connections, connGroupFilter, connHostFilter, connRuleFilter]);

  const filteredLogs = useMemo(() => {
    const kw = logKeyword.trim().toLowerCase();
    if (!kw) return logEntries;
    return logEntries.filter(
      (l) =>
        l.payload.toLowerCase().includes(kw) ||
        l.type.toLowerCase().includes(kw),
    );
  }, [logEntries, logKeyword]);

  const getMemberDelay = (name: string): number | undefined => {
    if (name in localDelays) return localDelays[name];
    const item: ConsoleProxyItem | undefined = proxyMap[name];
    return item ? item.delay : undefined;
  };

  return (
    <div className="space-y-4">
      {selectedInstance?.controller_url_needs_resave && (
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between rounded-xl border border-destructive/50 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{t("settings.mihomo.controllerUrlNeedsResaveBanner")}</span>
          </div>
          <Button asChild size="sm" variant="outline" className="shrink-0">
            <Link to="/settings/mihomo">{t("proxy.goMihomoSettings")}</Link>
          </Button>
        </div>
      )}

      {/* 运行时说明与测速参数栏 */}
      <Card>
        <CardContent className="py-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <div className="flex items-center gap-2">
              <Info className="w-4 h-4 text-primary shrink-0" />
              <span>{t("proxy.console.runtimeNotice")}</span>
            </div>
            {!isAdmin && (
              <Badge variant="secondary">{t("proxy.console.readOnlyBadge")}</Badge>
            )}
          </div>

          <div className="flex flex-col gap-2.5 lg:flex-row lg:items-end lg:justify-between border-t border-border/50 pt-3">
            <div className="flex flex-col sm:flex-row gap-2.5 flex-1">
              <div className="flex-1 min-w-[220px] space-y-1">
                <Label htmlFor="console-speedtest-url" className="text-xs">
                  {t("proxy.console.speedtestUrlLabel")}
                </Label>
                <div className="flex gap-1.5">
                  <Input
                    id="console-speedtest-url"
                    value={currentSpeedtestUrlInput}
                    onChange={(e) => setSpeedtestUrlDraft(e.target.value)}
                    placeholder={
                      effectiveSpeedtestUrl ||
                      t("proxy.console.speedtestUrlPlaceholder")
                    }
                    disabled={!isAdmin}
                    className="h-8 text-xs font-mono"
                  />
                  {isAdmin && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 px-2.5 text-xs shrink-0 gap-1"
                      disabled={
                        speedtestUrlDraft === null ||
                        saveSpeedtestUrlMut.isPending
                      }
                      onClick={() =>
                        saveSpeedtestUrlMut.mutate(currentSpeedtestUrlInput)
                      }
                    >
                      {saveSpeedtestUrlMut.isPending ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Save className="w-3.5 h-3.5" />
                      )}
                      {t("common.save")}
                    </Button>
                  )}
                </div>
              </div>

              <div className="w-full sm:w-36 space-y-1">
                <Label htmlFor="console-speedtest-timeout" className="text-xs">
                  {t("proxy.console.speedtestTimeoutLabel")}
                </Label>
                <Input
                  id="console-speedtest-timeout"
                  type="number"
                  min={1000}
                  max={10000}
                  step={500}
                  value={speedtestTimeout}
                  onChange={(e) => setSpeedtestTimeout(e.target.value)}
                  className="h-8 text-xs tabular-nums"
                />
              </div>
            </div>

            {effectiveSpeedtestUrl && (
              <div className="text-[11px] text-muted-foreground font-mono truncate max-w-full lg:max-w-xs">
                {t("proxy.console.effectiveSpeedtestUrl")}: {effectiveSpeedtestUrl}
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <Tabs
        value={activeTab}
        onValueChange={(v) => setActiveTab(v as ConsoleTab)}
        className="space-y-4"
      >
        <TabsList className="grid w-full grid-cols-4 sm:w-auto sm:inline-flex">
          <TabsTrigger value="groups" className="gap-1.5">
            <Layers className="w-4 h-4" />
            <span>{t("proxy.console.tabs.groups")}</span>
          </TabsTrigger>
          <TabsTrigger value="providers" className="gap-1.5">
            <Rss className="w-4 h-4" />
            <span>{t("proxy.console.tabs.providers")}</span>
          </TabsTrigger>
          <TabsTrigger value="connections" className="gap-1.5">
            <Activity className="w-4 h-4" />
            <span>{t("proxy.console.tabs.connections")}</span>
          </TabsTrigger>
          <TabsTrigger value="logs" className="gap-1.5">
            <Terminal className="w-4 h-4" />
            <span>{t("proxy.console.tabs.logs")}</span>
          </TabsTrigger>
        </TabsList>

        {/* 1. 策略组与节点 */}
        <TabsContent value="groups" className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="relative w-full sm:w-80">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={groupSearch}
                onChange={(e) => setGroupSearch(e.target.value)}
                placeholder={t("proxy.console.groups.searchPlaceholder")}
                className="pl-9 h-9"
              />
            </div>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void proxiesQuery.refetch()}
              disabled={proxiesQuery.isFetching}
              className="gap-1.5"
            >
              <RefreshCw
                className={cn(
                  "w-4 h-4",
                  proxiesQuery.isFetching && "animate-spin",
                )}
              />
              {t("common.refresh")}
            </Button>
          </div>

          {proxiesQuery.isLoading ? (
            <Card>
              <CardContent className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" />
                <span className="text-sm">{t("app.loading")}</span>
              </CardContent>
            </Card>
          ) : proxiesQuery.error ? (
            <Card>
              <CardContent className="py-8 text-center text-sm text-destructive">
                {proxiesQuery.error instanceof Error
                  ? proxiesQuery.error.message
                  : String(proxiesQuery.error)}
              </CardContent>
            </Card>
          ) : filteredGroups.length === 0 ? (
            <Card>
              <CardContent className="py-12 text-center text-sm text-muted-foreground">
                {t("proxy.console.groups.empty")}
              </CardContent>
            </Card>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {filteredGroups.map((group) => {
                const selectable = isAdmin && isSelectorType(group.type);
                const members = group.all ?? [];
                const isGroupTesting = testingGroup === group.name;
                return (
                  <Card key={group.name}>
                    <CardHeader className="pb-3">
                      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 min-w-0">
                          <CardTitle className="text-base truncate">
                            {group.name}
                          </CardTitle>
                          <Badge variant="outline" className="text-xs">
                            {group.type}
                          </Badge>
                          {group.now && (
                            <Badge variant="default" className="text-xs gap-1">
                              <Check className="w-3 h-3" />
                              {group.now}
                            </Badge>
                          )}
                          <span className="text-xs text-muted-foreground tabular-nums">
                            {t("proxy.console.groups.memberCount", {
                              count: members.length,
                            })}
                          </span>
                        </div>
                        {isAdmin && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={isGroupTesting}
                            onClick={() => void handleTestGroup(group.name)}
                            className="gap-1.5 shrink-0"
                          >
                            {isGroupTesting ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <Gauge className="w-3.5 h-3.5" />
                            )}
                            {t("proxy.console.groups.testGroup")}
                          </Button>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent>
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                        {members.map((memberName) => {
                          const info = proxyMap[memberName];
                          const isCurrent = group.now === memberName;
                          const delay = getMemberDelay(memberName);
                          const alive = info ? info.alive : true;
                          const isBuiltin = BUILTIN_POLICIES.has(memberName);
                          const isNodeTesting = testingNode === memberName;

                          return (
                            <div
                              key={`${group.name}:${memberName}`}
                              className={cn(
                                "flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors",
                                isCurrent
                                  ? "border-primary bg-primary/5"
                                  : "border-border/70 bg-card hover:bg-muted/40",
                              )}
                            >
                              <button
                                type="button"
                                disabled={!selectable || selectProxyMut.isPending}
                                onClick={() => {
                                  if (selectable && !isCurrent) {
                                    selectProxyMut.mutate({
                                      group: group.name,
                                      member: memberName,
                                    });
                                  }
                                }}
                                className={cn(
                                  "flex items-center gap-2 min-w-0 flex-1 text-left",
                                  selectable && !isCurrent
                                    ? "cursor-pointer"
                                    : "cursor-default",
                                )}
                                aria-label={t("proxy.console.groups.selectAria", {
                                  group: group.name,
                                  member: memberName,
                                })}
                              >
                                <span
                                  className={cn(
                                    "w-2 h-2 rounded-full shrink-0",
                                    alive ? "bg-emerald-500" : "bg-muted-foreground/40",
                                  )}
                                  title={
                                    alive
                                      ? t("proxy.console.groups.alive")
                                      : t("proxy.console.groups.dead")
                                  }
                                />
                                <span className="truncate font-medium">
                                  {memberName}
                                </span>
                                {info?.type && (
                                  <span className="text-[10px] text-muted-foreground shrink-0 hidden sm:inline">
                                    {info.type}
                                  </span>
                                )}
                              </button>

                              <div className="flex items-center gap-1.5 shrink-0">
                                <Badge
                                  variant="outline"
                                  className={cn(
                                    "text-[10px] px-1.5 py-0 h-5 tabular-nums",
                                    delayBadgeClass(delay),
                                  )}
                                >
                                  {delay && delay > 0 ? `${delay} ms` : "--"}
                                </Badge>
                                {isAdmin && !isBuiltin && (
                                  <Button
                                    type="button"
                                    size="icon"
                                    variant="ghost"
                                    className="h-6 w-6"
                                    disabled={isNodeTesting}
                                    title={t("proxy.console.groups.testNode")}
                                    aria-label={t(
                                      "proxy.console.groups.testNodeAria",
                                      { name: memberName },
                                    )}
                                    onClick={() =>
                                      void handleTestProxy(memberName)
                                    }
                                  >
                                    {isNodeTesting ? (
                                      <Loader2 className="w-3 h-3 animate-spin" />
                                    ) : (
                                      <Zap className="w-3 h-3" />
                                    )}
                                  </Button>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          )}
        </TabsContent>

        {/* 2. Proxy Providers */}
        <TabsContent value="providers" className="space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-2 pb-3">
              <div>
                <CardTitle className="text-base">
                  {t("proxy.console.providers.title")}
                </CardTitle>
                <CardDescription>
                  {t("proxy.console.providers.desc")}
                </CardDescription>
              </div>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void providersQuery.refetch()}
                disabled={providersQuery.isFetching}
                className="gap-1.5"
              >
                <RefreshCw
                  className={cn(
                    "w-4 h-4",
                    providersQuery.isFetching && "animate-spin",
                  )}
                />
                {t("common.refresh")}
              </Button>
            </CardHeader>
            <CardContent>
              {providersQuery.isLoading ? (
                <div className="py-10 flex items-center justify-center gap-2 text-muted-foreground">
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span className="text-sm">{t("app.loading")}</span>
                </div>
              ) : providersQuery.error ? (
                <div className="py-8 text-center text-sm text-destructive">
                  {providersQuery.error instanceof Error
                    ? providersQuery.error.message
                    : String(providersQuery.error)}
                </div>
              ) : (providersQuery.data ?? []).length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">
                  {t("proxy.console.providers.empty")}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("proxy.console.providers.name")}</TableHead>
                        <TableHead>{t("proxy.console.providers.type")}</TableHead>
                        <TableHead>
                          {t("proxy.console.providers.nodeCount")}
                        </TableHead>
                        <TableHead>
                          {t("proxy.console.providers.updatedAt")}
                        </TableHead>
                        {isAdmin && (
                          <TableHead className="text-right">
                            {t("common.actions")}
                          </TableHead>
                        )}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {(providersQuery.data ?? []).map((prov) => (
                        <TableRow key={prov.name}>
                          <TableCell className="font-medium">
                            {prov.name}
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="text-xs">
                              {prov.vehicle_type || "—"}
                            </Badge>
                          </TableCell>
                          <TableCell className="tabular-nums">
                            {prov.count}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground font-mono">
                            {prov.updated_at
                              ? formatTimestamp(prov.updated_at, locale)
                              : "—"}
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  size="sm"
                                  variant="outline"
                                  className="h-7 px-2.5 text-xs gap-1"
                                  disabled={refreshProviderMut.isPending}
                                  onClick={() =>
                                    refreshProviderMut.mutate(prov.name)
                                  }
                                >
                                  <RefreshCw className="w-3 h-3" />
                                  {t("proxy.console.providers.refresh")}
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  className="h-7 px-2.5 text-xs gap-1"
                                  disabled={healthCheckProviderMut.isPending}
                                  onClick={() =>
                                    healthCheckProviderMut.mutate(prov.name)
                                  }
                                >
                                  <HeartPulse className="w-3 h-3" />
                                  {t("proxy.console.providers.healthCheck")}
                                </Button>
                              </div>
                            </TableCell>
                          )}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 3. 活动连接 */}
        <TabsContent value="connections" className="space-y-4">
          <Card>
            <CardHeader className="space-y-3 pb-3">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <CardTitle className="text-base">
                    {t("proxy.console.connections.title")} (
                    {filteredConnections.length}/{connections.length})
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

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <Input
                  value={connHostFilter}
                  onChange={(e) => setConnHostFilter(e.target.value)}
                  placeholder={t("proxy.console.connections.filterHost")}
                  className="h-8 text-xs"
                />
                <Input
                  value={connRuleFilter}
                  onChange={(e) => setConnRuleFilter(e.target.value)}
                  placeholder={t("proxy.console.connections.filterRule")}
                  className="h-8 text-xs"
                />
                <Input
                  value={connGroupFilter}
                  onChange={(e) => setConnGroupFilter(e.target.value)}
                  placeholder={t("proxy.console.connections.filterGroup")}
                  className="h-8 text-xs"
                />
              </div>
            </CardHeader>

            <CardContent>
              {connectionsQuery.isLoading ? (
                <div className="py-10 flex items-center justify-center gap-2 text-muted-foreground">
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span className="text-sm">{t("app.loading")}</span>
                </div>
              ) : connectionsQuery.error ? (
                <div className="py-8 text-center text-sm text-destructive">
                  {connectionsQuery.error instanceof Error
                    ? connectionsQuery.error.message
                    : String(connectionsQuery.error)}
                </div>
              ) : filteredConnections.length === 0 ? (
                <div className="py-10 text-center text-sm text-muted-foreground">
                  {t("proxy.console.connections.empty")}
                </div>
              ) : (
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
                      {filteredConnections.map((conn) => {
                        const hostDisplay =
                          conn.metadata.host ||
                          conn.metadata.sniff_host ||
                          conn.metadata.destination_ip ||
                          "—";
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
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 4. 实时日志 */}
        <TabsContent value="logs" className="space-y-4">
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
                      setLogEntries([]);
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
                    onClick={() => setLogPaused((p) => !p)}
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
                    onClick={() => setLogEntries([])}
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
              {logError && (
                <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                  {logError}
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
        </TabsContent>
      </Tabs>

      {/* 关闭全部连接二次确认弹窗（§5） */}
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
    </div>
  );
}

export default ProxyConsolePage;
