import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  Activity,
  AlertTriangle,
  Layers,
  Loader2,
  Rss,
  Save,
  Terminal,
} from "lucide-react";
import { formatApiError } from "@/lib/format-api-error";
import { updateProxyInstanceSettings } from "@/lib/api/proxy-api";
import { getConsoleProxies } from "@/lib/api/proxy-console-api";
import { useProxyContext } from "./proxy-context";
import { ProxyConsoleGroupsPanel } from "./proxy-console-groups-panel";
import { ProxyConsoleProvidersPanel } from "./proxy-console-providers-panel";
import {
  ProxyConsoleConnectionsPanel,
  type ConsoleConnectionsPrefs,
} from "./proxy-console-connections-panel";
import {
  ProxyConsoleLogsPanel,
  type ConsoleLogsHistorySnapshot,
  type ConsoleLogsPrefs,
} from "./proxy-console-logs-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type ConsoleTab = "groups" | "providers" | "connections" | "logs";

function ProxyConsolePage() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const { instanceId, selectedInstance, status, refetchStatus, isAdmin } =
    useProxyContext();

  const [activeTab, setActiveTab] = useState<ConsoleTab>("groups");
  const [speedtestTimeout, setSpeedtestTimeout] = useState("5000");
  const [speedtestUrlDraft, setSpeedtestUrlDraft] = useState<string | null>(
    null,
  );
  // 同实例内切 Tab 保留用户筛选/排序/自动刷新/日志级别与暂停偏好，同时非可见面板照常卸载以停掉轮询与 WS
  const [groupSearch, setGroupSearch] = useState("");
  const [connPrefs, setConnPrefs] = useState<ConsoleConnectionsPrefs>({
    hostFilter: "",
    ruleFilter: "",
    groupFilter: "",
    sort: "default",
    autoRefresh: true,
    pageSize: 50,
    currentPage: 1,
  });
  const [logPrefs, setLogPrefs] = useState<ConsoleLogsPrefs>({
    level: "info",
    paused: false,
    keyword: "",
  });
  // 用 ref 保存当前实例+当前级别的有界已提交日志快照：
  // 同实例切 Tab 往返可保留已冻结历史，同时日志批量提交不触发父页重渲染。
  const logsHistoryRef = useRef<ConsoleLogsHistorySnapshot | null>(null);

  useEffect(() => {
    setSpeedtestUrlDraft(null);
    if (
      logsHistoryRef.current &&
      logsHistoryRef.current.instanceId !== instanceId
    ) {
      logsHistoryRef.current = null;
    }
    setConnPrefs((prev) =>
      prev.currentPage === 1 ? prev : { ...prev, currentPage: 1 },
    );
  }, [instanceId]);

  const proxiesQuery = useQuery({
    queryKey: ["proxy", "console", "proxies", instanceId],
    queryFn: () => getConsoleProxies(instanceId),
    enabled: Boolean(instanceId),
  });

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
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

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

      {/* 测速参数栏（仅在与测速相关的分组 / Providers 标签展示） */}
      {(!isAdmin || activeTab === "groups" || activeTab === "providers") && (
        <Card>
          <CardContent className="py-3.5 space-y-3">
            {!isAdmin && (
              <div className="flex items-center justify-end">
                <Badge variant="secondary">
                  {t("proxy.console.readOnlyBadge")}
                </Badge>
              </div>
            )}

            {(activeTab === "groups" || activeTab === "providers") && (
              <div className="flex flex-col gap-2.5 lg:flex-row lg:items-end lg:justify-between">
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

                  {activeTab === "groups" && (
                    <div className="w-full sm:w-36 space-y-1">
                      <Label
                        htmlFor="console-speedtest-timeout"
                        className="text-xs"
                      >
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
                  )}
                </div>

                {effectiveSpeedtestUrl &&
                  speedtestUrlDraft !== null &&
                  speedtestUrlDraft.trim() !== effectiveSpeedtestUrl && (
                    <div className="text-[11px] text-muted-foreground font-mono truncate max-w-full lg:max-w-xs">
                      {t("proxy.console.effectiveSpeedtestUrl")}:{" "}
                      {effectiveSpeedtestUrl}
                    </div>
                  )}
              </div>
            )}
          </CardContent>
        </Card>
      )}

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

        <TabsContent value="groups" className="space-y-4">
          <ProxyConsoleGroupsPanel
            instanceId={instanceId}
            isAdmin={isAdmin}
            parsedTimeout={parsedTimeout}
            data={proxiesQuery.data}
            isLoading={proxiesQuery.isLoading}
            isFetching={proxiesQuery.isFetching}
            error={proxiesQuery.error}
            onRefresh={() => void proxiesQuery.refetch()}
            search={groupSearch}
            onSearchChange={setGroupSearch}
          />
        </TabsContent>

        <TabsContent value="providers" className="space-y-4">
          <ProxyConsoleProvidersPanel
            instanceId={instanceId}
            isAdmin={isAdmin}
            locale={locale}
          />
        </TabsContent>

        <TabsContent value="connections" className="space-y-4">
          <ProxyConsoleConnectionsPanel
            instanceId={instanceId}
            isAdmin={isAdmin}
            locale={locale}
            prefs={connPrefs}
            onPrefsChange={setConnPrefs}
          />
        </TabsContent>

        <TabsContent value="logs" className="space-y-4">
          <ProxyConsoleLogsPanel
            instanceId={instanceId}
            locale={locale}
            prefs={logPrefs}
            onPrefsChange={setLogPrefs}
            historyRef={logsHistoryRef}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default ProxyConsolePage;
