/*
 * 参考 foru17/neko-master@a45e01de4f78 (MIT) 的仪表盘顶栏交互设计，按 ohmynet 控制面信息架构独立编写。
 * Source reference: apps/web/app/[locale]/dashboard/hooks/use-dashboard.ts & components/header
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowDownToLine,
  Globe,
  MapPin,
  Pause,
  Play,
  RefreshCw,
  Route,
  Server,
  Settings,
  Smartphone,
  Waypoints,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { TimeRangePicker } from "@/components/common/time-range-picker";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { cn } from "@/lib/utils";
import { trafficApi } from "@/lib/api/traffic-api";
import {
  getSavedTrafficInstanceId,
  mihomoInstancesQueryOptions,
  saveTrafficInstanceId,
  selectDefaultMihomoInstance,
} from "@/lib/queries/mihomo-queries";
import { useManagedDevices } from "@/lib/hooks/use-devices";
import {
  isMatchingTrafficWsFrame,
  useTrafficWebSocket,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { useRollingTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  getCountriesQueryKey,
  getSummaryQueryKey,
} from "@/lib/queries/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import {
  applyWsQueryData,
  fetchWithWsPrecedence,
} from "@/lib/queries/ws-cache-guard";
import type { StatsSummary } from "@/lib/api/traffic-types";
import {
  resolveTrafficWsSubscriptions,
  TrafficContext,
  type TrafficContextValue,
  type TrafficWsSubscriptionEntry,
  type TrafficWsSubscriptionPatch,
} from "@/lib/traffic-context";

const MOBILE_TRAFFIC_TABS = [
  { id: "overview", to: "/traffic", end: true, icon: Activity },
  { id: "domains", to: "/traffic/domains", icon: Globe },
  { id: "countries", to: "/traffic/countries", icon: MapPin },
  { id: "proxies", to: "/traffic/proxies", icon: Waypoints },
  { id: "rules", to: "/traffic/rules", icon: Route },
  { id: "devices", to: "/traffic/devices", icon: Smartphone },
  { id: "inbound", to: "/traffic/inbound", icon: ArrowDownToLine },
];

export function TrafficLayout() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const queryClient = useQueryClient();
  const location = useLocation();
  const isInboundPage = location.pathname.startsWith("/traffic/inbound");

  const [selectedInstanceId, setSelectedInstanceId] = useState<string>(() =>
    getSavedTrafficInstanceId(),
  );
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [isManualRefreshing, setIsManualRefreshing] = useState(false);

  const {
    timeRange,
    timePreset,
    stableRange,
    setTimeRange: handleTimeRangeChange,
    refreshPresetRange,
  } = useRollingTimeRange({
    initialPreset: "24h",
    autoRefresh,
  });

  const instancesQuery = useQuery(
    mihomoInstancesQueryOptions({
      enabled: !!user,
      staleTime: 30_000,
    }),
  );

  const instances = useMemo(
    () => instancesQuery.data?.items ?? [],
    [instancesQuery.data?.items],
  );

  // 使用与概览页一致的默认实例选择策略：有效保存项 -> 启用且采集 -> 启用 -> 首条
  const activeInstance = useMemo(
    () => selectDefaultMihomoInstance(instances, selectedInstanceId),
    [instances, selectedInstanceId],
  );

  const activeInstanceId = activeInstance?.id;

  const setActiveInstanceId = useCallback((id: string) => {
    setSelectedInstanceId(id);
    saveTrafficInstanceId(id);
  }, []);

  // 维护子组件复用注册表：所有流量子页共享 TrafficLayout 的单条 WebSocket 连接，
  // 通过确定性槽位裁定防止不相容参数覆盖或争用。
  const wsSubsRef = useRef<Map<string, TrafficWsSubscriptionEntry>>(new Map());
  const wsGrantedKeysRef = useRef<ReadonlySet<string>>(new Set());
  const activeInstanceIdRef = useRef(activeInstanceId);
  activeInstanceIdRef.current = activeInstanceId;
  const stableRangeRef = useRef(stableRange);
  stableRangeRef.current = stableRange;

  const wsResolutionSigRef = useRef<string>("{}|");
  const [wsResolution, setWsResolution] = useState<{
    mergedPatch: TrafficWsSubscriptionPatch;
    grantedKeys: ReadonlySet<string>;
  }>(() => ({
    mergedPatch: {},
    grantedKeys: new Set(),
  }));

  const syncMergedPatch = useCallback(() => {
    const resolved = resolveTrafficWsSubscriptions(
      wsSubsRef.current,
      activeInstanceIdRef.current,
      stableRangeRef.current,
    );
    wsGrantedKeysRef.current = resolved.grantedKeys;
    const serialized = `${JSON.stringify(resolved.mergedPatch)}|${Array.from(resolved.grantedKeys).sort().join(",")}`;
    if (serialized !== wsResolutionSigRef.current) {
      wsResolutionSigRef.current = serialized;
      setWsResolution(resolved);
    }
  }, []);

  // 当工作区实例或时间窗口变化时，重新裁定子组件是否与当前窗口相容
  useEffect(() => {
    syncMergedPatch();
  }, [activeInstanceId, stableRange?.start, stableRange?.end, syncMergedPatch]);

  const registerWsSubscription = useCallback(
    (key: string, entry: TrafficWsSubscriptionEntry) => {
      wsSubsRef.current.set(key, entry);
      syncMergedPatch();
      return () => {
        if (wsSubsRef.current.get(key) === entry) {
          wsSubsRef.current.delete(key);
          syncMergedPatch();
        }
      };
    },
    [syncMergedPatch],
  );

  const summaryQueryKey = useMemo(
    () => getSummaryQueryKey(activeInstanceId, stableRange),
    [activeInstanceId, stableRange],
  );
  const countriesQueryKey = useMemo(
    () => getCountriesQueryKey(activeInstanceId, 50, stableRange),
    [activeInstanceId, stableRange],
  );

  const wsEnabled = !!user && !isInboundPage && autoRefresh && !!activeInstanceId;
  const { status: wsStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: stableRange,
    minPushIntervalMs: 2500,
    includeSummary: true,
    ...wsResolution.mergedPatch,
    enabled: wsEnabled,
    onMessage: useCallback(
      (payload: StatsSummary, meta: TrafficWsFrameMeta) => {
        if (
          !isMatchingTrafficWsFrame(
            meta,
            activeInstanceId,
            stableRange,
            payload.instance?.id,
          )
        ) {
          return;
        }
        applyWsQueryData(queryClient, summaryQueryKey, payload);
        if (payload.countryStats) {
          applyWsQueryData(
            queryClient,
            countriesQueryKey,
            payload.countryStats,
          );
        }
        for (const [key, entry] of wsSubsRef.current.entries()) {
          if (wsGrantedKeysRef.current.has(key)) {
            entry.onMessage?.(payload, meta);
          }
        }
      },
      [
        activeInstanceId,
        stableRange,
        summaryQueryKey,
        countriesQueryKey,
        queryClient,
      ],
    ),
  });

  const summaryQuery = useQuery({
    queryKey: summaryQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, summaryQueryKey, () =>
        trafficApi.getSummary(activeInstanceId, stableRange),
      ),
    enabled: !!user && !isInboundPage && !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
    refetchInterval:
      autoRefresh && wsStatus !== "connected" ? 15_000 : false,
  });

  const countriesQuery = useQuery({
    queryKey: countriesQueryKey,
    queryFn: () =>
      fetchWithWsPrecedence(queryClient, countriesQueryKey, () =>
        trafficApi.getCountries(activeInstanceId, 50, stableRange),
      ),
    enabled: !!user && !isInboundPage && !!activeInstanceId,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
    refetchInterval:
      autoRefresh && wsStatus !== "connected" ? 30_000 : false,
  });

  const {
    devices: managedDevices,
    allowedKinds: allowedDeviceKinds,
    ipMap: deviceIPMap,
  } = useManagedDevices(!!user);

  const refreshNow = useCallback(() => {
    if (!activeInstanceId) return;
    setIsManualRefreshing(true);
    refreshPresetRange();
    void Promise.all([
      queryClient.invalidateQueries({ queryKey: ["stats"] }),
      queryClient.invalidateQueries({ queryKey: ["gateway"] }),
    ]).finally(() => {
      setTimeout(() => setIsManualRefreshing(false), 300);
    });
  }, [activeInstanceId, refreshPresetRange, queryClient]);

  const backendStatus: "healthy" | "unhealthy" | "unknown" = useMemo(() => {
    if (!activeInstance) return "unknown";
    if (summaryQuery.isError) return "unhealthy";
    if (summaryQuery.isSuccess || wsStatus === "connected") return "healthy";
    return "unknown";
  }, [activeInstance, summaryQuery.isError, summaryQuery.isSuccess, wsStatus]);

  const countryData = useMemo(
    () => countriesQuery.data ?? summaryQuery.data?.countryStats ?? [],
    [countriesQuery.data, summaryQuery.data?.countryStats],
  );

  const contextValue = useMemo<TrafficContextValue>(
    () => ({
      instances,
      activeInstance,
      activeInstanceId,
      setActiveInstanceId,
      timeRange,
      stableRange,
      timePreset,
      setTimeRange: handleTimeRangeChange,
      autoRefresh,
      setAutoRefresh,
      wsStatus,
      wsGrantedKeys: wsResolution.grantedKeys,
      backendStatus,
      summary: summaryQuery.data ?? null,
      countryData,
      summaryError: summaryQuery.isError
        ? formatApiError(t, summaryQuery.error, {
            fallbackMessage: t("traffic.stats.loadErrorTitle"),
          })
        : null,
      isLoading:
        instancesQuery.isLoading ||
        (!!activeInstanceId && summaryQuery.isLoading && !summaryQuery.data),
      isRefreshing: isManualRefreshing || summaryQuery.isFetching,
      refreshNow,
      managedDevices,
      allowedDeviceKinds,
      deviceIPMap,
      registerWsSubscription,
    }),
    [
      instances,
      activeInstance,
      activeInstanceId,
      setActiveInstanceId,
      timeRange,
      stableRange,
      timePreset,
      handleTimeRangeChange,
      autoRefresh,
      wsStatus,
      wsResolution.grantedKeys,
      backendStatus,
      summaryQuery.data,
      summaryQuery.isError,
      summaryQuery.error,
      summaryQuery.isLoading,
      summaryQuery.isFetching,
      countryData,
      instancesQuery.isLoading,
      isManualRefreshing,
      refreshNow,
      managedDevices,
      allowedDeviceKinds,
      deviceIPMap,
      registerWsSubscription,
      t,
    ],
  );

  const wsDotClass =
    !autoRefresh
      ? "bg-slate-400"
      : wsStatus === "connected"
        ? "bg-emerald-500"
        : wsStatus === "connecting"
          ? "bg-amber-500 animate-pulse"
          : "bg-rose-500";

  return (
    <TrafficContext.Provider value={contextValue}>
      <div className="space-y-5">
        {/* Traffic toolbar: hidden on /traffic/inbound and when no mihomo instance is configured */}
        {!isInboundPage && (instancesQuery.isLoading || instances.length > 0) && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0 flex-wrap">
            {instances.length > 0 && (
              <Select
                value={activeInstanceId ?? ""}
                onValueChange={setActiveInstanceId}
              >
                <SelectTrigger
                  className="h-9 w-[190px] sm:w-[220px] rounded-xl bg-secondary/45 border-border/50"
                  aria-label={t("traffic.toolbar.selectInstance")}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <Server className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    <SelectValue
                      placeholder={t("traffic.toolbar.selectInstance")}
                    />
                  </div>
                </SelectTrigger>
                <SelectContent>
                  {instances.map((inst) => (
                    <SelectItem key={inst.id} value={inst.id}>
                      <span className="flex items-center gap-2">
                        <span
                          className={cn(
                            "w-2 h-2 rounded-full",
                            inst.enabled && inst.collect_traffic
                              ? "bg-emerald-500"
                              : "bg-slate-400",
                          )}
                        />
                        <span>{inst.name}</span>
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <TimeRangePicker
              value={timeRange}
              onChange={handleTimeRangeChange}
            />

            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-9 rounded-xl border border-border/50 bg-secondary/45 px-3 gap-2 text-xs"
              onClick={() => setAutoRefresh((prev) => !prev)}
              title={
                autoRefresh
                  ? t("traffic.toolbar.clickToPause")
                  : t("traffic.toolbar.clickToResume")
              }
            >
              <span className={cn("w-2 h-2 rounded-full shrink-0", wsDotClass)} />
              {autoRefresh ? (
                <>
                  <Pause className="w-3.5 h-3.5 text-muted-foreground" />
                  <span className="hidden sm:inline">
                    {t("traffic.toolbar.autoRefresh")}
                  </span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 text-muted-foreground" />
                  <span className="hidden sm:inline">
                    {t("traffic.toolbar.paused")}
                  </span>
                </>
              )}
            </Button>

            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-9 w-9 rounded-xl border border-border/50 bg-secondary/45"
              onClick={refreshNow}
              title={t("traffic.toolbar.refresh")}
              aria-label={t("traffic.toolbar.refresh")}
            >
              <RefreshCw
                className={cn(
                  "h-4 w-4 text-muted-foreground",
                  isManualRefreshing && "animate-spin",
                )}
              />
            </Button>
          </div>
        </div>
        )}

        {/* Mobile sub-page switcher (desktop uses sidebar sub-items under Traffic) */}
        <div className="lg:hidden overflow-x-auto pb-1 -mx-1 px-1">
          <div className="inline-flex items-center gap-1 rounded-xl bg-muted/70 p-1 border border-border/50">
            {MOBILE_TRAFFIC_TABS.map((tab) => {
              const Icon = tab.icon;
              return (
                <NavLink
                  key={tab.id}
                  to={tab.to}
                  end={tab.end}
                  className={({ isActive }) =>
                    cn(
                      "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-all",
                      isActive
                        ? "bg-card text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground",
                    )
                  }
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{t(`nav.trafficSub.${tab.id}`)}</span>
                </NavLink>
              );
            })}
          </div>
        </div>

        {/* Empty state when no mihomo instance is configured (outbound views only) */}
        {!isInboundPage && !instancesQuery.isLoading && instances.length === 0 ? (
          <Card className="border-dashed border-border/60">
            <CardContent className="py-16 text-center space-y-4">
              <Server className="w-10 h-10 text-muted-foreground/40 mx-auto" />
              <div className="space-y-1 max-w-md mx-auto">
                <h2 className="text-base font-semibold">
                  {t("traffic.toolbar.noInstanceTitle")}
                </h2>
                <p className="text-sm text-muted-foreground">
                  {isAdmin
                    ? t("traffic.toolbar.noInstanceDescAdmin")
                    : t("traffic.toolbar.noInstanceDescViewer")}
                </p>
              </div>
              {isAdmin && (
                <Button asChild size="sm" className="gap-1.5">
                  <Link to="/settings/mihomo">
                    <Settings className="h-4 w-4" />
                    {t("traffic.toolbar.goMihomoSettings")}
                  </Link>
                </Button>
              )}
            </CardContent>
          </Card>
        ) : (
          <Outlet />
        )}
      </div>
    </TrafficContext.Provider>
  );
}
