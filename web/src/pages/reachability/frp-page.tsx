import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowRight,
  FileUp,
  History,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  Undo2,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/http-client";
import { agentsQueryOptions } from "@/lib/queries/agent-queries";
import { useAuth } from "@/lib/auth";
import { formatReconcileWarning } from "@/lib/reconcile-warnings";
import { secretsQueryOptions } from "@/lib/queries/secrets-queries";
import {
  TUNNEL_QUERY_PREFIX,
  tunnelServersQueryOptions,
} from "@/lib/queries/tunnel-queries";
import type { ReconcileManualAction } from "@/components/reachability/plan-preview-dialog";
import {
  tunnelApi,
  type FRPProxyDTO,
  type FRPServerDTO,
  type FRPServerSnapshotSummary,
  type FRPTunnelPlanPreview,
  type FRPVisitorDTO,
} from "@/lib/api/tunnel-api";
import { isInboundWindowAllowed, trafficApi } from "@/lib/api/traffic-api";
import type { InboundTunnelItem } from "@/lib/api/traffic-types";
import { cn } from "@/lib/utils";
import {
  ExportTomlDialog,
  ImportPoduxDialog,
  ProxyFormDialog,
  ServerFormDialog,
  ServerLogsDialog,
  VisitorFormDialog,
} from "./frp-dialogs";
import {
  extractTunnelManualActions,
  formatTunnelAPIError,
} from "./frp-dialog-shared";
import { FRPPlanPreviewDialog } from "./frp-plan-preview-dialog";
import { FRPServersList } from "./frp-servers-list";
import { FRPProxiesTab } from "./frp-proxies-tab";
import { FRPVisitorsTab } from "./frp-visitors-tab";
import { FRPSnapshotsTab } from "./frp-snapshots-tab";
import { FRPConfirmDialogs } from "./frp-confirm-dialogs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

function FRPPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const serversQuery = useQuery(
    tunnelServersQueryOptions({ refetchInterval: 10_000 }),
  );

  const managedStatusQuery = useQuery({
    queryKey: ["mihomo", "managed", "status"],
    queryFn: () => tunnelApi.getManagedStatus(),
    refetchInterval: 15_000,
  });

  const secretsQuery = useQuery(secretsQueryOptions({ enabled: isAdmin }));

  const agentsQuery = useQuery(agentsQueryOptions({ enabled: isAdmin }));

  const agents = React.useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data?.items],
  );

  const frpSecrets = React.useMemo(
    () =>
      (secretsQuery.data?.items ?? []).filter(
        (s) => s.kind.toLowerCase() === "frp",
      ),
    [secretsQuery.data?.items],
  );

  const servers = React.useMemo(
    () => serversQuery.data?.items ?? [],
    [serversQuery.data?.items],
  );
  const [selectedServerId, setSelectedServerId] = React.useState<string>("");

  React.useEffect(() => {
    if (servers.length === 0) {
      setSelectedServerId("");
      return;
    }
    if (!selectedServerId || !servers.some((s) => s.id === selectedServerId)) {
      setSelectedServerId(servers[0].id);
    }
  }, [servers, selectedServerId]);

  const selectedServer = React.useMemo(
    () => servers.find((s) => s.id === selectedServerId) ?? null,
    [servers, selectedServerId],
  );

  const [inboundWindow, setInboundWindow] = React.useState<"24h" | "7d">("24h");
  const [retentionHourlyDays, setRetentionHourlyDays] = React.useState<
    number | undefined
  >(undefined);

  const proxiesQuery = useQuery({
    queryKey: ["tunnel", "proxies", selectedServerId],
    queryFn: () => tunnelApi.listProxies(selectedServerId),
    enabled: Boolean(selectedServerId),
    refetchInterval: 10_000,
  });

  const inboundTunnelsQuery = useQuery({
    queryKey: [
      "traffic",
      "inbound",
      "tunnels",
      selectedServerId,
      inboundWindow,
      500,
    ],
    queryFn: () =>
      trafficApi.getInboundTunnels({
        server_id: selectedServerId,
        window: inboundWindow,
        limit: 500,
      }),
    enabled: Boolean(selectedServerId),
    retry: false,
    staleTime: 15_000,
  });

  React.useEffect(() => {
    const days = inboundTunnelsQuery.data?.retention_hourly_days;
    if (days && days > 0) {
      setRetentionHourlyDays(days);
    }
  }, [inboundTunnelsQuery.data?.retention_hourly_days]);

  // 严格按 (proxy_name, proxy_type) 精确匹配，不按代理名兜底，避免改类型后匹配错行。
  const inboundTunnelByProxy = React.useMemo(() => {
    const map = new Map<string, InboundTunnelItem>();
    for (const item of inboundTunnelsQuery.data?.items ?? []) {
      map.set(`${item.proxy_name}\0${item.proxy_type.toLowerCase()}`, item);
    }
    return map;
  }, [inboundTunnelsQuery.data?.items]);

  const visitorsQuery = useQuery({
    queryKey: ["tunnel", "visitors", selectedServerId],
    queryFn: () => tunnelApi.listVisitors(selectedServerId),
    enabled: Boolean(selectedServerId),
    refetchInterval: 10_000,
  });

  const snapshotsQuery = useQuery({
    queryKey: ["tunnel", "snapshots", selectedServerId],
    queryFn: () => tunnelApi.listServerSnapshots(selectedServerId),
    enabled: Boolean(selectedServerId),
  });

  // Dialogs & selections
  const [planPreview, setPlanPreview] =
    React.useState<FRPTunnelPlanPreview | null>(null);
  const [planScopeServerId, setPlanScopeServerId] = React.useState<
    string | undefined
  >(undefined);
  const [planDrifted, setPlanDrifted] = React.useState(false);
  const [planInvalidated, setPlanInvalidated] = React.useState(false);
  const [manualActions, setManualActions] = React.useState<
    ReconcileManualAction[]
  >([]);
  const [discardConfirmOpen, setDiscardConfirmOpen] = React.useState(false);
  const [rollbackTarget, setRollbackTarget] =
    React.useState<FRPServerSnapshotSummary | null>(null);

  const [serverDialogOpen, setServerDialogOpen] = React.useState(false);
  const [editingServer, setEditingServer] = React.useState<FRPServerDTO | null>(
    null,
  );
  const [deletingServer, setDeletingServer] =
    React.useState<FRPServerDTO | null>(null);

  const [proxyDialogOpen, setProxyDialogOpen] = React.useState(false);
  const [editingProxy, setEditingProxy] = React.useState<FRPProxyDTO | null>(
    null,
  );
  const [deletingProxy, setDeletingProxy] = React.useState<FRPProxyDTO | null>(
    null,
  );
  const [selectedProxyIds, setSelectedProxyIds] = React.useState<string[]>([]);

  const [visitorDialogOpen, setVisitorDialogOpen] = React.useState(false);
  const [editingVisitor, setEditingVisitor] =
    React.useState<FRPVisitorDTO | null>(null);
  const [deletingVisitor, setDeletingVisitor] =
    React.useState<FRPVisitorDTO | null>(null);
  const [selectedVisitorIds, setSelectedVisitorIds] = React.useState<string[]>(
    [],
  );

  const [importOpen, setImportOpen] = React.useState(false);
  const [exportServer, setExportServer] = React.useState<FRPServerDTO | null>(
    null,
  );
  const [logsServer, setLogsServer] = React.useState<FRPServerDTO | null>(null);

  React.useEffect(() => {
    setSelectedProxyIds([]);
    setSelectedVisitorIds([]);
  }, [selectedServerId]);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: TUNNEL_QUERY_PREFIX });
    void queryClient.invalidateQueries({
      queryKey: ["mihomo", "managed", "status"],
    });
    void queryClient.invalidateQueries({
      queryKey: ["traffic", "inbound", "tunnels"],
    });
  };

  const startMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.startServer(id),
    onSuccess: () => {
      toast.success(t("tunnel.serverStarted"));
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const stopMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.stopServer(id),
    onSuccess: () => {
      toast.success(t("tunnel.serverStopped"));
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const restartMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.restartServer(id),
    onSuccess: () => {
      toast.success(t("tunnel.serverRestarted"));
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const resolveMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.resolveServer(id),
    onSuccess: () => {
      toast.success(t("tunnel.serverResolved"));
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const deleteServerMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.deleteServer(id),
    onSuccess: () => {
      toast.success(t("tunnel.serverDeleted"));
      setDeletingServer(null);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const deleteProxyMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.deleteProxy(id),
    onSuccess: () => {
      toast.success(t("tunnel.proxyDeleted"));
      setDeletingProxy(null);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const batchProxyMutation = useMutation({
    mutationFn: ({ ids, enabled }: { ids: string[]; enabled: boolean }) =>
      tunnelApi.batchProxies(ids, enabled),
    onSuccess: (res) => {
      toast.success(t("tunnel.batchUpdated", { count: res.updated }));
      setSelectedProxyIds([]);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const deleteVisitorMutation = useMutation({
    mutationFn: (id: string) => tunnelApi.deleteVisitor(id),
    onSuccess: () => {
      toast.success(t("tunnel.visitorDeleted"));
      setDeletingVisitor(null);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const batchVisitorMutation = useMutation({
    mutationFn: ({ ids, enabled }: { ids: string[]; enabled: boolean }) =>
      tunnelApi.batchVisitors(ids, enabled),
    onSuccess: (res) => {
      toast.success(t("tunnel.batchUpdated", { count: res.updated }));
      setSelectedVisitorIds([]);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const previewPlanMutation = useMutation({
    mutationFn: (serverId?: string) => tunnelApi.previewPlan(serverId),
    onSuccess: (preview, serverId) => {
      setPlanScopeServerId(serverId);
      setPlanPreview(preview);
      setPlanDrifted(false);
      setPlanInvalidated(false);
      setManualActions([]);
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const applyPlanMutation = useMutation({
    mutationFn: (planId: string) => tunnelApi.applyPlan(planId),
    onSuccess: (res) => {
      toast.success(
        t("tunnel.plan.applySuccess", { count: res.servers_applied }),
      );
      const stepWarnings = (res.result?.steps ?? []).flatMap(
        (st) => st.warning_codes ?? [],
      );
      for (const w of stepWarnings) {
        toast.warning(formatReconcileWarning(t, w));
      }
      setPlanPreview(null);
      setPlanDrifted(false);
      setPlanInvalidated(false);
      setManualActions([]);
      invalidateAll();
    },
    onError: (err) => {
      if (err instanceof APIError && err.status === 409) {
        const reason =
          err.data && typeof err.data.reason === "string"
            ? err.data.reason
            : "";
        if (reason === "plan_drifted" || reason === "plan_expired") {
          setPlanDrifted(true);
        }
      } else if (err instanceof APIError && err.status >= 500) {
        // ApplyPendingPlan 在执行前已消耗 plan_id；500 失败后立即失效当前计划并刷新服务端列表。
        setPlanInvalidated(true);
        invalidateAll();
      }
      const actions = extractTunnelManualActions(err, t);
      if (actions.length > 0) {
        setManualActions(actions);
      }
      toast.error(formatTunnelAPIError(err, t));
    },
  });

  const discardPendingMutation = useMutation({
    mutationFn: (serverId?: string) => tunnelApi.discardPending(serverId),
    onSuccess: (res) => {
      toast.success(
        t("tunnel.pending.discardSuccess", {
          restored: res.restored_items,
          deleted: res.deleted_items,
        }),
      );
      setDiscardConfirmOpen(false);
      setPlanPreview(null);
      setPlanDrifted(false);
      setPlanInvalidated(false);
      setManualActions([]);
      invalidateAll();
    },
    onError: (err) => toast.error(formatTunnelAPIError(err, t)),
  });

  const rollbackSnapshotMutation = useMutation({
    mutationFn: ({
      serverId,
      snapshotId,
    }: {
      serverId: string;
      snapshotId: string;
    }) => tunnelApi.rollbackServerSnapshot(serverId, snapshotId),
    onSuccess: (res) => {
      toast.success(
        t("tunnel.snapshots.rollbackSuccess", {
          count: res.pending_changes_count,
        }),
      );
      setRollbackTarget(null);
      invalidateAll();
    },
    onError: (err) =>
      toast.error(
        formatTunnelAPIError(err, t, { context: "snapshot_rollback" }),
      ),
  });

  const totalPendingChanges = React.useMemo(() => {
    if (typeof serversQuery.data?.pending_changes_count === "number") {
      return serversQuery.data.pending_changes_count;
    }
    return servers.reduce(
      (sum, srv) => sum + (srv.pending_changes_count ?? 0),
      0,
    );
  }, [serversQuery.data?.pending_changes_count, servers]);

  const managedStatus = managedStatusQuery.data;
  const showUnmanagedBanner = Boolean(
    managedStatus &&
      (managedStatus.unmanaged_instances > 0 ||
        managedStatus.managed_instances === 0),
  );
  const showPendingBanner = Boolean(managedStatus?.has_any_pending_changes);

  const proxies = React.useMemo(
    () => proxiesQuery.data?.items ?? [],
    [proxiesQuery.data?.items],
  );
  const visitors = React.useMemo(
    () => visitorsQuery.data?.items ?? [],
    [visitorsQuery.data?.items],
  );
  const snapshots = snapshotsQuery.data?.items ?? [];
  const selectedServerPendingDelete =
    selectedServer?.pending_action === "delete";

  React.useEffect(() => {
    if (selectedServerPendingDelete) {
      setSelectedProxyIds((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    const selectable = new Set(
      proxies
        .filter((p) => !p.owned_by && p.pending_action !== "delete")
        .map((p) => p.id),
    );
    setSelectedProxyIds((prev) => {
      const next = prev.filter((id) => selectable.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [proxies, selectedServerPendingDelete]);

  React.useEffect(() => {
    if (selectedServerPendingDelete) {
      setSelectedVisitorIds((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    const selectable = new Set(
      visitors
        .filter((v) => v.pending_action !== "delete")
        .map((v) => v.id),
    );
    setSelectedVisitorIds((prev) => {
      const next = prev.filter((id) => selectable.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [visitors, selectedServerPendingDelete]);

  const toggleProxySelection = (id: string) => {
    setSelectedProxyIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const toggleVisitorSelection = (id: string) => {
    setSelectedVisitorIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Network className="w-5 h-5 text-primary" />
            {t("tunnel.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("tunnel.subtitle")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => invalidateAll()}
            className="gap-1.5"
          >
            <RefreshCw className="w-4 h-4" />
            {t("common.refresh")}
          </Button>
          {isAdmin && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setImportOpen(true)}
                className="gap-1.5"
              >
                <FileUp className="w-4 h-4" />
                {t("tunnel.importPodux")}
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setEditingServer(null);
                  setServerDialogOpen(true);
                }}
                className="gap-1.5"
              >
                <Plus className="w-4 h-4" />
                {t("tunnel.addServer")}
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Pending FRP Reconciler Banner */}
      {totalPendingChanges > 0 && (
        <div
          data-testid="frp-pending-banner"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="font-medium">
              {t("tunnel.pending.banner", { count: totalPendingChanges })}
            </span>
          </div>
          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setDiscardConfirmOpen(true)}
                disabled={discardPendingMutation.isPending}
                className="gap-1.5"
              >
                <Undo2 className="w-3.5 h-3.5" />
                {t("tunnel.pending.discard")}
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => previewPlanMutation.mutate(undefined)}
                disabled={previewPlanMutation.isPending}
                className="gap-1.5"
              >
                {previewPlanMutation.isPending && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                )}
                {t("tunnel.pending.previewAndApply")}
              </Button>
            </div>
          )}
        </div>
      )}

      {/* TUN Exclude Status Banners */}
      {showUnmanagedBanner && (
        <div
          role="alert"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{t("tunnel.tunUnmanagedWarning")}</span>
          </div>
          <Link
            to="/settings/mihomo"
            className="inline-flex items-center gap-1 font-medium underline shrink-0"
          >
            {t("tunnel.goToMihomoSettings")}
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      )}

      {showPendingBanner && managedStatus && (
        <div
          role="status"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-3 text-xs text-sky-900 dark:text-sky-200"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              {t("tunnel.tunPendingBanner", {
                count: managedStatus.pending_instances,
              })}
            </span>
          </div>
          <Link
            to="/settings/mihomo"
            className="inline-flex items-center gap-1 font-medium underline shrink-0"
          >
            {t("tunnel.previewAndApply")}
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      )}

      {/* Server List */}
      <FRPServersList
        servers={servers}
        isLoading={serversQuery.isLoading}
        isAdmin={isAdmin}
        selectedServerId={selectedServerId}
        onSelectServer={setSelectedServerId}
        onAddServer={() => {
          setEditingServer(null);
          setServerDialogOpen(true);
        }}
        onImportPodux={() => setImportOpen(true)}
        onStartServer={(id) => startMutation.mutate(id)}
        onStopServer={(id) => stopMutation.mutate(id)}
        onRestartServer={(id) => restartMutation.mutate(id)}
        onResolveServer={(id) => resolveMutation.mutate(id)}
        onViewLogs={setLogsServer}
        onExportToml={setExportServer}
        onEditServer={(srv) => {
          setEditingServer(srv);
          setServerDialogOpen(true);
        }}
        onDeleteServer={setDeletingServer}
        isStartPending={startMutation.isPending}
        isStopPending={stopMutation.isPending}
        isRestartPending={restartMutation.isPending}
        isResolvePending={resolveMutation.isPending}
      />

      {/* Selected Server Detail: Proxies & Visitors */}
      {selectedServer && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-base">
                {selectedServer.name} — {t("tunnel.resourcesTitle")}
              </CardTitle>
              {selectedServer.tls_unverified && (
                <Badge variant="destructive" className="gap-1 text-[11px]">
                  <AlertTriangle className="w-3 h-3" />
                  {t("tunnel.tlsUnverifiedBadge")}
                </Badge>
              )}
            </div>
            <CardDescription className="font-mono text-xs">
              {selectedServer.server_addr}:{selectedServer.server_port}
            </CardDescription>
            {selectedServer.tls_unverified && (
              <div className="mt-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{t("tunnel.tlsUnverifiedWarning")}</span>
              </div>
            )}
            {selectedServerPendingDelete && (
              <div
                role="status"
                data-testid="frp-server-pending-delete-hint"
                className="mt-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200 flex items-center gap-2"
              >
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{t("tunnel.pending.serverPendingDeleteHint")}</span>
              </div>
            )}
          </CardHeader>
          <CardContent>
            <Tabs defaultValue="proxies" className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <TabsList>
                  <TabsTrigger value="proxies">
                    {t("tunnel.proxies")} ({proxies.length})
                  </TabsTrigger>
                  <TabsTrigger value="visitors">
                    {t("tunnel.visitors")} ({visitors.length})
                  </TabsTrigger>
                  <TabsTrigger value="snapshots" className="gap-1.5">
                    <History className="w-3.5 h-3.5" />
                    {t("tunnel.snapshots.tab")} ({snapshots.length})
                  </TabsTrigger>
                </TabsList>

                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[11px] text-muted-foreground">
                    {t("tunnel.inbound.wireBytesHint")}
                  </span>
                  <div
                    className="inline-flex items-center rounded-lg bg-muted/70 p-0.5 border border-border/50"
                    role="group"
                    aria-label={t("tunnel.inbound.windowLabel")}
                  >
                    {(["24h", "7d"] as const).map((w) => {
                      const allowed = isInboundWindowAllowed(
                        w,
                        retentionHourlyDays,
                      );
                      return (
                        <button
                          key={w}
                          type="button"
                          disabled={!allowed}
                          title={
                            !allowed && retentionHourlyDays
                              ? t("traffic.inbound.windowExceedsRetention", {
                                  days: retentionHourlyDays,
                                })
                              : undefined
                          }
                          onClick={() => setInboundWindow(w)}
                          data-testid={`frp-inbound-window-${w}`}
                          className={cn(
                            "px-2.5 py-1 text-xs font-medium rounded-md transition-all",
                            inboundWindow === w
                              ? "bg-card text-foreground shadow-xs"
                              : "text-muted-foreground hover:text-foreground",
                            !allowed &&
                              "opacity-45 cursor-not-allowed hover:text-muted-foreground",
                          )}
                        >
                          {t(`tunnel.inbound.windows.${w}`)}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <TabsContent value="proxies" className="space-y-3">
                <FRPProxiesTab
                  proxies={proxies}
                  isAdmin={isAdmin}
                  selectedServerPendingDelete={selectedServerPendingDelete}
                  selectedProxyIds={selectedProxyIds}
                  onToggleProxySelection={toggleProxySelection}
                  onBatchSetEnabled={(ids, enabled) =>
                    batchProxyMutation.mutate({ ids, enabled })
                  }
                  isBatchPending={batchProxyMutation.isPending}
                  onAddProxy={() => {
                    setEditingProxy(null);
                    setProxyDialogOpen(true);
                  }}
                  onEditProxy={(proxy) => {
                    setEditingProxy(proxy);
                    setProxyDialogOpen(true);
                  }}
                  onDeleteProxy={setDeletingProxy}
                  inboundWindow={inboundWindow}
                  inboundTunnelByProxy={inboundTunnelByProxy}
                  inboundError={inboundTunnelsQuery.error}
                  isInboundError={inboundTunnelsQuery.isError}
                />
              </TabsContent>

              <TabsContent value="visitors" className="space-y-3">
                <FRPVisitorsTab
                  visitors={visitors}
                  isAdmin={isAdmin}
                  selectedServerPendingDelete={selectedServerPendingDelete}
                  selectedVisitorIds={selectedVisitorIds}
                  onToggleVisitorSelection={toggleVisitorSelection}
                  onBatchSetEnabled={(ids, enabled) =>
                    batchVisitorMutation.mutate({ ids, enabled })
                  }
                  isBatchPending={batchVisitorMutation.isPending}
                  onAddVisitor={() => {
                    setEditingVisitor(null);
                    setVisitorDialogOpen(true);
                  }}
                  onEditVisitor={(visitor) => {
                    setEditingVisitor(visitor);
                    setVisitorDialogOpen(true);
                  }}
                  onDeleteVisitor={setDeletingVisitor}
                />
              </TabsContent>

              <TabsContent value="snapshots" className="space-y-3">
                <FRPSnapshotsTab
                  snapshots={snapshots}
                  isLoading={snapshotsQuery.isLoading}
                  isAdmin={isAdmin}
                  fallbackServerName={selectedServer.name}
                  isRollbackPending={rollbackSnapshotMutation.isPending}
                  onRequestRollback={setRollbackTarget}
                />
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>
      )}

      {/* Dialogs */}
      <ServerFormDialog
        open={serverDialogOpen}
        onOpenChange={setServerDialogOpen}
        editing={editingServer}
        frpSecrets={frpSecrets}
        agents={agents}
        onSaved={invalidateAll}
      />

      {selectedServer && (
        <>
          <ProxyFormDialog
            open={proxyDialogOpen}
            onOpenChange={setProxyDialogOpen}
            serverId={selectedServer.id}
            editing={editingProxy}
            frpSecrets={frpSecrets}
            onSaved={invalidateAll}
          />
          <VisitorFormDialog
            open={visitorDialogOpen}
            onOpenChange={setVisitorDialogOpen}
            serverId={selectedServer.id}
            editing={editingVisitor}
            frpSecrets={frpSecrets}
            onSaved={invalidateAll}
          />
        </>
      )}

      <ImportPoduxDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={invalidateAll}
      />
      <ExportTomlDialog
        server={exportServer}
        onClose={() => setExportServer(null)}
        isAdmin={isAdmin}
      />
      <ServerLogsDialog
        server={logsServer}
        onClose={() => setLogsServer(null)}
      />

      <FRPPlanPreviewDialog
        preview={planPreview}
        planDrifted={planDrifted}
        planInvalidated={planInvalidated}
        manualActions={manualActions}
        previewPending={previewPlanMutation.isPending}
        applyPending={applyPlanMutation.isPending}
        locale={i18n.language}
        onClose={() => {
          setPlanPreview(null);
          setPlanDrifted(false);
          setPlanInvalidated(false);
          setManualActions([]);
        }}
        onRepreview={() => previewPlanMutation.mutate(planScopeServerId)}
        onApply={(planId) => applyPlanMutation.mutate(planId)}
      />

      <FRPConfirmDialogs
        discardConfirmOpen={discardConfirmOpen}
        onCloseDiscard={() => setDiscardConfirmOpen(false)}
        onConfirmDiscard={() => discardPendingMutation.mutate(undefined)}
        isDiscardPending={discardPendingMutation.isPending}
        rollbackTarget={rollbackTarget}
        onCloseRollback={() => setRollbackTarget(null)}
        onConfirmRollback={(snap) =>
          selectedServer &&
          rollbackSnapshotMutation.mutate({
            serverId: selectedServer.id,
            snapshotId: snap.id,
          })
        }
        isRollbackPending={rollbackSnapshotMutation.isPending}
        deletingServer={deletingServer}
        onCloseDeleteServer={() => setDeletingServer(null)}
        onConfirmDeleteServer={(id) => deleteServerMutation.mutate(id)}
        deletingProxy={deletingProxy}
        onCloseDeleteProxy={() => setDeletingProxy(null)}
        onConfirmDeleteProxy={(id) => deleteProxyMutation.mutate(id)}
        deletingVisitor={deletingVisitor}
        onCloseDeleteVisitor={() => setDeletingVisitor(null)}
        onConfirmDeleteVisitor={(id) => deleteVisitorMutation.mutate(id)}
      />
    </div>
  );
}

export default FRPPage;
