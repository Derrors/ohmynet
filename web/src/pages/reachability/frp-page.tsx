import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Download,
  FileUp,
  Globe,
  History,
  Loader2,
  Network,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  ScrollText,
  Square,
  Trash2,
  Undo2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/http-client";
import { agentsQueryOptions } from "@/lib/agent-queries";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { formatReconcileWarning } from "@/lib/reconcile-warnings";
import { secretsQueryOptions } from "@/lib/secrets-queries";
import {
  TUNNEL_QUERY_PREFIX,
  tunnelServersQueryOptions,
} from "@/lib/tunnel-queries";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
import { planOpBadgeClass } from "@/components/reachability/plan-op-badge";
import type { ReconcileManualAction } from "@/components/reachability/plan-preview-dialog";
import {
  tunnelApi,
  type FRPPendingAction,
  type FRPProxyDTO,
  type FRPServerDTO,
  type FRPServerSnapshotSummary,
  type FRPTunnelPlanPreview,
  type FRPVisitorDTO,
} from "@/lib/tunnel-api";
import { isInboundWindowAllowed, trafficApi } from "@/lib/traffic-api";
import type { InboundTunnelItem } from "@/lib/traffic-types";
import { cn, formatBytes, formatNumber, formatTimestamp } from "@/lib/utils";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

export function FRPPage() {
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

  const formatSnapshotActor = (snap: FRPServerSnapshotSummary) => {
    const kind = (snap.actor_kind ?? "").trim();
    const label = (snap.actor_label ?? "").trim();
    if (kind === "system") {
      return t("tunnel.snapshots.actors.system", {
        module: label || "tunnel",
      });
    }
    if (kind === "admin") {
      return label
        ? t("tunnel.snapshots.actors.adminNamed", { name: label })
        : t("tunnel.snapshots.actors.admin");
    }
    if (kind === "user") {
      return label || t("tunnel.snapshots.actors.unknown");
    }
    if (kind === "deleted_user") {
      return t("tunnel.snapshots.actors.deletedUser");
    }
    if (kind === "unknown") {
      return t("tunnel.snapshots.actors.unknown");
    }
    const raw = (snap.created_by ?? "").trim();
    if (!raw) return "—";
    if (raw === "admin") {
      return t("tunnel.snapshots.actors.admin");
    }
    if (raw.startsWith("system:")) {
      return t("tunnel.snapshots.actors.system", {
        module: raw.slice("system:".length) || "tunnel",
      });
    }
    return t("tunnel.snapshots.actors.unknown");
  };

  const renderPendingBadge = (action?: FRPPendingAction) => {
    if (!action) return null;
    return (
      <Badge
        variant="outline"
        className={cn("text-[10px]", planOpBadgeClass(action))}
        data-testid={`frp-pending-badge-${action}`}
      >
        {t(`tunnel.pending.badges.${action}`, { defaultValue: action })}
      </Badge>
    );
  };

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

  const renderServerStatusBadge = (srv: FRPServerDTO) => {
    const isPublished = srv.published !== false;
    const publishedEnabled =
      srv.published_enabled ?? (isPublished ? srv.enabled : false);
    if (!publishedEnabled && srv.status !== "running" && srv.status !== "starting") {
      return <Badge variant="secondary">{t("tunnel.statusDisabled")}</Badge>;
    }
    switch (srv.status) {
      case "running":
        return (
          <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30 gap-1">
            <CheckCircle2 className="w-3 h-3" />
            {t("tunnel.statusRunning")}
          </Badge>
        );
      case "starting":
        return (
          <Badge variant="outline" className="gap-1">
            <Loader2 className="w-3 h-3 animate-spin" />
            {t("tunnel.statusStarting")}
          </Badge>
        );
      case "error":
        return (
          <Badge variant="destructive" className="gap-1">
            <XCircle className="w-3 h-3" />
            {t("tunnel.statusError")}
          </Badge>
        );
      default:
        return <Badge variant="secondary">{t("tunnel.statusStopped")}</Badge>;
    }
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
      {serversQuery.isLoading ? (
        <div className="py-12 flex justify-center">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : servers.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center space-y-2">
            <p className="text-sm text-muted-foreground">
              {t("tunnel.noServers")}
            </p>
            {isAdmin && (
              <div className="flex justify-center gap-2 pt-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    setEditingServer(null);
                    setServerDialogOpen(true);
                  }}
                >
                  <Plus className="w-4 h-4 mr-1" />
                  {t("tunnel.addServer")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setImportOpen(true)}
                >
                  <FileUp className="w-4 h-4 mr-1" />
                  {t("tunnel.importPodux")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {servers.map((srv) => {
            const active = srv.id === selectedServerId;
            return (
              <Card
                key={srv.id}
                className={`cursor-pointer transition-all ${
                  active
                    ? "ring-2 ring-primary/60 border-primary/40"
                    : "hover:border-border"
                }`}
                onClick={() => setSelectedServerId(srv.id)}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle
                          className={cn(
                            "text-base truncate",
                            srv.pending_action === "delete" &&
                              "line-through text-muted-foreground",
                          )}
                        >
                          {srv.name}
                        </CardTitle>
                        {renderServerStatusBadge(srv)}
                        {renderPendingBadge(srv.pending_action)}
                        {(srv.pending_changes_count ?? 0) > 0 && (
                          <Badge
                            variant="outline"
                            className="text-[10px] bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"
                          >
                            {t("tunnel.pending.serverBadge", {
                              count: srv.pending_changes_count,
                            })}
                          </Badge>
                        )}
                        <Badge variant="outline" className="text-[11px] font-mono">
                          {srv.transport?.protocol || "tcp"}
                        </Badge>
                        {srv.tls_unverified && (
                          <Badge variant="destructive" className="gap-1 text-[10px]">
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("tunnel.tlsUnverifiedBadge")}
                          </Badge>
                        )}
                        {srv.agent_id && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-primary/10 text-primary border-primary/30"
                          >
                            <Cloud className="w-2.5 h-2.5" />
                            {srv.agent_name || srv.agent_id}
                          </Badge>
                        )}
                        {srv.agent_frps_ca_changed_at && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                          >
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("tunnel.agentCAChangedBadge")}
                          </Badge>
                        )}
                      </div>
                      <CardDescription className="font-mono text-xs">
                        {srv.server_addr}:{srv.server_port}
                      </CardDescription>
                    </div>

                    <div
                      className="flex flex-wrap items-center gap-1 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {isAdmin &&
                        (srv.status === "running" || srv.status === "starting" ? (
                          <>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => restartMutation.mutate(srv.id)}
                              disabled={restartMutation.isPending}
                              title={t("tunnel.restart")}
                            >
                              <RotateCw className="w-3.5 h-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => stopMutation.mutate(srv.id)}
                              disabled={stopMutation.isPending}
                              title={t("tunnel.stop")}
                            >
                              <Square className="w-3.5 h-3.5" />
                            </Button>
                          </>
                        ) : (() => {
                          const isPublished = srv.published !== false;
                          const publishedEnabled =
                            srv.published_enabled ??
                            (isPublished ? srv.enabled : false);
                          const startDisabledReason = !isPublished
                            ? t("tunnel.startDisabledUnpublished")
                            : srv.pending_action === "delete"
                              ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                              : !publishedEnabled
                                ? srv.enabled
                                  ? t("tunnel.startDisabledPendingEnable")
                                  : t("tunnel.startDisabledNotEnabled")
                                : srv.published_unsupported_reason || undefined;
                          return (
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => startMutation.mutate(srv.id)}
                              disabled={
                                Boolean(startDisabledReason) ||
                                startMutation.isPending
                              }
                              title={startDisabledReason || t("tunnel.start")}
                            >
                              <Play className="w-3.5 h-3.5" />
                            </Button>
                          );
                        })())}
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setLogsServer(srv)}
                        title={t("tunnel.logs")}
                      >
                        <ScrollText className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setExportServer(srv)}
                        title={t("tunnel.export")}
                      >
                        <Download className="w-3.5 h-3.5" />
                      </Button>
                      {isAdmin && (
                        <>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => resolveMutation.mutate(srv.id)}
                            disabled={
                              srv.published === false ||
                              srv.pending_action === "delete" ||
                              resolveMutation.isPending
                            }
                            title={t("tunnel.resolveNow")}
                          >
                            <Globe className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={srv.pending_action === "delete"}
                            onClick={() => {
                              setEditingServer(srv);
                              setServerDialogOpen(true);
                            }}
                            title={t("common.edit")}
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="text-destructive hover:text-destructive"
                            disabled={srv.pending_action === "delete"}
                            onClick={() => setDeletingServer(srv)}
                            title={t("common.delete")}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-2.5 pt-0 text-xs">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 rounded-lg bg-muted/40 border border-border/50 p-2.5">
                    <div>
                      <div className="text-muted-foreground">
                        {t("tunnel.resolvedIPs")}
                      </div>
                      <div className="font-mono mt-0.5 truncate">
                        {srv.resolved_ips?.length
                          ? srv.resolved_ips.join(", ")
                          : "—"}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("tunnel.boundLocalIP")}
                      </div>
                      <div className="font-mono mt-0.5 truncate">
                        {srv.bound_local_ip || "—"}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("tunnel.proxies")}
                      </div>
                      <div className="font-mono font-medium mt-0.5">
                        {srv.online_proxy_count} / {srv.proxy_count}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("tunnel.visitors")}
                      </div>
                      <div className="font-mono font-medium mt-0.5">
                        {srv.visitor_count}
                      </div>
                    </div>
                  </div>

                  {srv.published !== false &&
                    srv.published_enabled !== undefined &&
                    srv.enabled !== srv.published_enabled && (
                      <div
                        data-testid={`frp-published-enabled-hint-${srv.id}`}
                        className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-800 dark:text-amber-300"
                      >
                        {srv.enabled
                          ? t("tunnel.enabledDiffersPublishedHint")
                          : t("tunnel.disabledDiffersPublishedHint")}
                      </div>
                    )}

                  {(srv.unsupported_reason ||
                    srv.published_unsupported_reason) && (
                    <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-800 dark:text-amber-300">
                      {srv.unsupported_reason ||
                        srv.published_unsupported_reason}
                    </div>
                  )}

                  {srv.last_error && (
                    <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-destructive break-words">
                      {srv.last_error}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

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
                {inboundTunnelsQuery.isError && (
                  <div
                    role="alert"
                    data-testid="frp-inbound-error"
                    className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2"
                  >
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span className="break-words">
                      {formatApiError(t, inboundTunnelsQuery.error, {
                        fallbackMessage: t("tunnel.inbound.loadError"),
                      })}
                    </span>
                  </div>
                )}
                {isAdmin && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {selectedProxyIds.length > 0 && (
                        <>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={
                              selectedServerPendingDelete ||
                              batchProxyMutation.isPending
                            }
                            title={
                              selectedServerPendingDelete
                                ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                : undefined
                            }
                            onClick={() =>
                              batchProxyMutation.mutate({
                                ids: selectedProxyIds,
                                enabled: true,
                              })
                            }
                          >
                            {t("tunnel.batchEnable")} ({selectedProxyIds.length})
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={
                              selectedServerPendingDelete ||
                              batchProxyMutation.isPending
                            }
                            title={
                              selectedServerPendingDelete
                                ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                : undefined
                            }
                            onClick={() =>
                              batchProxyMutation.mutate({
                                ids: selectedProxyIds,
                                enabled: false,
                              })
                            }
                          >
                            {t("tunnel.batchDisable")} ({selectedProxyIds.length})
                          </Button>
                        </>
                      )}
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      disabled={selectedServerPendingDelete}
                      title={
                        selectedServerPendingDelete
                          ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                          : undefined
                      }
                      onClick={() => {
                        setEditingProxy(null);
                        setProxyDialogOpen(true);
                      }}
                      className="gap-1.5"
                    >
                      <Plus className="w-4 h-4" />
                      {t("tunnel.addProxy")}
                    </Button>
                  </div>
                )}

                {proxies.length === 0 ? (
                  <p className="text-sm text-muted-foreground py-6 text-center">
                    {t("tunnel.noProxies")}
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          {isAdmin && <TableHead className="w-8" />}
                          <TableHead>{t("tunnel.name")}</TableHead>
                          <TableHead>{t("tunnel.proxyType")}</TableHead>
                          <TableHead>{t("tunnel.localTarget")}</TableHead>
                          <TableHead>{t("tunnel.remoteTarget")}</TableHead>
                          <TableHead>
                            {t("tunnel.inbound.column")} (
                            {t(`tunnel.inbound.windows.${inboundWindow}`)})
                          </TableHead>
                          <TableHead>{t("tunnel.status")}</TableHead>
                          {isAdmin && (
                            <TableHead className="text-right">
                              {t("tunnel.actions")}
                            </TableHead>
                          )}
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {proxies.map((p) => {
                          const plugType =
                            typeof p.plugin?.type === "string"
                              ? p.plugin.type
                              : "";
                          const localTarget = plugType
                            ? `plugin:${plugType}`
                            : `${p.local_ip || "127.0.0.1"}:${p.local_port}`;
                          const remoteTarget =
                            p.custom_domains?.length > 0
                              ? p.custom_domains.join(", ")
                              : p.subdomain
                                ? `*.${p.subdomain}`
                                : p.remote_port > 0
                                  ? `:${p.remote_port}`
                                  : "—";
                          return (
                            <TableRow key={p.id}>
                              {isAdmin && (
                                <TableCell>
                                  <input
                                    type="checkbox"
                                    aria-label={p.name}
                                    disabled={
                                      Boolean(p.owned_by) ||
                                      selectedServerPendingDelete ||
                                      p.pending_action === "delete"
                                    }
                                    checked={selectedProxyIds.includes(p.id)}
                                    onChange={() => toggleProxySelection(p.id)}
                                  />
                                </TableCell>
                              )}
                              <TableCell className="font-mono font-medium">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span
                                    className={cn(
                                      p.pending_action === "delete" &&
                                        "line-through text-muted-foreground",
                                    )}
                                  >
                                    {p.name}
                                  </span>
                                  {renderPendingBadge(p.pending_action)}
                                </div>
                                {p.owned_by && (
                                  <OwnedByBadge
                                    ownedBy={p.owned_by}
                                    targetLabel={
                                      p.custom_domains?.[0] || p.name
                                    }
                                    className="mt-0.5"
                                  />
                                )}
                              </TableCell>
                              <TableCell>
                                <Badge variant="outline" className="font-mono text-xs">
                                  {p.proxy_type}
                                </Badge>
                              </TableCell>
                              <TableCell className="font-mono text-xs">
                                {localTarget}
                              </TableCell>
                              <TableCell className="font-mono text-xs max-w-[200px] truncate">
                                {remoteTarget}
                              </TableCell>
                              <TableCell data-testid={`frp-proxy-inbound-${p.name}`}>
                                {(() => {
                                  const pType = (p.proxy_type || "").toLowerCase();
                                  const stat = inboundTunnelByProxy.get(
                                    `${p.name}\0${pType}`,
                                  );
                                  if (pType === "xtcp" || stat?.p2p_not_counted) {
                                    return (
                                      <Badge
                                        variant="outline"
                                        className="text-[10px] bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"
                                        data-testid="frp-xtcp-badge"
                                      >
                                        {t("tunnel.inbound.xtcpNotCounted")}
                                      </Badge>
                                    );
                                  }
                                  if (inboundTunnelsQuery.isError) {
                                    return (
                                      <span className="text-xs text-destructive">
                                        {t("tunnel.inbound.loadFailedShort")}
                                      </span>
                                    );
                                  }
                                  if (
                                    stat &&
                                    (stat.conns > 0 ||
                                      stat.bytes_in > 0 ||
                                      stat.bytes_out > 0)
                                  ) {
                                    return (
                                      <div className="space-y-0.5 text-xs font-mono tabular-nums">
                                        <div>
                                          {formatNumber(stat.conns)}{" "}
                                          {t("tunnel.inbound.connsUnit")}
                                        </div>
                                        <div className="text-[11px] text-muted-foreground">
                                          ↓ {formatBytes(stat.bytes_in)} / ↑{" "}
                                          {formatBytes(stat.bytes_out)}
                                        </div>
                                        {stat.wire_bytes_note && (
                                          <Badge
                                            variant="secondary"
                                            className="text-[10px] font-sans"
                                            data-testid={`frp-wire-note-${p.name}`}
                                          >
                                            {t("tunnel.inbound.wireBytesBadge")}
                                          </Badge>
                                        )}
                                      </div>
                                    );
                                  }
                                  return (
                                    <span className="text-xs text-muted-foreground">
                                      —
                                    </span>
                                  );
                                })()}
                              </TableCell>
                              <TableCell>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {!p.enabled ? (
                                    <Badge variant="secondary">
                                      {t("tunnel.statusDisabled")}
                                    </Badge>
                                  ) : p.boot_status === "online" ? (
                                    <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30">
                                      {t("tunnel.proxyOnline")}
                                    </Badge>
                                  ) : p.boot_status === "error" ? (
                                    <Badge variant="destructive">
                                      {t("tunnel.statusError")}
                                    </Badge>
                                  ) : (
                                    <Badge variant="secondary">
                                      {t("tunnel.proxyOffline")}
                                    </Badge>
                                  )}
                                </div>
                                {(p.unsupported_reason || p.last_error) && (
                                  <div className="text-[11px] text-destructive mt-1 max-w-[240px] break-words">
                                    {p.unsupported_reason || p.last_error}
                                  </div>
                                )}
                              </TableCell>
                              {isAdmin && (
                                <TableCell className="text-right space-x-1">
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    disabled={
                                      Boolean(p.owned_by) ||
                                      selectedServerPendingDelete ||
                                      p.pending_action === "delete"
                                    }
                                    title={
                                      selectedServerPendingDelete
                                        ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                        : p.pending_action === "delete"
                                          ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                          : t("common.edit")
                                    }
                                    onClick={() => {
                                      setEditingProxy(p);
                                      setProxyDialogOpen(true);
                                    }}
                                  >
                                    <Pencil className="w-3.5 h-3.5" />
                                  </Button>
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    className="text-destructive hover:text-destructive"
                                    disabled={
                                      Boolean(p.owned_by) ||
                                      selectedServerPendingDelete ||
                                      p.pending_action === "delete"
                                    }
                                    title={
                                      selectedServerPendingDelete
                                        ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                        : p.pending_action === "delete"
                                          ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                          : t("common.delete")
                                    }
                                    onClick={() => setDeletingProxy(p)}
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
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
              </TabsContent>

              <TabsContent value="visitors" className="space-y-3">
                {isAdmin && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {selectedVisitorIds.length > 0 && (
                        <>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={
                              selectedServerPendingDelete ||
                              batchVisitorMutation.isPending
                            }
                            title={
                              selectedServerPendingDelete
                                ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                : undefined
                            }
                            onClick={() =>
                              batchVisitorMutation.mutate({
                                ids: selectedVisitorIds,
                                enabled: true,
                              })
                            }
                          >
                            {t("tunnel.batchEnable")} (
                            {selectedVisitorIds.length})
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={
                              selectedServerPendingDelete ||
                              batchVisitorMutation.isPending
                            }
                            title={
                              selectedServerPendingDelete
                                ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                : undefined
                            }
                            onClick={() =>
                              batchVisitorMutation.mutate({
                                ids: selectedVisitorIds,
                                enabled: false,
                              })
                            }
                          >
                            {t("tunnel.batchDisable")} (
                            {selectedVisitorIds.length})
                          </Button>
                        </>
                      )}
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      disabled={selectedServerPendingDelete}
                      title={
                        selectedServerPendingDelete
                          ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                          : undefined
                      }
                      onClick={() => {
                        setEditingVisitor(null);
                        setVisitorDialogOpen(true);
                      }}
                      className="gap-1.5"
                    >
                      <Plus className="w-4 h-4" />
                      {t("tunnel.addVisitor")}
                    </Button>
                  </div>
                )}

                {visitors.length === 0 ? (
                  <p className="text-sm text-muted-foreground py-6 text-center">
                    {t("tunnel.noVisitors")}
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          {isAdmin && <TableHead className="w-8" />}
                          <TableHead>{t("tunnel.name")}</TableHead>
                          <TableHead>{t("tunnel.visitorType")}</TableHead>
                          <TableHead>{t("tunnel.visitorServerName")}</TableHead>
                          <TableHead>{t("tunnel.bindTarget")}</TableHead>
                          <TableHead>{t("tunnel.status")}</TableHead>
                          {isAdmin && (
                            <TableHead className="text-right">
                              {t("tunnel.actions")}
                            </TableHead>
                          )}
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {visitors.map((v) => (
                          <TableRow key={v.id}>
                            {isAdmin && (
                              <TableCell>
                                <input
                                  type="checkbox"
                                  aria-label={v.name}
                                  disabled={
                                    selectedServerPendingDelete ||
                                    v.pending_action === "delete"
                                  }
                                  checked={selectedVisitorIds.includes(v.id)}
                                  onChange={() => toggleVisitorSelection(v.id)}
                                />
                              </TableCell>
                            )}
                            <TableCell className="font-mono font-medium">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span
                                  className={cn(
                                    v.pending_action === "delete" &&
                                      "line-through text-muted-foreground",
                                  )}
                                >
                                  {v.name}
                                </span>
                                {renderPendingBadge(v.pending_action)}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="font-mono text-xs">
                                {v.visitor_type}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {v.server_name}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {v.bind_addr || "127.0.0.1"}:{v.bind_port}
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={v.enabled ? "default" : "secondary"}
                              >
                                {v.enabled
                                  ? t("tunnel.enabled")
                                  : t("tunnel.statusDisabled")}
                              </Badge>
                              {v.unsupported_reason && (
                                <div className="text-[11px] text-destructive mt-1">
                                  {v.unsupported_reason}
                                </div>
                              )}
                            </TableCell>
                            {isAdmin && (
                              <TableCell className="text-right space-x-1">
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="sm"
                                  disabled={
                                    selectedServerPendingDelete ||
                                    v.pending_action === "delete"
                                  }
                                  title={
                                    selectedServerPendingDelete
                                      ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                      : v.pending_action === "delete"
                                        ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                        : t("common.edit")
                                  }
                                  onClick={() => {
                                    setEditingVisitor(v);
                                    setVisitorDialogOpen(true);
                                  }}
                                >
                                  <Pencil className="w-3.5 h-3.5" />
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="sm"
                                  className="text-destructive hover:text-destructive"
                                  disabled={
                                    selectedServerPendingDelete ||
                                    v.pending_action === "delete"
                                  }
                                  title={
                                    selectedServerPendingDelete
                                      ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                                      : v.pending_action === "delete"
                                        ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                        : t("common.delete")
                                  }
                                  onClick={() => setDeletingVisitor(v)}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
                              </TableCell>
                            )}
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </TabsContent>

              <TabsContent value="snapshots" className="space-y-3">
                {snapshotsQuery.isLoading ? (
                  <div className="py-6 flex justify-center">
                    <Loader2 className="w-4 h-4 animate-spin text-primary" />
                  </div>
                ) : snapshots.length === 0 ? (
                  <p className="text-sm text-muted-foreground py-6 text-center">
                    {t("tunnel.snapshots.empty")}
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("tunnel.snapshots.time")}</TableHead>
                          <TableHead>{t("tunnel.snapshots.summary")}</TableHead>
                          <TableHead>{t("tunnel.snapshots.type")}</TableHead>
                          <TableHead>{t("tunnel.snapshots.actor")}</TableHead>
                          {isAdmin && (
                            <TableHead className="text-right">
                              {t("tunnel.actions")}
                            </TableHead>
                          )}
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {snapshots.map((snap) => {
                          const snapAction =
                            snap.action ??
                            (snap.deleted
                              ? "deleted"
                              : snap.applied_at
                                ? "applied"
                                : "baseline");
                          return (
                            <TableRow key={snap.id}>
                              <TableCell className="font-mono text-xs whitespace-nowrap">
                                {formatTimestamp(
                                  snap.applied_at || snap.created,
                                  i18n.language,
                                )}
                              </TableCell>
                              <TableCell className="text-xs">
                                {snap.deleted ? (
                                  <Badge variant="destructive" className="text-[10px]">
                                    {t("tunnel.snapshots.deletedMarker")}
                                  </Badge>
                                ) : (
                                  <div className="space-y-0.5">
                                    <div className="font-mono font-medium">
                                      {snap.server_name || selectedServer.name}
                                    </div>
                                    <div className="text-muted-foreground">
                                      {t("tunnel.snapshots.counts", {
                                        proxies: snap.proxy_count,
                                        visitors: snap.visitor_count,
                                      })}
                                    </div>
                                  </div>
                                )}
                              </TableCell>
                              <TableCell className="text-xs">
                                <Badge variant="secondary" className="text-[10px]">
                                  {t(`tunnel.snapshots.actions.${snapAction}`, {
                                    defaultValue: snapAction,
                                  })}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-xs text-muted-foreground">
                                {formatSnapshotActor(snap)}
                              </TableCell>
                              {isAdmin && (
                                <TableCell className="text-right">
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    disabled={
                                      Boolean(snap.deleted) ||
                                      rollbackSnapshotMutation.isPending
                                    }
                                    onClick={() => setRollbackTarget(snap)}
                                    className="gap-1.5"
                                  >
                                    <RotateCcw className="w-3.5 h-3.5" />
                                    {t("tunnel.snapshots.rollback")}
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

      {/* Discard Pending Changes Confirmation */}
      <AlertDialog
        open={discardConfirmOpen}
        onOpenChange={(o) => !o && setDiscardConfirmOpen(false)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.pending.discardTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.pending.discardDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => discardPendingMutation.mutate(undefined)}
              disabled={discardPendingMutation.isPending}
            >
              {t("tunnel.pending.discard")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Snapshot Rollback Confirmation */}
      <AlertDialog
        open={Boolean(rollbackTarget)}
        onOpenChange={(o) => !o && setRollbackTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.snapshots.rollbackTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.snapshots.rollbackDesc", {
                hash: rollbackTarget?.content_hash?.slice(0, 8) ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                selectedServer &&
                rollbackTarget &&
                rollbackSnapshotMutation.mutate({
                  serverId: selectedServer.id,
                  snapshotId: rollbackTarget.id,
                })
              }
              disabled={rollbackSnapshotMutation.isPending}
            >
              {t("tunnel.snapshots.rollback")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Confirmations */}
      <AlertDialog
        open={Boolean(deletingServer)}
        onOpenChange={(o) => !o && setDeletingServer(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("tunnel.deleteServerTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteServerDesc", {
                name: deletingServer?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingServer && deleteServerMutation.mutate(deletingServer.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={Boolean(deletingProxy)}
        onOpenChange={(o) => !o && setDeletingProxy(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("tunnel.deleteProxyTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteProxyDesc", { name: deletingProxy?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingProxy && deleteProxyMutation.mutate(deletingProxy.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={Boolean(deletingVisitor)}
        onOpenChange={(o) => !o && setDeletingVisitor(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.deleteVisitorTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteVisitorDesc", {
                name: deletingVisitor?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingVisitor &&
                deleteVisitorMutation.mutate(deletingVisitor.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default FRPPage;
