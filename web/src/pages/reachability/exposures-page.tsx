import * as React from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Share2,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/lib/auth";
import {
  exposureApi,
  type ExposureDTO,
  type OrphanPlanPreviewDTO,
} from "@/lib/exposure-api";
import { isInboundWindowAllowed, trafficApi } from "@/lib/traffic-api";
import type {
  InboundExposureItem,
  InboundRouteMetrics,
} from "@/lib/traffic-types";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ExposureWizardDialog } from "./exposure-wizard-dialog";
import { ExposureDetailDialog } from "./exposure-detail-dialog";

function ExposureRecoveryTag({
  state,
  hintCode,
}: {
  state?: string;
  hintCode?: string;
}) {
  const { t } = useTranslation();
  if (!state) return null;
  let label = "";
  let destructive = false;
  switch (state) {
    case "rolled_back_on_shutdown":
      label = t("exposure.detail.recovery.rolledBackTitle");
      break;
    case "interrupted":
      label = t("exposure.detail.recovery.interruptedTitle");
      destructive = true;
      break;
    case "interrupted_compensated":
      label = t("exposure.detail.recovery.compensatedTitle");
      break;
    case "interrupted_manual_reconcile":
      label =
        hintCode === "port_mapping_disabled"
          ? t("exposure.detail.recovery.portMappingDisabledTitle")
          : t("exposure.detail.recovery.manualReconcileTitle");
      destructive = true;
      break;
    case "interrupted_compensation_failed":
      label = t("exposure.detail.recovery.compensationFailedTitle");
      destructive = true;
      break;
    default:
      return null;
  }
  return (
    <Badge
      variant={destructive ? "destructive" : "outline"}
      className="text-[10px] gap-1"
      data-testid="exposure-recovery-badge"
    >
      <AlertTriangle className="w-3 h-3" />
      {label}
    </Badge>
  );
}

function ExposureStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation();
  const label = t(`exposure.statuses.${status}`, { defaultValue: status });
  if (status === "active") {
    return (
      <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 gap-1">
        <CheckCircle2 className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (status === "degraded" || status === "error") {
    return (
      <Badge variant="destructive" className="gap-1">
        <XCircle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (status === "pending" || status === "applying") {
    return (
      <Badge className="bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 gap-1">
        {status === "applying" ? (
          <Loader2 className="w-3 h-3 animate-spin" />
        ) : (
          <AlertTriangle className="w-3 h-3" />
        )}
        {label}
      </Badge>
    );
  }
  return <Badge variant="secondary">{label}</Badge>;
}

function inboundBytesIn(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_in || 0) + (m.ws_bytes_in || 0);
}

function inboundBytesOut(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_out || 0) + (m.ws_bytes_out || 0);
}

export function ExposuresPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [inboundWindow, setInboundWindow] = React.useState<"24h" | "7d">("24h");
  const [retentionHourlyDays, setRetentionHourlyDays] = React.useState<
    number | undefined
  >(undefined);

  const {
    data: exposuresRes,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ["exposure", "list"],
    queryFn: () => exposureApi.listExposures(),
  });
  const exposures = exposuresRes?.items ?? [];

  const {
    data: inboundRes,
    isError: inboundIsError,
    error: inboundError,
    refetch: refetchInbound,
  } = useQuery({
    queryKey: ["traffic", "inbound", "exposures", inboundWindow, 500],
    queryFn: () =>
      trafficApi.getInboundExposures({ window: inboundWindow, limit: 500 }),
    retry: false,
    staleTime: 15_000,
  });

  React.useEffect(() => {
    const days = inboundRes?.retention_hourly_days;
    if (days && days > 0) {
      setRetentionHourlyDays(days);
    }
  }, [inboundRes?.retention_hourly_days]);

  const inboundByExposure = React.useMemo(() => {
    const map = new Map<string, InboundExposureItem>();
    for (const item of inboundRes?.items ?? []) {
      map.set(item.exposure_id, item);
    }
    return map;
  }, [inboundRes?.items]);

  const { data: servicesRes } = useQuery({
    queryKey: ["exposure", "services"],
    queryFn: () => exposureApi.listServices(),
  });
  const services = servicesRes?.items ?? [];

  const { data: orphans, refetch: refetchOrphans } = useQuery({
    queryKey: ["exposure", "orphans"],
    queryFn: () => exposureApi.getOrphans(),
  });

  const [wizardOpen, setWizardOpen] = React.useState(false);
  const [editingExposure, setEditingExposure] =
    React.useState<ExposureDTO | null>(null);

  const selectedId = searchParams.get("id");
  const setSelectedId = (id: string | null) => {
    const next = new URLSearchParams(searchParams);
    if (id) next.set("id", id);
    else next.delete("id");
    setSearchParams(next, { replace: true });
  };

  // Orphan cleanup plan preview modal
  const [orphanPlan, setOrphanPlan] =
    React.useState<OrphanPlanPreviewDTO | null>(null);
  const [orphanModalOpen, setOrphanModalOpen] = React.useState(false);

  const previewOrphanMutation = useMutation({
    mutationFn: () => exposureApi.previewOrphanPlan(),
    onSuccess: (plan) => {
      setOrphanPlan(plan);
      setOrphanModalOpen(true);
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const applyOrphanMutation = useMutation({
    mutationFn: (planId: string) => exposureApi.applyOrphanPlan(planId),
    onSuccess: () => {
      toast.success(t("exposure.orphans.applied"));
      setOrphanModalOpen(false);
      setOrphanPlan(null);
      void refetchOrphans();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const deleteDraftMutation = useMutation({
    mutationFn: (id: string) => exposureApi.deleteDraftExposure(id),
    onSuccess: () => {
      toast.success(t("exposure.toasts.deleted"));
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Share2 className="w-6 h-6 text-primary" />
            {t("exposure.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("exposure.subtitle")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void refetch();
              void refetchOrphans();
              void refetchInbound();
            }}
            disabled={isLoading}
          >
            <RefreshCw className="w-4 h-4 mr-1.5" />
            {t("common.refresh")}
          </Button>
          {isAdmin && (
            <Button
              size="sm"
              onClick={() => {
                setEditingExposure(null);
                setWizardOpen(true);
              }}
              data-testid="new-exposure-btn"
            >
              <Plus className="w-4 h-4 mr-1.5" />
              {t("exposure.addExposure")}
            </Button>
          )}
        </div>
      </div>

      {/* Orphan banner (§7) */}
      {orphans && orphans.count > 0 && (
        <div
          className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          data-testid="orphan-banner"
        >
          <div className="flex items-start gap-2.5 text-sm">
            <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-medium text-amber-900 dark:text-amber-200">
                {t("exposure.orphans.bannerTitle", { count: orphans.count })}
              </div>
              <p className="text-xs text-amber-800/90 dark:text-amber-300/90 mt-0.5">
                {t("exposure.orphans.bannerDesc")}
              </p>
            </div>
          </div>
          {isAdmin && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => previewOrphanMutation.mutate()}
              disabled={previewOrphanMutation.isPending}
              data-testid="orphan-cleanup-plan-btn"
            >
              {previewOrphanMutation.isPending ? (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              ) : (
                <Sparkles className="w-4 h-4 mr-1.5" />
              )}
              {t("exposure.orphans.generatePlan")}
            </Button>
          )}
        </div>
      )}

      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <CardTitle className="text-base">{t("exposure.listTitle")}</CardTitle>
            <CardDescription>{t("exposure.listDesc")}</CardDescription>
          </div>
          <div
            className="inline-flex items-center rounded-lg bg-muted/70 p-0.5 border border-border/50 self-start sm:self-auto"
            role="group"
            aria-label={t("exposure.inbound.windowLabel")}
          >
            {(["24h", "7d"] as const).map((w) => {
              const allowed = isInboundWindowAllowed(w, retentionHourlyDays);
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
                  data-testid={`exposure-inbound-window-${w}`}
                  className={cn(
                    "px-2.5 py-1 text-xs font-medium rounded-md transition-all",
                    inboundWindow === w
                      ? "bg-card text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                    !allowed &&
                      "opacity-45 cursor-not-allowed hover:text-muted-foreground",
                  )}
                >
                  {t(`exposure.inbound.windows.${w}`)}
                </button>
              );
            })}
          </div>
        </CardHeader>
        <CardContent>
          {inboundIsError && (
            <div
              role="alert"
              data-testid="exposure-inbound-error"
              className="mb-3 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span className="break-words">
                {inboundError instanceof Error && inboundError.message
                  ? inboundError.message
                  : t("exposure.inbound.loadError")}
              </span>
            </div>
          )}
          {isLoading ? (
            <div className="flex items-center justify-center py-12">
              <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
            </div>
          ) : exposures.length === 0 ? (
            <div className="text-center py-12 text-sm text-muted-foreground">
              {t("exposure.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("exposure.columns.hostname")}</TableHead>
                    <TableHead>{t("exposure.columns.service")}</TableHead>
                    <TableHead>{t("exposure.columns.strategy")}</TableHead>
                    <TableHead>{t("exposure.columns.status")}</TableHead>
                    <TableHead>{t("exposure.columns.visitorUrls")}</TableHead>
                    <TableHead>
                      {t("exposure.columns.inbound")} (
                      {t(`exposure.inbound.windows.${inboundWindow}`)})
                    </TableHead>
                    <TableHead className="text-right">
                      {t("exposure.columns.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {exposures.map((exp) => {
                    const inbound = inboundByExposure.get(exp.id);
                    const totalIn = inboundBytesIn(inbound?.total);
                    const totalOut = inboundBytesOut(inbound?.total);
                    const hasInbound = Boolean(
                      inbound &&
                        (inbound.total.requests > 0 ||
                          totalIn > 0 ||
                          totalOut > 0),
                    );
                    return (
                    <TableRow key={exp.id}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => setSelectedId(exp.id)}
                          className="font-mono text-xs font-medium text-primary hover:underline text-left"
                        >
                          {exp.hostname}
                        </button>
                        <div className="text-[11px] text-muted-foreground mt-0.5">
                          TLS: {t(`exposure.tlsModes.${exp.tls_mode}`)} ·{" "}
                          {t(`exposure.accessModes.${exp.access}`)}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div className="font-medium">
                          {exp.service_name || exp.service}
                        </div>
                        {exp.service_upstream && (
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {exp.service_upstream}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge variant="outline" className="text-xs">
                            {t(`exposure.strategies.${exp.strategy}`, {
                              defaultValue: exp.strategy,
                            })}
                          </Badge>
                          {exp.strategy === "auto" && exp.resolved_strategy && (
                            <Badge variant="secondary" className="text-[11px]">
                              →{" "}
                              {t(
                                `exposure.strategies.${exp.resolved_strategy}`,
                                { defaultValue: exp.resolved_strategy },
                              )}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col items-start gap-1">
                          <ExposureStatusBadge status={exp.status} />
                          <ExposureRecoveryTag
                            state={exp.status_detail?.recovery_state}
                            hintCode={exp.status_detail?.recovery_hint_code}
                          />
                        </div>
                      </TableCell>
                      <TableCell>
                        {exp.visitor_urls && exp.visitor_urls.length > 0 ? (
                          <div className="flex flex-col gap-1">
                            {exp.visitor_urls.map((u) => (
                              <code
                                key={u}
                                className="text-[11px] font-mono bg-muted px-1.5 py-0.5 rounded w-fit"
                              >
                                {u}
                              </code>
                            ))}
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell data-testid={`exposure-inbound-${exp.id}`}>
                        {inboundIsError ? (
                          <span className="text-xs text-destructive">
                            {t("exposure.inbound.loadFailedShort")}
                          </span>
                        ) : hasInbound && inbound ? (
                          <div className="space-y-1 text-xs">
                            <div className="font-mono tabular-nums font-medium">
                              {formatNumber(inbound.total.requests)}{" "}
                              {t("exposure.inbound.reqUnit")} · ↓{" "}
                              {formatBytes(totalIn)} / ↑{" "}
                              {formatBytes(totalOut)}
                            </div>
                            <div className="flex flex-wrap items-center gap-1 font-mono text-[10px]">
                              <span className="rounded px-1 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                                2xx:{formatNumber(inbound.total.status_2xx)}
                              </span>
                              {inbound.total.status_3xx > 0 && (
                                <span className="rounded px-1 bg-sky-500/15 text-sky-700 dark:text-sky-300">
                                  3xx:{formatNumber(inbound.total.status_3xx)}
                                </span>
                              )}
                              {inbound.total.status_4xx > 0 && (
                                <span className="rounded px-1 bg-amber-500/15 text-amber-800 dark:text-amber-300">
                                  4xx:{formatNumber(inbound.total.status_4xx)}
                                </span>
                              )}
                              {inbound.total.status_5xx > 0 && (
                                <span className="rounded px-1 bg-rose-500/15 text-rose-700 dark:text-rose-300">
                                  5xx:{formatNumber(inbound.total.status_5xx)}
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] font-mono text-muted-foreground">
                              direct: {formatNumber(inbound.direct.requests)}{" "}
                              ({formatBytes(inboundBytesIn(inbound.direct) + inboundBytesOut(inbound.direct))}) · frp:{" "}
                              {formatNumber(inbound.frp.requests)} (
                              {formatBytes(inboundBytesIn(inbound.frp) + inboundBytesOut(inbound.frp))})
                            </div>
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            onClick={() => setSelectedId(exp.id)}
                            aria-label={t("exposure.detail.open")}
                          >
                            <Eye className="w-4 h-4" />
                          </Button>
                          {isAdmin && (
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => {
                                setEditingExposure(exp);
                                setWizardOpen(true);
                              }}
                              aria-label={t("common.edit")}
                            >
                              <Pencil className="w-4 h-4" />
                            </Button>
                          )}
                          {isAdmin && exp.status === "draft" && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="text-destructive hover:text-destructive"
                              onClick={() => deleteDraftMutation.mutate(exp.id)}
                              disabled={deleteDraftMutation.isPending}
                              aria-label={t("common.delete")}
                            >
                              <Trash2 className="w-4 h-4" />
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <ExposureWizardDialog
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        editing={editingExposure}
        services={services}
        onCompleted={(id) => {
          setWizardOpen(false);
          setSelectedId(id);
        }}
      />

      <ExposureDetailDialog
        exposureId={selectedId}
        open={Boolean(selectedId)}
        isAdmin={isAdmin}
        onOpenChange={(open) => {
          if (!open) setSelectedId(null);
        }}
        onEdit={(exp) => {
          setSelectedId(null);
          setEditingExposure(exp);
          setWizardOpen(true);
        }}
        onDeleted={() => {
          void refetch();
          void refetchOrphans();
        }}
      />

      {/* Orphan Cleanup Plan Modal */}
      <Dialog open={orphanModalOpen} onOpenChange={setOrphanModalOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("exposure.orphans.modalTitle")}</DialogTitle>
            <DialogDescription>
              {t("exposure.orphans.modalDesc")}
            </DialogDescription>
          </DialogHeader>
          {orphanPlan && (
            <div className="space-y-3 text-xs">
              {orphanPlan.warnings && orphanPlan.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-1 text-amber-900 dark:text-amber-200">
                  {orphanPlan.warnings.map((w, i) => (
                    <div key={i}>{w}</div>
                  ))}
                </div>
              )}
              <div className="border rounded-lg divide-y max-h-60 overflow-y-auto">
                {orphanPlan.items.map((item, i) => (
                  <div
                    key={`${item.module}-${item.id}-${i}`}
                    className="p-2 flex items-center justify-between gap-2"
                  >
                    <div className="font-mono">
                      <Badge variant="outline" className="mr-1.5 text-[10px]">
                        {item.module}
                      </Badge>
                      {item.summary}
                    </div>
                    <span className="text-[11px] text-muted-foreground">
                      {item.owner}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setOrphanModalOpen(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={() => {
                if (orphanPlan) applyOrphanMutation.mutate(orphanPlan.plan_id);
              }}
              disabled={!orphanPlan || applyOrphanMutation.isPending}
            >
              {applyOrphanMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("exposure.orphans.applyBtn")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default ExposuresPage;
