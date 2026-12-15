import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  History,
  Loader2,
  Pencil,
  Play,
  Power,
  RefreshCw,
  RotateCcw,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import {
  exposureApi,
  type ComponentHealth,
  type ExposureDTO,
  type ExposureJobDTO,
  type ExposurePlanAction,
  type OverwriteRecordSummary,
  type PlanPreviewDTO,
} from "@/lib/exposure-api";
import { isInboundWindowAllowed, trafficApi } from "@/lib/traffic-api";
import type { InboundRouteMetrics } from "@/lib/traffic-types";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ExposurePlanPanel } from "./exposure-plan-panel";

interface ExposureDetailDialogProps {
  exposureId: string | null;
  open: boolean;
  isAdmin: boolean;
  onOpenChange: (open: boolean) => void;
  onEdit: (exp: ExposureDTO) => void;
  onDeleted?: () => void;
}

function HealthBadge({ status }: { status?: string }) {
  const { t } = useTranslation();
  const s = status || "skipped";
  const label = t(`exposure.healthStatuses.${s}`, { defaultValue: s });
  if (s === "ok") {
    return (
      <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 gap-1 text-[11px]">
        <CheckCircle2 className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (s === "degraded") {
    return (
      <Badge variant="destructive" className="gap-1 text-[11px]">
        <XCircle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (s === "pending") {
    return (
      <Badge className="bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 gap-1 text-[11px]">
        <AlertTriangle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  return (
    <Badge variant="secondary" className="text-[11px]">
      {label}
    </Badge>
  );
}

function detailBytesIn(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_in || 0) + (m.ws_bytes_in || 0);
}

function detailBytesOut(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_out || 0) + (m.ws_bytes_out || 0);
}

export function ExposureDetailDialog({
  exposureId,
  open,
  isAdmin,
  onOpenChange,
  onEdit,
  onDeleted,
}: ExposureDetailDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [inboundWindow, setInboundWindow] = React.useState<"24h" | "7d">("24h");
  const [retentionHourlyDays, setRetentionHourlyDays] = React.useState<
    number | undefined
  >(undefined);

  const {
    data: exp,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ["exposure", "detail", exposureId],
    queryFn: () => exposureApi.getExposure(exposureId!),
    enabled: open && Boolean(exposureId),
  });

  const {
    data: inboundRes,
    isError: inboundIsError,
    error: inboundError,
  } = useQuery({
    queryKey: ["traffic", "inbound", "exposure", exposureId, inboundWindow, 10],
    queryFn: () =>
      trafficApi.getInboundExposures({
        exposure_id: exposureId!,
        window: inboundWindow,
        limit: 10,
      }),
    enabled: open && Boolean(exposureId),
    retry: false,
    staleTime: 15_000,
  });

  React.useEffect(() => {
    const days = inboundRes?.retention_hourly_days;
    if (days && days > 0) {
      setRetentionHourlyDays(days);
    }
  }, [inboundRes?.retention_hourly_days]);

  const inboundStats = inboundRes?.items?.[0] ?? null;

  const { data: jobsRes, refetch: refetchJobs } = useQuery({
    queryKey: ["exposure", "jobs", exposureId],
    queryFn: () => exposureApi.listJobs(exposureId!, 15),
    enabled: open && Boolean(exposureId),
  });
  const jobs = jobsRes?.items ?? [];

  const [preview, setPreview] = React.useState<PlanPreviewDTO | null>(null);
  const [confirmOverwrite, setConfirmOverwrite] = React.useState(false);
  const [overwriteRequired, setOverwriteRequired] = React.useState<
    OverwriteRecordSummary[]
  >([]);
  const [planError, setPlanError] = React.useState<string | null>(null);
  const [previewingAction, setPreviewingAction] =
    React.useState<ExposurePlanAction | null>(null);
  const [applying, setApplying] = React.useState(false);
  const [activeJob, setActiveJob] = React.useState<ExposureJobDTO | null>(null);

  const pollRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  // 请求代际计数器：切换暴露或关闭弹窗时自增，确保在途轮询或异步预览/应用响应不会污染新状态或重复触发回调
  const pollGenRef = React.useRef(0);
  const clearPoll = React.useCallback(() => {
    pollGenRef.current += 1;
    if (pollRef.current) {
      clearTimeout(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  React.useEffect(() => () => clearPoll(), [clearPoll]);

  React.useEffect(() => {
    clearPoll();
    setPreview(null);
    setConfirmOverwrite(false);
    setOverwriteRequired([]);
    setPlanError(null);
    setPreviewingAction(null);
    setApplying(false);
    setActiveJob(null);
  }, [exposureId, open, clearPoll]);

  const refreshHealthMutation = useMutation({
    mutationFn: () => exposureApi.refreshHealth(exposureId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["exposure", "detail", exposureId],
      });
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
      toast.success(t("exposure.toasts.healthRefreshed"));
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const retryMihomoMutation = useMutation({
    mutationFn: () => exposureApi.retryMihomoSync(exposureId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["exposure", "detail", exposureId],
      });
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
      toast.success(t("exposure.toasts.mihomoResynced"));
    },
    onError: (err: unknown) => {
      void queryClient.invalidateQueries({
        queryKey: ["exposure", "detail", exposureId],
      });
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const handlePreviewAction = async (action: ExposurePlanAction) => {
    if (!exposureId) return;
    clearPoll();
    const gen = pollGenRef.current;
    setPlanError(null);
    setPreview(null);
    setActiveJob(null);
    setConfirmOverwrite(false);
    setOverwriteRequired([]);
    setPreviewingAction(action);
    try {
      const res = await exposureApi.previewPlan(exposureId, action);
      if (pollGenRef.current !== gen) return;
      setPreview(res);
    } catch (err) {
      if (pollGenRef.current !== gen) return;
      setPlanError(err instanceof Error ? err.message : String(err));
    } finally {
      if (pollGenRef.current === gen) {
        setPreviewingAction(null);
      }
    }
  };

  const pollJob = React.useCallback(
    (jobId: string, action: string, expectedGen?: number) => {
      if (expectedGen === undefined) {
        clearPoll();
      }
      const gen = expectedGen ?? pollGenRef.current;
      const tick = async () => {
        if (pollGenRef.current !== gen) return;
        try {
          const job = await exposureApi.getJob(jobId);
          if (pollGenRef.current !== gen) return;
          setActiveJob(job);
          if (job.status === "running") {
            pollRef.current = setTimeout(() => {
              pollRef.current = null;
              void tick();
            }, 800);
          } else {
            setApplying(false);
            void queryClient.invalidateQueries({
              queryKey: ["exposure", "list"],
            });
            if (action === "delete" && job.status === "succeeded") {
              toast.success(t("exposure.toasts.deleted"));
              onOpenChange(false);
              onDeleted?.();
              return;
            }
            void refetch();
            void refetchJobs();
            if (job.status === "succeeded") {
              toast.success(t("exposure.toasts.applySucceeded"));
            } else {
              toast.error(job.error || t("exposure.toasts.applyFailed"));
            }
          }
        } catch (err) {
          if (pollGenRef.current !== gen) return;
          setApplying(false);
          setPlanError(err instanceof Error ? err.message : String(err));
        }
      };
      void tick();
    },
    [clearPoll, onDeleted, onOpenChange, queryClient, refetch, refetchJobs, t],
  );

  const handleApplyPreview = async () => {
    if (!exposureId || !preview) return;
    clearPoll();
    const gen = pollGenRef.current;
    const action = preview.action;
    setPlanError(null);
    setApplying(true);
    try {
      const accepted = await exposureApi.applyPlan(
        exposureId,
        preview.plan_id,
        confirmOverwrite,
      );
      if (pollGenRef.current !== gen) return;
      setActiveJob({
        id: accepted.job_id,
        exposure_id: accepted.exposure_id,
        plan_id: accepted.plan_id,
        action: accepted.action,
        status: accepted.status,
        started_at: new Date().toISOString(),
        created: new Date().toISOString(),
        updated: new Date().toISOString(),
      });
      pollJob(accepted.job_id, action, gen);
    } catch (err) {
      if (pollGenRef.current !== gen) return;
      setApplying(false);
      if (err instanceof APIError && err.status === 409 && err.data) {
        const data = err.data as {
          confirm_overwrite_required?: boolean;
          overwrite_records?: OverwriteRecordSummary[];
        };
        if (data.confirm_overwrite_required) {
          setOverwriteRequired(data.overwrite_records ?? []);
        }
      }
      setPlanError(err instanceof Error ? err.message : String(err));
    }
  };

  const detail = exp?.status_detail;
  const components: Array<{ key: string; label: string; data?: ComponentHealth }> = [
    {
      key: "certificate",
      label: t("exposure.modules.acme"),
      data: detail?.certificate,
    },
    {
      key: "ingress",
      label: t("exposure.modules.ingress"),
      data: detail?.ingress,
    },
    {
      key: "tunnel",
      label: t("exposure.modules.tunnel"),
      data: detail?.tunnel,
    },
    { key: "dns", label: t("exposure.modules.ddns"), data: detail?.dns },
    {
      key: "mihomo",
      label: t("exposure.modules.mihomo"),
      data: detail?.mihomo,
    },
  ];

  const showRetryMihomo =
    isAdmin &&
    exp &&
    exp.enabled &&
    exp.mihomo_link &&
    exp.status !== "applying" &&
    exp.status !== "draft" &&
    exp.status !== "disabled";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            <span className="font-mono">{exp?.hostname ?? "..."}</span>
            {exp && (
              <Badge variant="outline">
                {t(`exposure.statuses.${exp.status}`, {
                  defaultValue: exp.status,
                })}
              </Badge>
            )}
          </DialogTitle>
          <DialogDescription>
            {exp
              ? `${exp.service_name || exp.service} (${exp.service_upstream || ""})`
              : t("exposure.detail.loading")}
          </DialogDescription>
        </DialogHeader>

        {isLoading || !exp ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
          </div>
        ) : (
          <div className="space-y-5">
            {/* Strategy, Visitor URLs & Action buttons */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3 bg-muted/20">
              <div className="space-y-1 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="secondary">
                    {t(`exposure.strategies.${exp.strategy}`, {
                      defaultValue: exp.strategy,
                    })}
                    {exp.strategy === "auto" && exp.resolved_strategy
                      ? ` → ${t(`exposure.strategies.${exp.resolved_strategy}`, { defaultValue: exp.resolved_strategy })}`
                      : ""}
                  </Badge>
                  <Badge variant="outline">
                    TLS: {t(`exposure.tlsModes.${exp.tls_mode}`)}
                  </Badge>
                  <Badge variant="outline">
                    {t(`exposure.accessModes.${exp.access}`)}
                  </Badge>
                </div>
                {exp.resolve_reason && (
                  <p className="text-muted-foreground">{exp.resolve_reason}</p>
                )}
                {exp.visitor_urls && exp.visitor_urls.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {exp.visitor_urls.map((u) => (
                      <code
                        key={u}
                        className="text-[11px] bg-background border px-1.5 py-0.5 rounded"
                      >
                        {u}
                      </code>
                    ))}
                  </div>
                )}
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => refreshHealthMutation.mutate()}
                    disabled={refreshHealthMutation.isPending}
                  >
                    <RefreshCw className="w-3.5 h-3.5 mr-1" />
                    {t("exposure.detail.refreshHealth")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      onOpenChange(false);
                      onEdit(exp);
                    }}
                  >
                    <Pencil className="w-3.5 h-3.5 mr-1" />
                    {t("common.edit")}
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => void handlePreviewAction("apply")}
                    disabled={Boolean(previewingAction)}
                  >
                    <Play className="w-3.5 h-3.5 mr-1" />
                    {t("exposure.actions.apply")}
                  </Button>
                  {exp.status === "disabled" ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void handlePreviewAction("enable")}
                      disabled={Boolean(previewingAction)}
                    >
                      <Power className="w-3.5 h-3.5 mr-1" />
                      {t("exposure.actions.enable")}
                    </Button>
                  ) : exp.enabled ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void handlePreviewAction("disable")}
                      disabled={Boolean(previewingAction)}
                    >
                      <Power className="w-3.5 h-3.5 mr-1" />
                      {t("exposure.actions.disable")}
                    </Button>
                  ) : null}
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => void handlePreviewAction("delete")}
                    disabled={Boolean(previewingAction)}
                  >
                    <Trash2 className="w-3.5 h-3.5 mr-1" />
                    {t("exposure.actions.delete")}
                  </Button>
                </div>
              )}
            </div>

            {/* Alerts: Degraded reasons, Needs replan, Auto suggest replan */}
            {detail?.degraded_reasons && detail.degraded_reasons.length > 0 && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 space-y-1 text-xs text-destructive">
                <div className="font-medium flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4" />
                  {t("exposure.detail.degradedTitle")}
                </div>
                <ul className="list-disc pl-5 space-y-0.5">
                  {detail.degraded_reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            )}

            {detail?.recovery_state && (
              <div
                data-testid="exposure-recovery-banner"
                className={
                  detail.recovery_state === "interrupted" ||
                  detail.recovery_state === "interrupted_manual_reconcile" ||
                  detail.recovery_state === "interrupted_compensation_failed"
                    ? "rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive flex items-start gap-2"
                    : "rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2"
                }
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-medium">
                    {detail.recovery_state === "rolled_back_on_shutdown"
                      ? t("exposure.detail.recovery.rolledBackTitle")
                      : detail.recovery_state === "interrupted"
                        ? t("exposure.detail.recovery.interruptedTitle")
                        : detail.recovery_state === "interrupted_compensated"
                          ? t("exposure.detail.recovery.compensatedTitle")
                          : detail.recovery_state ===
                              "interrupted_compensation_failed"
                            ? t(
                                "exposure.detail.recovery.compensationFailedTitle",
                              )
                            : detail.recovery_hint_code ===
                                "port_mapping_disabled"
                              ? t(
                                  "exposure.detail.recovery.portMappingDisabledTitle",
                                )
                              : t(
                                  "exposure.detail.recovery.manualReconcileTitle",
                                )}
                  </div>
                  <div>
                    {detail.recovery_state === "rolled_back_on_shutdown"
                      ? t("exposure.detail.recovery.rolledBackDesc")
                      : detail.recovery_state === "interrupted"
                        ? t("exposure.detail.recovery.interruptedDesc")
                        : detail.recovery_state === "interrupted_compensated"
                          ? t("exposure.detail.recovery.compensatedDesc")
                          : detail.recovery_state ===
                              "interrupted_compensation_failed"
                            ? t(
                                "exposure.detail.recovery.compensationFailedDesc",
                              )
                            : detail.recovery_hint_code ===
                                "port_mapping_disabled"
                              ? t(
                                  "exposure.detail.recovery.portMappingDisabledDesc",
                                )
                              : t(
                                  "exposure.detail.recovery.manualReconcileDesc",
                                )}
                  </div>
                </div>
              </div>
            )}

            {detail?.needs_replan && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  {detail.needs_replan === "interrupted_apply"
                    ? t("exposure.detail.needsReplanInterruptedNotice")
                    : t("exposure.detail.needsReplanNotice")}
                </span>
              </div>
            )}

            {detail?.suggest_replan && (
              <div className="rounded-lg border border-blue-500/40 bg-blue-500/10 p-3 text-xs text-blue-900 dark:text-blue-200">
                {detail.suggest_replan}
              </div>
            )}

            {/* Mihomo pending link & M3 Retry Mihomo Sync action */}
            {exp.mihomo_link && (
              <div className="rounded-lg border p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="space-y-0.5">
                  <div className="font-medium flex items-center gap-1.5">
                    {t("exposure.modules.mihomo")}
                    <HealthBadge status={detail?.mihomo?.status} />
                  </div>
                  {detail?.mihomo_sync_error && (
                    <div className="text-destructive break-words">
                      {detail.mihomo_sync_error}
                    </div>
                  )}
                  {detail?.mihomo?.status === "pending" && (
                    <div className="text-amber-800 dark:text-amber-300">
                      {t("exposure.detail.mihomoPendingNotice")}{" "}
                      <Link
                        to="/settings/mihomo"
                        className="underline font-medium inline-flex items-center gap-0.5"
                      >
                        {t("exposure.detail.goToMihomoSettings")}
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <Link to="/settings/mihomo">
                    <Button size="sm" variant="outline">
                      {t("exposure.detail.goToMihomoSettings")}
                      <ExternalLink className="w-3.5 h-3.5 ml-1" />
                    </Button>
                  </Link>
                  {showRetryMihomo && (
                    <Button
                      size="sm"
                      variant={
                        detail?.mihomo?.status === "degraded" ||
                        detail?.mihomo_sync_error
                          ? "destructive"
                          : "secondary"
                      }
                      onClick={() => retryMihomoMutation.mutate()}
                      disabled={retryMihomoMutation.isPending}
                      data-testid="retry-mihomo-sync-btn"
                    >
                      {retryMihomoMutation.isPending ? (
                        <Loader2 className="w-3.5 h-3.5 mr-1 animate-spin" />
                      ) : (
                        <RotateCcw className="w-3.5 h-3.5 mr-1" />
                      )}
                      {t("exposure.detail.retryMihomoSync")}
                    </Button>
                  )}
                </div>
              </div>
            )}

            {/* Component Health grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {components.map((comp) => (
                <div
                  key={comp.key}
                  className="rounded-lg border p-3 space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{comp.label}</span>
                    <HealthBadge status={comp.data?.status} />
                  </div>
                  {comp.data?.message && (
                    <p className="text-muted-foreground break-words">
                      {comp.data.message}
                    </p>
                  )}
                  {comp.data?.reused && (
                    <Badge variant="outline" className="text-[10px]">
                      {t("exposure.detail.reusedCertBadge")}
                    </Badge>
                  )}
                  {comp.data?.not_after && (
                    <div className="text-[11px] font-mono text-muted-foreground">
                      {comp.data.not_after}
                    </div>
                  )}
                </div>
              ))}

              {/* M6b §5：port_mapping 详情组件（含租期、剩余时间、最近续租、D4 永久租期告警） */}
              {(detail?.port_mapping ||
                exp.strategy === "port_forward" ||
                exp.resolved_strategy === "port_forward") && (
                <div
                  className="rounded-lg border p-3 space-y-1.5 text-xs sm:col-span-2 lg:col-span-3"
                  data-testid="exposure-port-mapping-card"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">
                      {t("exposure.modules.port_mapping")}
                    </span>
                    <HealthBadge status={detail?.port_mapping?.status} />
                  </div>
                  {detail?.port_mapping ? (
                    <div className="space-y-1.5">
                      <div className="font-mono text-foreground">
                        {detail.port_mapping.external_port}/
                        {detail.port_mapping.protocol || "TCP"} →{" "}
                        {detail.port_mapping.internal_client}:
                        {detail.port_mapping.internal_port}
                      </div>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                        <span>
                          {t("exposure.detail.portMappingLease")}:{" "}
                          {detail.port_mapping.permanent_lease ||
                          detail.port_mapping.lease_seconds === 0
                            ? t("exposure.detail.permanentLeaseBadge")
                            : t("exposure.detail.leaseSecondsValue", {
                                seconds: detail.port_mapping.lease_seconds,
                              })}
                        </span>
                        {!detail.port_mapping.permanent_lease &&
                          detail.port_mapping.lease_seconds > 0 && (
                            <span>
                              {t("exposure.detail.portMappingRemaining")}:{" "}
                              {t("exposure.detail.leaseSecondsValue", {
                                seconds:
                                  detail.port_mapping.remaining_seconds ?? 0,
                              })}
                            </span>
                          )}
                        {detail.port_mapping.last_renewed_at && (
                          <span className="font-mono">
                            {t("exposure.detail.portMappingLastRenewed")}:{" "}
                            {detail.port_mapping.last_renewed_at}
                          </span>
                        )}
                      </div>
                      {(detail.port_mapping.permanent_lease ||
                        detail.port_mapping.lease_seconds === 0) && (
                        <div
                          className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-900 dark:text-amber-200 flex items-start gap-1.5"
                          data-testid="permanent-lease-warning"
                        >
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                          <span>
                            {t("exposure.detail.permanentLeaseWarning")}
                          </span>
                        </div>
                      )}
                      {detail.port_mapping.message && (
                        <p className="text-muted-foreground break-words">
                          {detail.port_mapping.message}
                        </p>
                      )}
                    </div>
                  ) : (
                    <p className="text-muted-foreground">
                      {t("exposure.detail.portMappingNotApplied")}
                    </p>
                  )}
                </div>
              )}
            </div>

            {/* M7 D6: Inbound Traffic card (24h / 7d, status distribution, direct / frp split) */}
            <div
              className="rounded-lg border p-3.5 space-y-3 text-xs"
              data-testid="exposure-detail-inbound"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-medium flex items-center gap-2">
                  <span>{t("exposure.inbound.detailTitle")}</span>
                  <Link
                    to="/traffic/inbound"
                    className="text-[11px] font-normal text-primary hover:underline inline-flex items-center gap-0.5"
                  >
                    {t("exposure.inbound.viewAnalytics")}
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
                <div
                  className="inline-flex items-center rounded-lg bg-muted/70 p-0.5 border border-border/50"
                  role="group"
                  aria-label={t("exposure.inbound.windowLabel")}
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
                        data-testid={`exposure-detail-window-${w}`}
                        className={cn(
                          "px-2 py-0.5 text-[11px] font-medium rounded-md transition-all",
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
              </div>

              {inboundIsError ? (
                <div
                  role="alert"
                  data-testid="exposure-detail-inbound-error"
                  className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2"
                >
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span className="break-words">
                    {inboundError instanceof Error && inboundError.message
                      ? inboundError.message
                      : t("exposure.inbound.loadError")}
                  </span>
                </div>
              ) : inboundStats &&
              (inboundStats.total.requests > 0 ||
                detailBytesIn(inboundStats.total) > 0 ||
                detailBytesOut(inboundStats.total) > 0) ? (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <div className="rounded-md bg-muted/40 border border-border/40 p-2">
                      <div className="text-[11px] text-muted-foreground">
                        {t("exposure.inbound.requests")}
                      </div>
                      <div className="font-mono font-semibold mt-0.5">
                        {formatNumber(inboundStats.total.requests)}
                      </div>
                    </div>
                    <div className="rounded-md bg-muted/40 border border-border/40 p-2">
                      <div className="text-[11px] text-muted-foreground">
                        {t("exposure.inbound.bytesIn")}
                      </div>
                      <div className="font-mono font-semibold mt-0.5">
                        {formatBytes(detailBytesIn(inboundStats.total))}
                      </div>
                    </div>
                    <div className="rounded-md bg-muted/40 border border-border/40 p-2">
                      <div className="text-[11px] text-muted-foreground">
                        {t("exposure.inbound.bytesOut")}
                      </div>
                      <div className="font-mono font-semibold mt-0.5">
                        {formatBytes(detailBytesOut(inboundStats.total))}
                      </div>
                    </div>
                    <div className="rounded-md bg-muted/40 border border-border/40 p-2">
                      <div className="text-[11px] text-muted-foreground">
                        {t("exposure.inbound.wsUpgrades")}
                      </div>
                      <div className="font-mono font-semibold mt-0.5">
                        {formatNumber(inboundStats.total.ws_upgrades)}
                      </div>
                    </div>
                  </div>

                  {/* Status Code Distribution */}
                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                    <span className="text-muted-foreground font-sans">
                      {t("exposure.inbound.statusDist")}:
                    </span>
                    <span className="rounded px-1.5 py-0.5 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                      2xx: {formatNumber(inboundStats.total.status_2xx)}
                    </span>
                    <span className="rounded px-1.5 py-0.5 bg-sky-500/15 text-sky-700 dark:text-sky-300">
                      3xx: {formatNumber(inboundStats.total.status_3xx)}
                    </span>
                    <span className="rounded px-1.5 py-0.5 bg-amber-500/15 text-amber-800 dark:text-amber-300">
                      4xx: {formatNumber(inboundStats.total.status_4xx)}
                    </span>
                    <span className="rounded px-1.5 py-0.5 bg-rose-500/15 text-rose-700 dark:text-rose-300">
                      5xx: {formatNumber(inboundStats.total.status_5xx)}
                    </span>
                  </div>

                  {/* direct vs frp Listener Split */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div
                      className="rounded-md border border-border/60 bg-background p-2.5 space-y-1"
                      data-testid="exposure-detail-direct-split"
                    >
                      <div className="flex items-center justify-between">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          direct
                        </Badge>
                        <span className="font-mono font-medium">
                          {formatNumber(inboundStats.direct.requests)}{" "}
                          {t("exposure.inbound.reqUnit")}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        ↓ {formatBytes(detailBytesIn(inboundStats.direct))} / ↑{" "}
                        {formatBytes(detailBytesOut(inboundStats.direct))}
                      </div>
                    </div>
                    <div
                      className="rounded-md border border-border/60 bg-background p-2.5 space-y-1"
                      data-testid="exposure-detail-frp-split"
                    >
                      <div className="flex items-center justify-between">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          frp
                        </Badge>
                        <span className="font-mono font-medium">
                          {formatNumber(inboundStats.frp.requests)}{" "}
                          {t("exposure.inbound.reqUnit")}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        ↓ {formatBytes(detailBytesIn(inboundStats.frp))} / ↑{" "}
                        {formatBytes(detailBytesOut(inboundStats.frp))}
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <p className="text-muted-foreground">
                  {t("exposure.inbound.empty")}
                </p>
              )}
            </div>

            {/* Plan preview panel (if triggered) */}
            {planError && !preview && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
                {planError}
              </div>
            )}

            {preview && (
              <div className="rounded-lg border p-4 bg-card">
                <ExposurePlanPanel
                  preview={preview}
                  confirmOverwrite={confirmOverwrite}
                  onConfirmOverwriteChange={setConfirmOverwrite}
                  overwriteRequiredRecords={overwriteRequired}
                  applying={applying}
                  activeJob={activeJob}
                  applyError={planError}
                  onApply={() => void handleApplyPreview()}
                  onCancel={() => {
                    setPreview(null);
                    setPlanError(null);
                  }}
                />
              </div>
            )}

            {/* Historical Jobs & Audit Link */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-medium flex items-center gap-1.5">
                  <History className="w-4 h-4 text-muted-foreground" />
                  {t("exposure.detail.jobsTitle")}
                </h3>
                <Link
                  to="/settings/audit"
                  className="text-xs text-primary hover:underline inline-flex items-center gap-1"
                >
                  {t("exposure.detail.viewAuditLog")}
                  <ExternalLink className="w-3 h-3" />
                </Link>
              </div>
              {jobs.length === 0 ? (
                <div className="text-xs text-muted-foreground py-3 border rounded-lg text-center">
                  {t("exposure.detail.noJobs")}
                </div>
              ) : (
                <div className="border rounded-lg divide-y text-xs">
                  {jobs.map((j) => (
                    <div
                      key={j.id}
                      className="p-2.5 flex flex-wrap items-center justify-between gap-2"
                    >
                      <div className="flex items-center gap-2">
                        <Badge
                          variant={
                            j.status === "succeeded"
                              ? "default"
                              : j.status === "failed"
                                ? "destructive"
                                : "secondary"
                          }
                          className="text-[10px]"
                        >
                          {t(`exposure.job.statuses.${j.status}`, {
                            defaultValue: j.status,
                          })}
                        </Badge>
                        {j.recovery_state && (
                          <Badge
                            variant="outline"
                            className="text-[10px]"
                            data-testid="exposure-job-recovery-badge"
                          >
                            {j.recovery_state === "rolled_back_on_shutdown"
                              ? t("exposure.detail.recovery.rolledBackTitle")
                              : j.recovery_state === "interrupted"
                                ? t("exposure.detail.recovery.interruptedTitle")
                                : j.recovery_state === "interrupted_compensated"
                                  ? t("exposure.detail.recovery.compensatedTitle")
                                  : j.recovery_state ===
                                      "interrupted_compensation_failed"
                                    ? t(
                                        "exposure.detail.recovery.compensationFailedTitle",
                                      )
                                    : t(
                                        "exposure.detail.recovery.manualReconcileTitle",
                                      )}
                          </Badge>
                        )}
                        <span className="font-medium">
                          {t(`exposure.actions.${j.action}`, {
                            defaultValue: j.action,
                          })}
                        </span>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {j.started_at}
                        </span>
                      </div>
                      {j.error && (
                        <span className="text-destructive text-[11px] break-all">
                          {j.error}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
