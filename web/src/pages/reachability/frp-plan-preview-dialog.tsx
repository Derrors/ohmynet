import { useTranslation } from "react-i18next";
import { AlertTriangle } from "lucide-react";
import {
  ReconcilePlanPreviewDialog,
  type ReconcileManualAction,
} from "@/components/reachability/plan-preview-dialog";
import { planOpBadgeClass } from "@/components/reachability/plan-op-badge";
import type { FRPTunnelPlanPreview } from "@/lib/tunnel-api";
import { formatTimestamp } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

function formatFieldVal(v: unknown): string {
  if (v === undefined || v === null || v === "") return "—";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string" || typeof v === "number") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

export interface FRPPlanPreviewDialogProps {
  preview: FRPTunnelPlanPreview | null;
  planDrifted: boolean;
  planInvalidated?: boolean;
  manualActions?: ReconcileManualAction[];
  previewPending: boolean;
  applyPending: boolean;
  locale: string;
  onClose: () => void;
  onRepreview: () => void;
  onApply: (planId: string) => void;
}

export function FRPPlanPreviewDialog({
  preview,
  planDrifted,
  planInvalidated = false,
  manualActions = [],
  previewPending,
  applyPending,
  locale,
  onClose,
  onRepreview,
  onApply,
}: FRPPlanPreviewDialogProps) {
  const { t } = useTranslation();

  return (
    <ReconcilePlanPreviewDialog
      open={preview !== null}
      title={t("tunnel.plan.title")}
      description={t("tunnel.plan.description")}
      contentClassName="max-w-2xl max-h-[85vh] overflow-y-auto"
      warnings={preview?.warnings ?? []}
      planDrifted={planDrifted}
      driftedTitle={t("tunnel.plan.driftedTitle")}
      driftedBody={t("tunnel.plan.driftedBody")}
      planInvalidated={planInvalidated}
      invalidatedTitle={t("tunnel.plan.invalidatedTitle")}
      invalidatedBody={t("tunnel.plan.invalidatedBody")}
      manualActions={manualActions}
      manualActionTitle={t("tunnel.plan.manualActionTitle")}
      expiresAtLabel={t("tunnel.plan.expiresAt")}
      expiresAtFormatted={
        preview?.expires_at
          ? formatTimestamp(preview.expires_at, locale)
          : undefined
      }
      canRepreview
      canApply={Boolean(
        preview && !preview.noop && preview.has_changes && !planInvalidated,
      )}
      previewPending={previewPending}
      applyPending={applyPending}
      cancelLabel={t("common.cancel")}
      repreviewLabel={t("tunnel.plan.repreview")}
      confirmApplyLabel={t("tunnel.plan.confirmApply")}
      applyingLabel={t("tunnel.plan.applying")}
      onClose={onClose}
      onRepreview={onRepreview}
      onApply={() => preview && onApply(preview.plan_id)}
    >
      {preview &&
        (preview.servers.length === 0 ? (
          <p className="text-sm text-muted-foreground py-4 text-center">
            {t("tunnel.plan.noop")}
          </p>
        ) : (
          <div className="space-y-3">
            {preview.servers.map((srv) => (
              <div
                key={srv.server_id}
                className="rounded-xl border border-border/70 p-3 space-y-2.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm">
                    {srv.server_name}
                  </span>
                  {srv.validation_error ? (
                    <Badge
                      variant="destructive"
                      data-testid={`frp-plan-skipped-badge-${srv.server_id}`}
                    >
                      {t("tunnel.plan.skippedBadge")}
                    </Badge>
                  ) : (
                    <Badge
                      variant="outline"
                      className={planOpBadgeClass(srv.op)}
                    >
                      {t(`tunnel.plan.actions.${srv.op}`, {
                        defaultValue: srv.op,
                      })}
                    </Badge>
                  )}
                </div>

                {srv.validation_error && (
                  <div
                    role="alert"
                    data-testid={`frp-plan-validation-error-${srv.server_id}`}
                    className="rounded-lg border border-destructive/40 bg-destructive/10 px-2.5 py-2 text-xs text-destructive flex items-start gap-2"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    <div className="space-y-0.5">
                      <div className="font-medium">
                        {t("tunnel.plan.validationErrorTitle")}
                      </div>
                      <div className="break-words">{srv.validation_error}</div>
                    </div>
                  </div>
                )}

                {srv.items.length > 0 && (
                  <div className="space-y-2">
                    {srv.items.map((item, idx) => (
                      <div
                        key={`${item.resource_kind}-${item.resource_id}-${idx}`}
                        className="rounded-lg border border-border/50 bg-secondary/20 p-2.5 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <Badge variant="secondary" className="text-[10px]">
                              {t(`tunnel.plan.kinds.${item.resource_kind}`, {
                                defaultValue: item.resource_kind,
                              })}
                            </Badge>
                            <span className="font-mono font-medium truncate">
                              {item.name}
                            </span>
                          </div>
                          <Badge
                            variant="outline"
                            className={planOpBadgeClass(item.action)}
                          >
                            {t(`tunnel.plan.actions.${item.action}`, {
                              defaultValue: item.action,
                            })}
                          </Badge>
                        </div>

                        {item.fields && item.fields.length > 0 && (
                          <div className="space-y-1 pt-1 border-t border-border/40 font-mono text-[11px]">
                            {item.fields.map((f) => (
                              <div
                                key={f.field}
                                className="grid grid-cols-1 sm:grid-cols-[120px_1fr_1fr] gap-1.5 items-baseline"
                              >
                                <span className="text-muted-foreground truncate">
                                  {f.field}
                                </span>
                                <span className="rounded bg-secondary/40 px-1.5 py-0.5 text-muted-foreground break-all">
                                  {formatFieldVal(f.before)}
                                </span>
                                <span className="rounded bg-secondary/60 px-1.5 py-0.5 text-foreground break-all">
                                  {formatFieldVal(f.after)}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        ))}
    </ReconcilePlanPreviewDialog>
  );
}
