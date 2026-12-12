import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Play,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  type ExposureJobDTO,
  type OverwriteRecordSummary,
  type PlanPreviewDTO,
} from "@/lib/exposure-api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface ExposurePlanPanelProps {
  preview: PlanPreviewDTO;
  confirmOverwrite: boolean;
  onConfirmOverwriteChange: (checked: boolean) => void;
  overwriteRequiredRecords?: OverwriteRecordSummary[];
  applying: boolean;
  activeJob?: ExposureJobDTO | null;
  applyError?: string | null;
  onApply: () => void;
  onCancel?: () => void;
  applyLabel?: string;
}

export function ExposurePlanPanel({
  preview,
  confirmOverwrite,
  onConfirmOverwriteChange,
  overwriteRequiredRecords,
  applying,
  activeJob,
  applyError,
  onApply,
  onCancel,
  applyLabel,
}: ExposurePlanPanelProps) {
  const { t } = useTranslation();

  const overwriteList =
    overwriteRequiredRecords && overwriteRequiredRecords.length > 0
      ? overwriteRequiredRecords
      : (preview.overwrite_records ?? []);
  const needsConfirmOverwrite =
    preview.overwrite_existing || overwriteList.length > 0;

  const isRunningJob = activeJob?.status === "running";
  const applyDisabled =
    applying ||
    isRunningJob ||
    (needsConfirmOverwrite && !confirmOverwrite);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Badge variant="outline">
          {t("exposure.plan.action")}: {t(`exposure.actions.${preview.action}`, { defaultValue: preview.action })}
        </Badge>
        {preview.resolved_strategy && (
          <Badge variant="secondary">
            {t("exposure.plan.resolvedStrategy")}:{" "}
            {t(`exposure.strategies.${preview.resolved_strategy}`, {
              defaultValue: preview.resolved_strategy,
            })}
          </Badge>
        )}
        {preview.ipv6_port ? (
          <Badge variant="outline" className="font-mono">
            IPv6 :{preview.ipv6_port}
          </Badge>
        ) : null}
        {!preview.has_changes && (
          <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30">
            {t("exposure.plan.noop")}
          </Badge>
        )}
      </div>

      {preview.resolve_reason && (
        <div className="rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
          <span className="font-medium text-foreground mr-1">
            {t("exposure.plan.resolveReason")}:
          </span>
          {preview.resolve_reason}
        </div>
      )}

      {preview.warnings && preview.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-1 text-xs text-amber-900 dark:text-amber-200">
          {preview.warnings.map((w, idx) => (
            <div key={idx} className="flex items-start gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {/* Structured summary cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
        {preview.certificate && (
          <div className="rounded-lg border p-3 space-y-1">
            <div className="font-medium flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-primary" />
              {t("exposure.modules.acme")}
            </div>
            <div className="text-muted-foreground">
              {t(`exposure.plan.certModes.${preview.certificate.mode}`, {
                defaultValue: preview.certificate.mode,
              })}
              {preview.certificate.domains && preview.certificate.domains.length > 0
                ? ` (${preview.certificate.domains.join(", ")})`
                : ""}
            </div>
            {preview.certificate.not_after && (
              <div className="text-[11px] font-mono text-muted-foreground">
                {t("exposure.plan.notAfter")}: {preview.certificate.not_after}
              </div>
            )}
          </div>
        )}

        {preview.frp_proxy && (
          <div className="rounded-lg border p-3 space-y-1">
            <div className="font-medium">{t("exposure.modules.tunnel")}</div>
            <div className="font-mono text-muted-foreground break-all">
              [{preview.frp_proxy.op}] {preview.frp_proxy.proxy_type} →{" "}
              {preview.frp_proxy.target}
              {preview.frp_proxy.proxy_protocol_version
                ? ` (PP ${preview.frp_proxy.proxy_protocol_version})`
                : ""}
            </div>
          </div>
        )}

        {preview.port_mapping && (
          <div className="rounded-lg border p-3 space-y-1">
            <div className="font-medium">
              {t("exposure.modules.port_mapping")}
            </div>
            <div className="font-mono text-muted-foreground break-all">
              [{preview.port_mapping.op}] {preview.port_mapping.external_port}/
              {preview.port_mapping.protocol} →{" "}
              {preview.port_mapping.internal_client}:
              {preview.port_mapping.internal_port}
            </div>
            <div className="text-[11px] text-muted-foreground">
              {preview.port_mapping.lease_seconds > 0
                ? t("exposure.detail.leaseSecondsValue", {
                    seconds: preview.port_mapping.lease_seconds,
                  })
                : t("exposure.detail.permanentLeaseBadge")}
            </div>
          </div>
        )}

        {preview.dns_records && preview.dns_records.length > 0 && (
          <div className="rounded-lg border p-3 space-y-1 md:col-span-2">
            <div className="font-medium">{t("exposure.modules.ddns")}</div>
            <div className="space-y-1">
              {preview.dns_records.map((r, i) => (
                <div
                  key={`${r.name}-${r.type}-${i}`}
                  className="font-mono text-[11px] flex flex-wrap items-center gap-1.5"
                >
                  <Badge variant="outline" className="text-[10px]">
                    {r.op}
                  </Badge>
                  <span>
                    {r.name} {r.type} → {r.value}
                  </span>
                  {r.previous_value && (
                    <span className="text-muted-foreground">
                      ({t("exposure.plan.previous")}: {r.previous_value})
                    </span>
                  )}
                  {r.overwrite_existing && (
                    <Badge variant="destructive" className="text-[10px]">
                      {t("exposure.plan.overwriteTag")}
                    </Badge>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {preview.mihomo && (
          <div className="rounded-lg border p-3 space-y-1 md:col-span-2">
            <div className="font-medium flex items-center gap-1.5">
              {t("exposure.modules.mihomo")}
              <Badge variant="secondary" className="text-[10px]">
                {preview.mihomo.mode}
              </Badge>
            </div>
            {preview.mihomo.note && (
              <div className="text-muted-foreground">{preview.mihomo.note}</div>
            )}
            {preview.mihomo.entries && preview.mihomo.entries.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-1">
                {preview.mihomo.entries.map((ent) => (
                  <code
                    key={ent}
                    className="text-[11px] bg-muted px-1.5 py-0.5 rounded"
                  >
                    {ent}
                  </code>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Ordered execution steps grouped by module */}
      {preview.groups && preview.groups.length > 0 && (
        <div className="rounded-lg border p-3 space-y-2">
          <div className="text-xs font-medium">
            {t("exposure.plan.stepsTitle")}
          </div>
          <div className="space-y-1.5">
            {preview.groups.map((grp, gi) => (
              <div key={`${grp.module}-${gi}`} className="text-xs space-y-1">
                <div className="font-medium text-muted-foreground">
                  {t(`exposure.modules.${grp.module}`, {
                    defaultValue: grp.module,
                  })}
                </div>
                {grp.changes.map((chg, ci) => (
                  <div
                    key={`${chg.target}-${ci}`}
                    className="flex items-center gap-2 pl-2 font-mono text-[11px]"
                  >
                    <Badge
                      variant={
                        chg.op === "delete"
                          ? "destructive"
                          : chg.op === "noop"
                            ? "secondary"
                            : "outline"
                      }
                      className="text-[10px] uppercase"
                    >
                      {chg.op}
                    </Badge>
                    <span className="break-all">{chg.target}</span>
                    {!chg.reversible && (
                      <Badge variant="outline" className="text-[10px] text-amber-700 border-amber-500/40">
                        {t("exposure.plan.irreversible")}
                      </Badge>
                    )}
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* A3 / review-pre-2: Explicit confirm_overwrite checkbox for unmanaged remote DNS records */}
      {needsConfirmOverwrite && (
        <div className="rounded-lg border border-destructive/50 bg-destructive/10 p-3 space-y-2 text-xs">
          <div className="font-medium text-destructive flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            {t("exposure.plan.overwriteWarningTitle")}
          </div>
          <p className="text-muted-foreground">
            {t("exposure.plan.overwriteWarningDesc")}
          </p>
          {overwriteList.length > 0 && (
            <ul className="list-disc pl-5 font-mono text-[11px] space-y-0.5">
              {overwriteList.map((ov, i) => (
                <li key={`${ov.name}-${ov.type}-${i}`}>
                  {ov.name} ({ov.type}): {ov.old_value} → {ov.new_value}
                </li>
              ))}
            </ul>
          )}
          <label className="flex items-center gap-2 pt-1 font-medium cursor-pointer select-none">
            <input
              type="checkbox"
              checked={confirmOverwrite}
              onChange={(e) => onConfirmOverwriteChange(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-destructive"
              data-testid="confirm-overwrite-checkbox"
            />
            <span>{t("exposure.plan.confirmOverwriteLabel")}</span>
          </label>
        </div>
      )}

      {applyError && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive flex items-start gap-2">
          <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span className="break-words">{applyError}</span>
        </div>
      )}

      {activeJob && (
        <div className="rounded-lg border p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-medium flex items-center gap-1.5">
              {activeJob.status === "running" && (
                <Loader2 className="w-4 h-4 animate-spin text-primary" />
              )}
              {activeJob.status === "succeeded" && (
                <CheckCircle2 className="w-4 h-4 text-emerald-600" />
              )}
              {activeJob.status === "failed" && (
                <XCircle className="w-4 h-4 text-destructive" />
              )}
              {t("exposure.job.statusLabel")}:{" "}
              {t(`exposure.job.statuses.${activeJob.status}`, {
                defaultValue: activeJob.status,
              })}
            </span>
            <span className="font-mono text-[11px] text-muted-foreground">
              {activeJob.id}
            </span>
          </div>
          {activeJob.error && (
            <div className="text-destructive break-words">{activeJob.error}</div>
          )}
          {activeJob.result?.steps && activeJob.result.steps.length > 0 && (
            <div className="space-y-1 pt-1">
              {activeJob.result.steps.map((st, idx) => (
                <div
                  key={idx}
                  className="flex items-center gap-2 font-mono text-[11px]"
                >
                  <Badge
                    variant={
                      st.status === "applied"
                        ? "default"
                        : st.status === "failed"
                          ? "destructive"
                          : "secondary"
                    }
                    className="text-[10px]"
                  >
                    {st.status}
                  </Badge>
                  <span>
                    {st.change?.module}/{st.change?.target}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="flex items-center justify-end gap-2 pt-2">
        {onCancel && (
          <Button
            type="button"
            variant="outline"
            onClick={onCancel}
            disabled={isRunningJob}
          >
            {t("common.cancel")}
          </Button>
        )}
        <Button
          type="button"
          onClick={onApply}
          disabled={applyDisabled}
          variant={preview.action === "delete" ? "destructive" : "default"}
          data-testid="exposure-plan-apply-btn"
        >
          {(applying || isRunningJob) ? (
            <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
          ) : (
            <Play className="w-4 h-4 mr-1.5" />
          )}
          {applyLabel || t("exposure.plan.applyBtn")}
        </Button>
      </div>
    </div>
  );
}
