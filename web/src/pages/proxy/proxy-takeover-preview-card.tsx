import type * as React from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  AlertTriangle,
  Eye,
  FileWarning,
  Loader2,
  Play,
} from "lucide-react";
import type { PreviewResponse } from "@/lib/proxy-api";
import {
  formatReconcileWarning,
  type WarningItem,
} from "@/lib/reconcile-warnings";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export interface ProxyTakeoverPreviewCardProps {
  isAdmin: boolean;
  manageEnabled: boolean;
  isFullMode: boolean;
  preview: PreviewResponse | null;
  previewPending: boolean;
  applyPending: boolean;
  applyWarnings: Array<WarningItem | string>;
  onDismissApplyWarnings: () => void;
  onGeneratePreview: () => void;
  onConfirmApply: (planId: string) => void;
}

export function ProxyTakeoverPreviewCard({
  isAdmin,
  manageEnabled,
  isFullMode,
  preview,
  previewPending,
  applyPending,
  applyWarnings,
  onDismissApplyWarnings,
  onGeneratePreview,
  onConfirmApply,
}: ProxyTakeoverPreviewCardProps) {
  const { t } = useTranslation();

  const unknownFileWarnings = (preview?.warnings ?? []).filter(
    (w) => w.code === "unknown_provider_dir_files",
  );
  const unreachableRuleWarnings = (preview?.warnings ?? []).filter(
    (w) => w.code === "rule_unreachable_after_match",
  );
  const otherWarnings = (preview?.warnings ?? []).filter(
    (w) =>
      w.code !== "unknown_provider_dir_files" &&
      w.code !== "rule_unreachable_after_match",
  );

  const preventRedactedCopy = (e: React.ClipboardEvent) => {
    e.preventDefault();
    toast.info(t("proxy.takeover.redactedNoCopyHint"));
  };

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <Eye className="w-4 h-4" />
            {t("proxy.takeover.previewApplyTitle")}
          </CardTitle>
          <CardDescription>
            {t("proxy.takeover.previewApplyDesc")}
          </CardDescription>
        </div>
        {isAdmin && (
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={!manageEnabled || previewPending}
              onClick={onGeneratePreview}
            >
              {previewPending ? (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              ) : (
                <Eye className="w-4 h-4 mr-1.5" />
              )}
              {t("proxy.takeover.generatePreview")}
            </Button>
            {preview && (
              <Button
                size="sm"
                disabled={!isFullMode || applyPending}
                onClick={() => onConfirmApply(preview.plan_id)}
              >
                {applyPending ? (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                ) : (
                  <Play className="w-4 h-4 mr-1.5" />
                )}
                {preview.mode === "rollback"
                  ? t("proxy.takeover.confirmApplyRollback")
                  : t("proxy.takeover.confirmApply")}
              </Button>
            )}
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-4">
        {applyWarnings.length > 0 && (
          <div
            role="alert"
            className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-medium text-amber-900 dark:text-amber-200">
                <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                <span>{t("proxy.takeover.applyWarningsTitle")}</span>
              </div>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="h-6 px-2 text-xs"
                onClick={onDismissApplyWarnings}
              >
                {t("common.close")}
              </Button>
            </div>
            <ul className="list-disc list-inside space-y-1 text-xs text-amber-900 dark:text-amber-200">
              {applyWarnings.map((w, idx) => (
                <li key={idx}>{formatReconcileWarning(t, w)}</li>
              ))}
            </ul>
          </div>
        )}

        {!preview ? (
          <p className="text-sm text-muted-foreground">
            {t("proxy.takeover.noPreviewYet")}
          </p>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="outline" className="font-mono">
                Plan: {preview.plan_id}
              </Badge>
              <Badge
                variant={preview.mode === "rollback" ? "secondary" : "default"}
              >
                {preview.mode === "rollback"
                  ? t("proxy.takeover.rollbackScopeBadge", {
                      scope: preview.scope,
                    })
                  : t("proxy.takeover.modeApplyBadge")}
              </Badge>
              {preview.noop && (
                <Badge variant="secondary">{t("proxy.takeover.noopBadge")}</Badge>
              )}
            </div>

            {/* ohmynet-providers/ 目录未知文件提示 */}
            {unknownFileWarnings.length > 0 && (
              <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-1.5">
                <p className="text-xs font-semibold text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                  <FileWarning className="w-4 h-4" />
                  {t("proxy.takeover.unknownProviderFilesTitle")}
                </p>
                {unknownFileWarnings.map((w, i) => (
                  <p
                    key={i}
                    className="text-xs text-amber-800/90 dark:text-amber-200/90"
                  >
                    {w.message}
                  </p>
                ))}
              </div>
            )}

            {/* 位于 MATCH 之后的不可达规则告警 */}
            {unreachableRuleWarnings.length > 0 && (
              <div
                role="alert"
                className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-1.5"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-xs font-semibold text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    {t("proxy.takeover.unreachableAfterMatchTitle")}
                  </p>
                  <Badge
                    variant="outline"
                    className="font-mono text-[10px] border-amber-500/40"
                  >
                    rule_unreachable_after_match
                  </Badge>
                </div>
                <p className="text-xs text-amber-800/90 dark:text-amber-200/90">
                  {t("proxy.takeover.unreachableAfterMatchDesc")}
                </p>
                <ul className="list-disc list-inside space-y-0.5 text-xs font-mono text-amber-900 dark:text-amber-200">
                  {unreachableRuleWarnings.flatMap((w, wi) => {
                    const rulesList = Array.isArray(w.detail?.rules)
                      ? (w.detail.rules as string[])
                      : [w.message];
                    return rulesList.map((ruleLine, ri) => (
                      <li key={`${wi}-${ri}`}>{ruleLine}</li>
                    ));
                  })}
                </ul>
              </div>
            )}

            {/* 其他编译告警 */}
            {otherWarnings.length > 0 && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 space-y-1">
                <p className="text-xs font-semibold text-amber-700 dark:text-amber-300">
                  {t("proxy.takeover.warningsTitle")} ({otherWarnings.length})
                </p>
                <ul className="list-disc list-inside text-xs space-y-0.5 text-muted-foreground">
                  {otherWarnings.map((w, i) => (
                    <li key={i}>
                      <span className="font-mono text-[11px]">{w.code}</span>:{" "}
                      {w.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* 外部修改提示与外部 diff */}
            {preview.externally_modified && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 space-y-2">
                <p className="text-xs font-semibold text-destructive flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4" />
                  {t("proxy.takeover.externalEditAlert")}
                </p>
                {preview.external_edit_diff && (
                  <pre
                    className="max-h-48 overflow-auto rounded bg-background/90 p-2 text-xs font-mono select-none"
                    onCopy={preventRedactedCopy}
                  >
                    {preview.external_edit_diff}
                  </pre>
                )}
              </div>
            )}

            {/* 自动应用判定结果 */}
            {preview.auto_apply && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2 text-xs">
                <span className="font-medium">
                  {t("proxy.takeover.d6EvalLabel")}:
                </span>
                <span className="text-muted-foreground">
                  {preview.auto_apply.eligible
                    ? t("proxy.takeover.d6Eligible")
                    : t("proxy.takeover.d6NotEligible")}
                  {preview.auto_apply.reason
                    ? ` — ${preview.auto_apply.reason}`
                    : ""}
                </span>
              </div>
            )}

            {/* 按部分分组的变更摘要 */}
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-lg border p-3 space-y-2">
                <p className="text-xs font-semibold">
                  {t("proxy.takeover.providerChangesTitle")}
                </p>
                {preview.summary.sources.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    {t("proxy.takeover.noChanges")}
                  </p>
                ) : (
                  <div className="space-y-1.5 text-xs">
                    {preview.summary.sources.map((s) => (
                      <div
                        key={s.filename}
                        className="flex items-center justify-between gap-2 rounded bg-muted/30 px-2.5 py-1.5"
                      >
                        <span className="font-medium truncate">
                          {s.source_name}{" "}
                          <span className="font-mono text-[11px] text-muted-foreground">
                            ({s.filename})
                          </span>
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Badge variant="outline" className="text-[10px]">
                            {s.action}
                          </Badge>
                          <span className="font-mono">
                            {s.before_count} → {s.after_count}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-lg border p-3 space-y-2">
                <p className="text-xs font-semibold">
                  {t("proxy.takeover.groupAndRuleSummary")}
                </p>
                <div className="text-xs text-muted-foreground space-y-1">
                  <div>
                    {t("proxy.takeover.rulesCountChange")}:{" "}
                    <span className="font-mono text-foreground">
                      {preview.summary.rule_count_from} →{" "}
                      {preview.summary.rule_count_to}
                    </span>
                  </div>
                  {(preview.summary.groups_added?.length ?? 0) > 0 && (
                    <div>
                      + {t("proxy.takeover.groupsAdded")}:{" "}
                      {preview.summary.groups_added?.join(", ")}
                    </div>
                  )}
                  {(preview.summary.groups_changed?.length ?? 0) > 0 && (
                    <div>
                      ~ {t("proxy.takeover.groupsChanged")}:{" "}
                      {preview.summary.groups_changed?.join(", ")}
                    </div>
                  )}
                  {(preview.summary.groups_removed?.length ?? 0) > 0 && (
                    <div>
                      - {t("proxy.takeover.groupsRemoved")}:{" "}
                      {preview.summary.groups_removed?.join(", ")}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* 脱敏全文 Diff（禁止复制回填，防将 «redacted:...» 粘贴回表单） */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold">
                  {t("proxy.takeover.redactedFullDiffTitle")}
                </p>
                <Badge variant="secondary" className="text-[10px]">
                  {t("proxy.takeover.redactedProtectedBadge")}
                </Badge>
              </div>
              <pre
                data-testid="redacted-config-diff"
                className="max-h-96 overflow-auto rounded-lg border bg-muted/40 p-3 text-xs font-mono leading-relaxed select-none"
                onCopy={preventRedactedCopy}
              >
                {preview.redacted_config_diff || t("proxy.takeover.noConfigDiff")}
              </pre>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
