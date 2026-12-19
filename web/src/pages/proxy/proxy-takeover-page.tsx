import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileWarning,
  History,
  Info,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  applyProxyPlan,
  importProxyInstanceConfig,
  listProxyConfigSnapshots,
  listProxyImports,
  previewProxyApply,
  previewProxyRollback,
  switchProxyMode,
  updateProxyInstanceSettings,
  type ConfigSnapshotSummary,
  type PreviewResponse,
} from "@/lib/proxy-api";
import { formatApiError } from "@/lib/format-api-error";
import { formatReconcileWarning, type WarningItem } from "@/lib/reconcile-warnings";
import { MIHOMO_INSTANCES_QUERY_KEY } from "@/lib/mihomo-queries";
import { formatTimestamp } from "@/lib/utils";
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
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export function ProxyTakeoverPage() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, status, refetchStatus, isAdmin } = useProxyContext();

  const [stripForbidden, setStripForbidden] = useState(false);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [applyWarnings, setApplyWarnings] = useState<
    Array<WarningItem | string>
  >([]);
  const [fullFileTargetSnap, setFullFileTargetSnap] =
    useState<ConfigSnapshotSummary | null>(null);
  const [fullFileConfirmed, setFullFileConfirmed] = useState(false);

  const importsQuery = useQuery({
    queryKey: ["proxy", "imports", instanceId],
    queryFn: () => listProxyImports(instanceId),
    enabled: Boolean(instanceId),
  });

  const snapshotsQuery = useQuery({
    queryKey: ["proxy", "config-snapshots", instanceId],
    queryFn: () => listProxyConfigSnapshots(instanceId),
    enabled: Boolean(instanceId),
  });

  const latestImport = importsQuery.data?.[0] ?? null;
  const snapshots = snapshotsQuery.data ?? [];

  const invalidateAll = () => {
    refetchStatus();
    void qc.invalidateQueries({ queryKey: ["proxy", "imports", instanceId] });
    void qc.invalidateQueries({ queryKey: ["proxy", "sources", instanceId] });
    void qc.invalidateQueries({ queryKey: ["proxy", "groups", instanceId] });
    void qc.invalidateQueries({ queryKey: ["proxy", "rules", instanceId] });
    void qc.invalidateQueries({
      queryKey: ["proxy", "manual-nodes", instanceId],
    });
    void qc.invalidateQueries({
      queryKey: ["proxy", "config-snapshots", instanceId],
    });
    void qc.invalidateQueries({ queryKey: MIHOMO_INSTANCES_QUERY_KEY });
  };

  const importMut = useMutation({
    mutationFn: () =>
      importProxyInstanceConfig(instanceId, {
        strip_forbidden_group_fields: stripForbidden,
      }),
    onSuccess: (rec) => {
      setPreview(null);
      invalidateAll();
      if (rec.round_trip_ok) {
        toast.success(t("proxy.takeover.importSuccessEquivalent"));
      } else {
        toast.warning(t("proxy.takeover.importRoundTripMismatch"));
      }
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const modeMut = useMutation({
    mutationFn: (target: "off" | "full") => switchProxyMode(instanceId, target),
    onSuccess: (st) => {
      setPreview(null);
      invalidateAll();
      toast.success(
        st.proxy_mode === "full"
          ? t("proxy.takeover.modeSwitchedFull")
          : t("proxy.takeover.modeSwitchedOff"),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const settingsMut = useMutation({
    mutationFn: (enabled: boolean) =>
      updateProxyInstanceSettings(instanceId, enabled),
    onSuccess: () => {
      invalidateAll();
      toast.success(t("proxy.takeover.settingsSaved"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const previewMut = useMutation({
    mutationFn: () => previewProxyApply(instanceId),
    onSuccess: (res) => {
      setApplyWarnings([]);
      setPreview(res);
      toast.success(t("proxy.takeover.previewGenerated"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const rollbackPreviewMut = useMutation({
    mutationFn: ({
      snapId,
      scope,
    }: {
      snapId: string;
      scope: "proxy_keys" | "full_file";
    }) => previewProxyRollback(instanceId, snapId, scope),
    onSuccess: (res) => {
      setPreview(res);
      setFullFileTargetSnap(null);
      setFullFileConfirmed(false);
      toast.success(t("proxy.takeover.rollbackPreviewGenerated"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const applyMut = useMutation({
    mutationFn: (planId: string) => applyProxyPlan(instanceId, planId),
    onSuccess: (res) => {
      setPreview(null);
      const structuredWarnings: WarningItem[] =
        (res.warning_codes?.length ?? 0) > 0
          ? res.warning_codes!
          : (res.reconcile_result?.steps ?? []).flatMap(
              (s) => s.warning_codes ?? [],
            );
      const warns: Array<WarningItem | string> = [
        ...structuredWarnings,
        ...(res.warnings ?? []),
      ];
      setApplyWarnings(warns);
      invalidateAll();
      if (warns.length > 0) {
        toast.warning(t("proxy.takeover.applySuccessWithWarnings"));
      } else {
        toast.success(t("proxy.takeover.applySuccess"));
      }
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err, { domain: "reconcile" }));
      refetchStatus();
    },
  });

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

  const manageEnabled = Boolean(status?.manage_config);
  const isFullMode = status?.proxy_mode === "full";
  const persistedWarnings = status?.last_apply_warnings ?? [];

  const preventRedactedCopy = (e: React.ClipboardEvent) => {
    e.preventDefault();
    toast.info(t("proxy.takeover.redactedNoCopyHint"));
  };

  return (
    <div className="space-y-6">
      {persistedWarnings.length > 0 && (
        <Card
          role="alert"
          data-testid="proxy-persisted-apply-warnings"
          className="border-amber-500/60 bg-amber-500/10"
        >
          <CardContent className="py-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-medium text-amber-900 dark:text-amber-200">
                <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                <span>{t("proxy.takeover.persistedWarningsTitle")}</span>
              </div>
              {status?.last_apply_warnings_at && (
                <span className="text-xs font-mono text-amber-800/80 dark:text-amber-300/80">
                  {t("proxy.takeover.persistedWarningsTime", {
                    time: formatTimestamp(
                      status.last_apply_warnings_at,
                      i18n.language,
                    ),
                  })}
                </span>
              )}
            </div>
            <ul className="list-disc list-inside space-y-1 text-xs text-amber-900 dark:text-amber-200">
              {persistedWarnings.map((w, idx) => (
                <li key={`${w.code}-${idx}`}>{formatReconcileWarning(t, w)}</li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-amber-800/90 dark:text-amber-300/90">
                {!manageEnabled
                  ? t("proxy.takeover.persistedWarningsHintUnmanaged")
                  : isFullMode
                    ? t("proxy.takeover.persistedWarningsHint")
                    : t("proxy.takeover.persistedWarningsHintOffMode")}
              </p>
              {(!manageEnabled || !isFullMode) && (
                <Button asChild size="sm" variant="outline" className="h-7 text-xs">
                  <Link to="/settings/mihomo">{t("proxy.goMihomoSettings")}</Link>
                </Button>
              )}
            </div>
          </CardContent>
        </Card>
      )}

      {!manageEnabled && status && (
        <Card className="border-amber-500/50 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-600 mt-0.5 shrink-0" />
              <div className="space-y-1">
                <p className="text-sm font-medium">
                  {t("proxy.takeover.manageConfigDisabledTitle")}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t("proxy.takeover.manageConfigDisabledDesc")}
                </p>
              </div>
            </div>
            <Button asChild size="sm" variant="outline">
              <Link to="/settings/mihomo">{t("proxy.goMihomoSettings")}</Link>
            </Button>
          </CardContent>
        </Card>
      )}

      {/* 1. 导入向导与往返等价校验 */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Download className="w-4 h-4" />
              {t("proxy.takeover.importTitle")}
            </CardTitle>
            <CardDescription>{t("proxy.takeover.importDesc")}</CardDescription>
          </div>
          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={!manageEnabled || importMut.isPending}
                onClick={() => importMut.mutate()}
              >
                {importMut.isPending ? (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                ) : (
                  <Download className="w-4 h-4 mr-1.5" />
                )}
                {t("proxy.takeover.runImport")}
              </Button>
              {isFullMode ? (
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={modeMut.isPending}
                  onClick={() => modeMut.mutate("off")}
                >
                  {t("proxy.takeover.disableFullMode")}
                </Button>
              ) : (
                <Button
                  size="sm"
                  disabled={
                    !manageEnabled || !status?.can_enable_full || modeMut.isPending
                  }
                  onClick={() => modeMut.mutate("full")}
                >
                  <ShieldCheck className="w-4 h-4 mr-1.5" />
                  {t("proxy.takeover.enableFullMode")}
                </Button>
              )}
            </div>
          )}
        </CardHeader>

        <CardContent className="space-y-4">
          {isAdmin && (
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={stripForbidden}
                onChange={(e) => setStripForbidden(e.target.checked)}
                className="rounded border-border"
              />
              <span>{t("proxy.takeover.stripForbiddenOption")}</span>
            </label>
          )}

          {!latestImport ? (
            <p className="text-sm text-muted-foreground">
              {t("proxy.takeover.noImportYet")}
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3">
                <div className="flex items-center gap-2">
                  {latestImport.round_trip_ok ? (
                    <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />
                  ) : (
                    <XCircle className="w-5 h-5 text-destructive shrink-0" />
                  )}
                  <div>
                    <p className="text-sm font-medium">
                      {latestImport.round_trip_ok
                        ? t("proxy.takeover.roundTripPass")
                        : t("proxy.takeover.roundTripFail")}
                    </p>
                    <p className="text-xs text-muted-foreground font-mono">
                      {t("proxy.takeover.importedAt")}:{" "}
                      {latestImport.imported_at} · SHA:{" "}
                      {latestImport.source_sha256.slice(0, 12)}
                    </p>
                  </div>
                </div>
                <Badge
                  variant={
                    latestImport.round_trip_ok ? "default" : "destructive"
                  }
                >
                  {latestImport.round_trip_ok
                    ? t("proxy.takeover.equivalentBadge")
                    : t("proxy.takeover.blockedBadge")}
                </Badge>
              </div>

              {latestImport.round_trip_ok && !status?.can_enable_full && !isFullMode && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-xs text-amber-800 dark:text-amber-300">
                  <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
                  <span>{t("proxy.takeover.reimportRequiredAfterChange")}</span>
                </div>
              )}

              {/* 导入计数网格 */}
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
                {(
                  [
                    ["sources", latestImport.report.counts.sources],
                    ["manualNodes", latestImport.report.counts.manual_nodes],
                    ["groups", latestImport.report.counts.groups],
                    ["ruleProviders", latestImport.report.counts.rule_providers],
                    ["rules", latestImport.report.counts.rules],
                    ["managedRules", latestImport.report.counts.managed_rules],
                  ] as const
                ).map(([key, val]) => (
                  <div
                    key={key}
                    className="rounded-lg border bg-muted/30 px-3 py-2 text-center"
                  >
                    <div className="text-lg font-semibold tabular-nums">
                      {val}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {t(`proxy.takeover.counts.${key}`)}
                    </div>
                  </div>
                ))}
              </div>

              {latestImport.report.is_git_repo && (
                <div className="flex items-start gap-2 rounded-lg border border-blue-500/30 bg-blue-500/5 p-3 text-xs">
                  <Info className="w-4 h-4 text-blue-600 mt-0.5 shrink-0" />
                  <span>
                    {latestImport.report.git_repo_warning ||
                      t("proxy.takeover.gitRepoNotice")}
                  </span>
                </div>
              )}

              {/* 未引用文件与保留扩展字段 */}
              {(latestImport.report.unreferenced_files?.length ?? 0) > 0 && (
                <div className="rounded-lg border p-3 space-y-1">
                  <p className="text-xs font-medium">
                    {t("proxy.takeover.unreferencedFiles")}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {latestImport.report.unreferenced_files?.map((f) => (
                      <Badge key={f} variant="outline" className="font-mono text-xs">
                        {f}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {(latestImport.report.preserved_extra_fields?.length ?? 0) > 0 && (
                <div className="rounded-lg border p-3 space-y-1">
                  <p className="text-xs font-medium">
                    {t("proxy.takeover.preservedExtraFields")}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {latestImport.report.preserved_extra_fields?.map((f) => (
                      <Badge key={f} variant="secondary" className="font-mono text-xs">
                        {f}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* 不允许的往返差异（阻断开启 full 模式） */}
              {(latestImport.report.round_trip?.disallowed_diffs?.length ?? 0) >
                0 && (
                <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 space-y-2">
                  <p className="text-xs font-semibold text-destructive flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" />
                    {t("proxy.takeover.disallowedDiffsTitle")}
                  </p>
                  <div className="space-y-1.5">
                    {latestImport.report.round_trip?.disallowed_diffs?.map(
                      (d, idx) => (
                        <div
                          key={`${d.path}-${idx}`}
                          className="rounded border bg-background/80 p-2 text-xs space-y-0.5"
                        >
                          <div className="flex items-center gap-2">
                            <Badge variant="destructive" className="text-[10px]">
                              {d.kind}
                            </Badge>
                            <span className="font-mono font-medium">
                              {d.path}
                            </span>
                          </div>
                          <p className="text-muted-foreground">{d.message}</p>
                        </div>
                      ),
                    )}
                  </div>
                </div>
              )}

              {/* 允许的往返差异 */}
              {(latestImport.report.round_trip?.allowed_diffs?.length ?? 0) >
                0 && (
                <div className="rounded-lg border p-3 space-y-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    {t("proxy.takeover.allowedDiffsTitle")} (
                    {latestImport.report.round_trip?.allowed_diffs?.length})
                  </p>
                  <ul className="space-y-1 text-xs text-muted-foreground">
                    {latestImport.report.round_trip?.allowed_diffs?.map(
                      (d, idx) => (
                        <li key={`${d.path}-${idx}`} className="flex gap-2">
                          <Badge variant="outline" className="text-[10px] shrink-0">
                            {d.kind}
                          </Badge>
                          <span>
                            <code className="font-mono">{d.path}</code>:{" "}
                            {d.message}
                          </span>
                        </li>
                      ),
                    )}
                  </ul>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. 订阅自动应用设置 */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-4">
          <div className="space-y-1">
            <CardTitle className="text-base">
              {t("proxy.takeover.autoApplyTitle")}
            </CardTitle>
            <CardDescription>
              {t("proxy.takeover.autoApplyDesc")}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Label htmlFor="proxy-auto-apply-subs" className="text-xs">
              {status?.auto_apply_subscriptions
                ? t("common.enabled")
                : t("common.disabled")}
            </Label>
            <Switch
              id="proxy-auto-apply-subs"
              checked={Boolean(status?.auto_apply_subscriptions)}
              disabled={!isAdmin || !isFullMode || settingsMut.isPending}
              onCheckedChange={(checked) => settingsMut.mutate(checked)}
            />
          </div>
        </CardHeader>
        <CardContent>
          <div className="rounded-lg border bg-muted/30 p-3 space-y-1.5">
            <p className="text-xs font-medium">
              {t("proxy.takeover.d6ConditionsTitle")}
            </p>
            <ol className="list-decimal list-inside space-y-1 text-xs text-muted-foreground">
              <li>{t("proxy.takeover.d6Condition1")}</li>
              <li>{t("proxy.takeover.d6Condition2")}</li>
              <li>{t("proxy.takeover.d6Condition3")}</li>
            </ol>
          </div>
        </CardContent>
      </Card>

      {/* 3. 预览与 Apply */}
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
                disabled={!manageEnabled || previewMut.isPending}
                onClick={() => previewMut.mutate()}
              >
                {previewMut.isPending ? (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                ) : (
                  <Eye className="w-4 h-4 mr-1.5" />
                )}
                {t("proxy.takeover.generatePreview")}
              </Button>
              {preview && (
                <Button
                  size="sm"
                  disabled={!isFullMode || applyMut.isPending}
                  onClick={() => applyMut.mutate(preview.plan_id)}
                >
                  {applyMut.isPending ? (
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
                  onClick={() => setApplyWarnings([])}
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
                <Badge variant={preview.mode === "rollback" ? "secondary" : "default"}>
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

      {/* 4. Apply 历史与回滚 */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="w-4 h-4" />
            {t("proxy.takeover.snapshotsTitle")}
          </CardTitle>
          <CardDescription>
            {t("proxy.takeover.snapshotsDesc")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {snapshots.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("proxy.takeover.noSnapshots")}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("proxy.takeover.snapTime")}</TableHead>
                  <TableHead>{t("proxy.takeover.snapNote")}</TableHead>
                  <TableHead>{t("proxy.takeover.snapHash")}</TableHead>
                  {isAdmin && (
                    <TableHead className="text-right">
                      {t("common.actions")}
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {snapshots.map((sn) => (
                  <TableRow key={sn.id}>
                    <TableCell className="text-xs font-mono whitespace-nowrap">
                      {sn.applied_at || sn.created}
                    </TableCell>
                    <TableCell className="text-xs">{sn.note || "-"}</TableCell>
                    <TableCell className="text-xs font-mono text-muted-foreground">
                      {sn.content_hash.slice(0, 12)}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={!isFullMode || rollbackPreviewMut.isPending}
                            onClick={() =>
                              rollbackPreviewMut.mutate({
                                snapId: sn.id,
                                scope: "proxy_keys",
                              })
                            }
                          >
                            <RotateCcw className="w-3.5 h-3.5 mr-1" />
                            {t("proxy.takeover.rollbackProxyKeys")}
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={!isFullMode || rollbackPreviewMut.isPending}
                            onClick={() => {
                              setFullFileConfirmed(false);
                              setFullFileTargetSnap(sn);
                            }}
                          >
                            {t("proxy.takeover.rollbackFullFile")}
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* full_file 整文件回滚二次确认弹窗 */}
      <AlertDialog
        open={Boolean(fullFileTargetSnap)}
        onOpenChange={(open) => {
          if (!open) {
            setFullFileTargetSnap(null);
            setFullFileConfirmed(false);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2 text-destructive">
              <AlertTriangle className="w-5 h-5" />
              {t("proxy.takeover.fullFileConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3 text-sm">
                <p>{t("proxy.takeover.fullFileConfirmDesc")}</p>
                <label className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-xs text-foreground cursor-pointer">
                  <input
                    type="checkbox"
                    checked={fullFileConfirmed}
                    onChange={(e) => setFullFileConfirmed(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>{t("proxy.takeover.fullFileConfirmCheckbox")}</span>
                </label>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!fullFileConfirmed || rollbackPreviewMut.isPending}
              onClick={(e) => {
                e.preventDefault();
                if (!fullFileTargetSnap || !fullFileConfirmed) return;
                rollbackPreviewMut.mutate({
                  snapId: fullFileTargetSnap.id,
                  scope: "full_file",
                });
              }}
            >
              {t("proxy.takeover.fullFileConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ProxyTakeoverPage;
