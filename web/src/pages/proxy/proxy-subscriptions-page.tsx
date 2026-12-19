import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  AlertTriangle,
  Eye,
  KeyRound,
  Link2,
  Loader2,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  Smartphone,
  Trash2,
} from "lucide-react";
import {
  createDeviceSubscription,
  deleteDeviceSubscription,
  detectSubAccessIssue,
  listDeviceSubscriptions,
  previewDeviceSubscription,
  rotateDeviceSubscription,
  updateDeviceSubscription,
  type DeviceSubscriptionDTO,
  type DeviceSubscriptionInput,
  type DeviceSubscriptionPreviewResponse,
} from "@/lib/api/proxy-subscription-api";
import { formatApiError } from "@/lib/format-api-error";
import { useManagedDevices } from "@/lib/hooks/use-devices";
import { formatTimestamp } from "@/lib/utils";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
import { DEFAULT_FORBIDDEN_TEMPLATE_KEYS } from "./device-template-validation";
import { useProxyContext } from "./proxy-context";
import {
  ProxySubscriptionFormDialog,
  ProxySubscriptionPreviewDialog,
  ProxySubscriptionTokenDialog,
  type RevealedTokenModalState,
} from "./proxy-subscription-dialogs";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

function ProxySubscriptionsPage() {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const { instanceId, isAdmin } = useProxyContext();

  // 注意：后端 proxy_device_subscriptions 更新走定向 SQL，不推送 PocketBase realtime；
  // 列表通过 TanStack Query 失效与手动刷新保持最新。
  const subsQuery = useQuery({
    queryKey: ["proxy", "device-subscriptions", instanceId],
    queryFn: () => listDeviceSubscriptions(instanceId),
    enabled: Boolean(instanceId) && isAdmin,
  });

  const { devices } = useManagedDevices(isAdmin);

  // Create / Edit Dialog state
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<DeviceSubscriptionDTO | null>(null);
  const [formError, setFormError] = useState("");

  // One-time token + QR dialog state (cleared immediately on close)
  const [revealed, setRevealed] = useState<RevealedTokenModalState | null>(
    null,
  );

  // Preview dialog state
  const [previewTargetName, setPreviewTargetName] = useState("");
  const [previewData, setPreviewData] =
    useState<DeviceSubscriptionPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [previewOpen, setPreviewOpen] = useState(false);

  // Rotate / Delete confirm dialogs
  const [rotatingSub, setRotatingSub] = useState<DeviceSubscriptionDTO | null>(
    null,
  );
  const [deletingSub, setDeletingSub] = useState<DeviceSubscriptionDTO | null>(
    null,
  );

  const data = subsQuery.data;
  const items = data?.items ?? [];
  const deployedGroups = data?.deployed_groups ?? [];
  const forbiddenKeys = useMemo(
    () => data?.forbidden_template_keys ?? DEFAULT_FORBIDDEN_TEMPLATE_KEYS,
    [data?.forbidden_template_keys],
  );
  const defaultTemplate = data?.default_template ?? "";

  const invalidateSubs = () => {
    void qc.invalidateQueries({
      queryKey: ["proxy", "device-subscriptions", instanceId],
    });
    void qc.invalidateQueries({ queryKey: ["proxy", "device-linked-subs"] });
  };

  const openCreate = () => {
    setEditing(null);
    setFormError("");
    setFormOpen(true);
  };

  const openEdit = (sub: DeviceSubscriptionDTO) => {
    setEditing(sub);
    setFormError("");
    setFormOpen(true);
  };

  const createMut = useMutation({
    mutationFn: (payload: DeviceSubscriptionInput) =>
      createDeviceSubscription(instanceId, payload),
    onSuccess: (res) => {
      setFormOpen(false);
      invalidateSubs();
      setRevealed({ name: res.name, token: res.token, isRotated: false });
      toast.success(t("proxy.subscriptions.createdToast"));
    },
    onError: (err: unknown) => {
      setFormError(formatApiError(t, err));
    },
  });

  const updateMut = useMutation({
    mutationFn: ({
      subId,
      payload,
    }: {
      subId: string;
      payload: DeviceSubscriptionInput;
    }) => updateDeviceSubscription(subId, payload),
    onSuccess: () => {
      setFormOpen(false);
      invalidateSubs();
      toast.success(t("proxy.subscriptions.updatedToast"));
    },
    onError: (err: unknown) => {
      setFormError(formatApiError(t, err));
    },
  });

  const toggleEnabledMut = useMutation({
    mutationFn: ({
      sub,
      nextEnabled,
    }: {
      sub: DeviceSubscriptionDTO;
      nextEnabled: boolean;
    }) =>
      updateDeviceSubscription(sub.id, {
        name: sub.name,
        device: sub.device || "",
        enabled: nextEnabled,
        format: sub.format,
        template: sub.template ?? "",
        include_upstream_urls: sub.include_upstream_urls,
        include_groups: sub.include_groups ?? [],
        exclude_rules_with_policies: sub.exclude_rules_with_policies ?? [],
        update_interval_hours: sub.update_interval_hours || 24,
      }),
    onSuccess: () => {
      invalidateSubs();
      toast.success(t("proxy.subscriptions.updatedToast"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const rotateMut = useMutation({
    mutationFn: (sub: DeviceSubscriptionDTO) => rotateDeviceSubscription(sub.id),
    onSuccess: (res) => {
      setRotatingSub(null);
      invalidateSubs();
      setRevealed({ name: res.name, token: res.token, isRotated: true });
      toast.success(t("proxy.subscriptions.rotatedToast"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const deleteMut = useMutation({
    mutationFn: (subId: string) => deleteDeviceSubscription(subId),
    onSuccess: () => {
      setDeletingSub(null);
      invalidateSubs();
      toast.success(t("proxy.subscriptions.deletedToast"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const previewMut = useMutation({
    mutationFn: ({
      subId,
      subName,
    }: {
      subId: string;
      subName: string;
    }) => {
      setPreviewTargetName(subName);
      setPreviewData(null);
      setPreviewError("");
      setPreviewOpen(true);
      return previewDeviceSubscription(subId);
    },
    onSuccess: (res) => {
      setPreviewData(res);
    },
    onError: (err: unknown) => {
      setPreviewError(formatApiError(t, err));
    },
  });

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const handleFormSubmit = (
    payload: DeviceSubscriptionInput,
    editingId: string | null,
  ) => {
    if (editingId) {
      updateMut.mutate({ subId: editingId, payload });
    } else {
      createMut.mutate(payload);
    }
  };

  const isSaving = createMut.isPending || updateMut.isPending;
  const subAccessIssue = detectSubAccessIssue(
    window.location,
    data?.via_ingress,
  );
  const subAccessWarning =
    subAccessIssue === "ingress"
      ? t("proxy.subscriptions.unusableIngressWarning")
      : subAccessIssue === "loopback"
        ? t("proxy.subscriptions.unusableLoopbackWarning")
        : "";

  return (
    <div className="space-y-4">
      {subAccessWarning && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-amber-500/50 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200"
        >
          <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
          <span>{subAccessWarning}</span>
        </div>
      )}

      {/* 状态提示条：非 full / 尚未 Apply / 模板或已部署配置漂移 */}
      {data && data.proxy_mode !== "full" && (
        <Card className="border-amber-500/50 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-2.5 text-sm">
              <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
              <span>{t("proxy.subscriptions.requiresFullMode")}</span>
            </div>
            <Button asChild size="sm" variant="outline">
              <Link to={`/proxy/takeover?instance=${encodeURIComponent(instanceId)}`}>
                {t("proxy.subscriptions.goTakeover")}
              </Link>
            </Button>
          </CardContent>
        </Card>
      )}

      {data && data.proxy_mode === "full" && !data.has_deployed_artifact && (
        <Card className="border-amber-500/50 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-2.5 text-sm">
              <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
              <span>{t("proxy.subscriptions.needsApplyHint")}</span>
            </div>
            <Button asChild size="sm" variant="outline">
              <Link to={`/proxy/takeover?instance=${encodeURIComponent(instanceId)}`}>
                {t("proxy.subscriptions.goTakeover")}
              </Link>
            </Button>
          </CardContent>
        </Card>
      )}

      {data?.drift_warning && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/50 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200">
          <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
          <span>{data.drift_warning}</span>
        </div>
      )}

      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-3">
          <div>
            <CardTitle className="text-base flex items-center gap-2">
              <QrCode className="w-4 h-4 text-primary" />
              {t("proxy.subscriptions.title")} ({items.length})
            </CardTitle>
            <CardDescription>{t("proxy.subscriptions.desc")}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => void subsQuery.refetch()}
              disabled={subsQuery.isFetching}
              className="gap-1.5"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${subsQuery.isFetching ? "animate-spin" : ""}`}
              />
              {t("common.refresh")}
            </Button>
            <Button size="sm" onClick={openCreate} className="gap-1.5">
              <Plus className="w-4 h-4" />
              {t("proxy.subscriptions.create")}
            </Button>
          </div>
        </CardHeader>

        <CardContent>
          {subsQuery.isLoading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span className="text-sm">{t("app.loading")}</span>
            </div>
          ) : subsQuery.error ? (
            <div className="py-8 text-center text-sm text-destructive">
              {formatApiError(t, subsQuery.error)}
            </div>
          ) : items.length === 0 ? (
            <div className="py-12 text-center space-y-2">
              <Link2 className="w-10 h-10 mx-auto text-muted-foreground/40" />
              <p className="text-sm font-medium">
                {t("proxy.subscriptions.empty")}
              </p>
              <p className="text-xs text-muted-foreground max-w-md mx-auto">
                {t("proxy.subscriptions.emptyHint")}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("proxy.subscriptions.colName")}</TableHead>
                    <TableHead>{t("proxy.subscriptions.colDevice")}</TableHead>
                    <TableHead>{t("proxy.subscriptions.colFormat")}</TableHead>
                    <TableHead>
                      {t("proxy.subscriptions.colLastFetch")}
                    </TableHead>
                    <TableHead>
                      {t("proxy.subscriptions.colFetchCount")}
                    </TableHead>
                    <TableHead>{t("proxy.subscriptions.colStatus")}</TableHead>
                    <TableHead className="text-right">
                      {t("common.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((sub) => (
                    <TableRow key={sub.id}>
                      <TableCell>
                        <div className="font-medium">{sub.name}</div>
                        <div className="flex flex-wrap items-center gap-1.5 mt-0.5">
                          <Badge
                            variant="outline"
                            className="font-mono text-[10px] px-1.5 py-0"
                          >
                            {sub.token_prefix}…
                          </Badge>
                          {sub.include_upstream_urls && (
                            <Badge
                              variant="outline"
                              className="text-[10px] px-1.5 py-0 border-amber-500/50 text-amber-700 dark:text-amber-300"
                            >
                              {t("proxy.subscriptions.upstreamEnabledBadge")}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        {sub.device_name ? (
                          <span className="inline-flex items-center gap-1">
                            <Smartphone className="w-3.5 h-3.5 text-muted-foreground" />
                            {sub.device_name}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-xs">
                          {t(`proxy.subscriptions.formats.${sub.format}`)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground font-mono">
                        {sub.last_fetched_at ? (
                          <div>
                            <div>
                              {formatTimestamp(sub.last_fetched_at, locale)}
                            </div>
                            {sub.last_fetched_ip && (
                              <div className="text-[11px]">
                                {sub.last_fetched_ip}
                              </div>
                            )}
                          </div>
                        ) : (
                          t("proxy.subscriptions.neverFetched")
                        )}
                      </TableCell>
                      <TableCell className="tabular-nums text-xs">
                        {sub.fetch_count}
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={sub.enabled}
                          disabled={toggleEnabledMut.isPending}
                          aria-label={t("proxy.subscriptions.toggleEnabledAria", {
                            name: sub.name,
                          })}
                          onCheckedChange={(checked) =>
                            toggleEnabledMut.mutate({
                              sub,
                              nextEnabled: checked,
                            })
                          }
                        />
                      </TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-xs gap-1"
                            onClick={() =>
                              previewMut.mutate({
                                subId: sub.id,
                                subName: sub.name,
                              })
                            }
                          >
                            <Eye className="w-3.5 h-3.5" />
                            {t("proxy.subscriptions.preview")}
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7"
                            aria-label={t("common.edit")}
                            onClick={() => openEdit(sub)}
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7"
                            aria-label={t("proxy.subscriptions.rotate")}
                            title={t("proxy.subscriptions.rotate")}
                            onClick={() => setRotatingSub(sub)}
                          >
                            <KeyRound className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7 text-destructive hover:text-destructive"
                            aria-label={t("common.delete")}
                            onClick={() => setDeletingSub(sub)}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <ProxySubscriptionFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        editing={editing}
        devices={devices}
        deployedGroups={deployedGroups}
        forbiddenKeys={forbiddenKeys}
        defaultTemplate={defaultTemplate}
        isSaving={isSaving}
        submitError={formError}
        onClearSubmitError={() => setFormError("")}
        onSubmit={handleFormSubmit}
      />

      <ProxySubscriptionTokenDialog
        revealed={revealed}
        subAccessWarning={subAccessWarning}
        onClose={() => setRevealed(null)}
      />

      <ProxySubscriptionPreviewDialog
        open={previewOpen}
        onOpenChange={setPreviewOpen}
        targetName={previewTargetName}
        isPending={previewMut.isPending}
        error={previewError}
        data={previewData}
      />

      {/* 轮换 Token 确认弹窗 */}
      <AlertDialog
        open={Boolean(rotatingSub)}
        onOpenChange={(open) => {
          if (!open) setRotatingSub(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.subscriptions.rotateConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.subscriptions.rotateConfirmDesc", {
                name: rotatingSub?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                if (rotatingSub) rotateMut.mutate(rotatingSub);
              }}
            >
              {rotateMut.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("proxy.subscriptions.rotateConfirmAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 删除订阅确认弹窗 */}
      <AlertDialog
        open={Boolean(deletingSub)}
        onOpenChange={(open) => {
          if (!open) setDeletingSub(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.subscriptions.deleteConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.subscriptions.deleteConfirmDesc", {
                name: deletingSub?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                if (deletingSub) deleteMut.mutate(deletingSub.id);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleteMut.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ProxySubscriptionsPage;
