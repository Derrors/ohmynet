import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  KeyRound,
  Link2,
  Loader2,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Smartphone,
  Trash2,
} from "lucide-react";
import {
  buildDeviceSubURL,
  createDeviceSubscription,
  deleteDeviceSubscription,
  detectSubAccessIssue,
  listDeviceSubscriptions,
  previewDeviceSubscription,
  rotateDeviceSubscription,
  updateDeviceSubscription,
  type DeviceSubFormat,
  type DeviceSubscriptionDTO,
  type DeviceSubscriptionInput,
  type DeviceSubscriptionPreviewResponse,
} from "@/lib/proxy-api";
import { copyToClipboard } from "@/lib/clipboard";
import { formatApiError } from "@/lib/format-api-error";
import { useManagedDevices } from "@/lib/use-devices";
import { formatTimestamp } from "@/lib/utils";
import { QrCodeSvg } from "@/components/common/qr-code-svg";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
import {
  DEFAULT_FORBIDDEN_TEMPLATE_KEYS,
  validateDeviceTemplateClient,
} from "./device-template-validation";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const NO_DEVICE_VALUE = "__none__";

interface RevealedTokenModalState {
  name: string;
  token: string;
  isRotated: boolean;
}

const copyText = copyToClipboard;

export function ProxySubscriptionsPage() {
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
  const [name, setName] = useState("");
  const [deviceId, setDeviceId] = useState(NO_DEVICE_VALUE);
  const [format, setFormat] = useState<DeviceSubFormat>("mihomo_profile");
  const [enabled, setEnabled] = useState(true);
  const [updateIntervalHours, setUpdateIntervalHours] = useState("24");
  const [includeUpstreamUrls, setIncludeUpstreamUrls] = useState(false);
  const [includeGroups, setIncludeGroups] = useState<string[]>([]);
  const [excludePoliciesText, setExcludePoliciesText] = useState("");
  const [template, setTemplate] = useState("");
  const [formError, setFormError] = useState("");

  // One-time token + QR dialog state (cleared immediately on close)
  const [revealed, setRevealed] = useState<RevealedTokenModalState | null>(
    null,
  );
  const [copiedUrl, setCopiedUrl] = useState(false);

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

  const templateIssues = useMemo(
    () =>
      format === "mihomo_profile"
        ? validateDeviceTemplateClient(template, forbiddenKeys)
        : [],
    [format, template, forbiddenKeys],
  );

  const invalidateSubs = () => {
    void qc.invalidateQueries({
      queryKey: ["proxy", "device-subscriptions", instanceId],
    });
    void qc.invalidateQueries({ queryKey: ["proxy", "device-linked-subs"] });
  };

  const openCreate = () => {
    setEditing(null);
    setName("");
    setDeviceId(NO_DEVICE_VALUE);
    setFormat("mihomo_profile");
    setEnabled(true);
    setUpdateIntervalHours("24");
    setIncludeUpstreamUrls(false);
    setIncludeGroups([]);
    setExcludePoliciesText("");
    setTemplate(defaultTemplate);
    setFormError("");
    setFormOpen(true);
  };

  const openEdit = (sub: DeviceSubscriptionDTO) => {
    setEditing(sub);
    setName(sub.name);
    setDeviceId(sub.device || NO_DEVICE_VALUE);
    setFormat(sub.format);
    setEnabled(sub.enabled);
    setUpdateIntervalHours(String(sub.update_interval_hours || 24));
    setIncludeUpstreamUrls(Boolean(sub.include_upstream_urls));
    setIncludeGroups(sub.include_groups ?? []);
    setExcludePoliciesText((sub.exclude_rules_with_policies ?? []).join(", "));
    setTemplate(sub.template ?? "");
    setFormError("");
    setFormOpen(true);
  };

  const buildInputPayload = (): DeviceSubscriptionInput | null => {
    const cleanName = name.trim();
    if (!cleanName) {
      setFormError(t("proxy.subscriptions.form.nameRequired"));
      return null;
    }
    const interval = Number(updateIntervalHours);
    if (!Number.isInteger(interval) || interval < 1 || interval > 720) {
      setFormError(t("proxy.subscriptions.form.intervalInvalid"));
      return null;
    }
    if (templateIssues.length > 0) {
      setFormError(t("proxy.subscriptions.form.templateInvalid"));
      return null;
    }
    const excludePolicies = excludePoliciesText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      name: cleanName,
      device: deviceId === NO_DEVICE_VALUE ? "" : deviceId,
      enabled,
      format,
      template: format === "mihomo_profile" ? template : "",
      include_upstream_urls: includeUpstreamUrls,
      include_groups: format === "mihomo_profile" ? includeGroups : [],
      exclude_rules_with_policies:
        format === "mihomo_profile" ? excludePolicies : [],
      update_interval_hours: interval,
    };
  };

  const createMut = useMutation({
    mutationFn: (payload: DeviceSubscriptionInput) =>
      createDeviceSubscription(instanceId, payload),
    onSuccess: (res) => {
      setFormOpen(false);
      invalidateSubs();
      setCopiedUrl(false);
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
      setCopiedUrl(false);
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

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const payload = buildInputPayload();
    if (!payload) return;
    if (editing) {
      updateMut.mutate({ subId: editing.id, payload });
    } else {
      createMut.mutate(payload);
    }
  };

  const toggleGroupSelection = (groupName: string) => {
    setIncludeGroups((prev) =>
      prev.includes(groupName)
        ? prev.filter((g) => g !== groupName)
        : [...prev, groupName],
    );
  };

  const revealedUrl = revealed ? buildDeviceSubURL(revealed.token) : "";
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

      {/* 新建 / 编辑设备订阅弹窗 */}
      <Dialog open={formOpen} onOpenChange={setFormOpen}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("proxy.subscriptions.editTitle")
                : t("proxy.subscriptions.createTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.subscriptions.form.desc")}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleFormSubmit} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="sub-name">
                  {t("proxy.subscriptions.form.name")}
                </Label>
                <Input
                  id="sub-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("proxy.subscriptions.form.namePlaceholder")}
                  maxLength={128}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="sub-device">
                  {t("proxy.subscriptions.form.device")}
                </Label>
                <Select value={deviceId} onValueChange={setDeviceId}>
                  <SelectTrigger id="sub-device">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={NO_DEVICE_VALUE}>
                      {t("proxy.subscriptions.form.noDevice")}
                    </SelectItem>
                    {devices.map((dev) => (
                      <SelectItem key={dev.id} value={dev.id}>
                        {dev.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
              <div className="space-y-1.5">
                <Label htmlFor="sub-format">
                  {t("proxy.subscriptions.form.format")}
                </Label>
                <Select
                  value={format}
                  onValueChange={(v) => setFormat(v as DeviceSubFormat)}
                >
                  <SelectTrigger id="sub-format">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="mihomo_profile">
                      {t("proxy.subscriptions.formats.mihomo_profile")}
                    </SelectItem>
                    <SelectItem value="mihomo_provider">
                      {t("proxy.subscriptions.formats.mihomo_provider")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="sub-interval">
                  {t("proxy.subscriptions.form.updateInterval")}
                </Label>
                <Input
                  id="sub-interval"
                  type="number"
                  min={1}
                  max={720}
                  value={updateIntervalHours}
                  onChange={(e) => setUpdateIntervalHours(e.target.value)}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border px-3 h-9">
                <Label htmlFor="sub-enabled" className="text-xs cursor-pointer">
                  {t("proxy.subscriptions.form.enabled")}
                </Label>
                <Switch
                  id="sub-enabled"
                  checked={enabled}
                  onCheckedChange={setEnabled}
                />
              </div>
            </div>

            {/* include_upstream_urls 开关与明确安全提示 */}
            <div className="rounded-lg border p-3 space-y-2">
              <div className="flex items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <Label
                    htmlFor="sub-include-upstream"
                    className="text-sm font-medium cursor-pointer"
                  >
                    {t("proxy.subscriptions.form.includeUpstreamUrls")}
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.form.includeUpstreamUrlsDesc")}
                  </p>
                </div>
                <Switch
                  id="sub-include-upstream"
                  checked={includeUpstreamUrls}
                  onCheckedChange={setIncludeUpstreamUrls}
                />
              </div>

              {includeUpstreamUrls && (
                <div className="flex items-start gap-2 rounded-md border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200">
                  <ShieldAlert className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
                  <span>
                    {t("proxy.subscriptions.form.includeUpstreamWarning")}
                  </span>
                </div>
              )}
            </div>

            {format === "mihomo_profile" && (
              <>
                {/* include_groups 选择 */}
                <div className="space-y-1.5">
                  <Label>{t("proxy.subscriptions.form.includeGroups")}</Label>
                  <p className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.form.includeGroupsHint")}
                  </p>
                  {deployedGroups.length > 0 ? (
                    <div className="flex flex-wrap gap-2 pt-1">
                      {deployedGroups.map((g) => {
                        const checked = includeGroups.includes(g);
                        return (
                          <button
                            key={g}
                            type="button"
                            onClick={() => toggleGroupSelection(g)}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors ${
                              checked
                                ? "border-primary bg-primary/10 text-primary font-medium"
                                : "border-border bg-background text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            {checked && <Check className="w-3 h-3" />}
                            {g}
                          </button>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground italic">
                      {t("proxy.subscriptions.form.noDeployedGroups")}
                    </p>
                  )}
                </div>

                {/* exclude_rules_with_policies */}
                <div className="space-y-1.5">
                  <Label htmlFor="sub-exclude-policies">
                    {t("proxy.subscriptions.form.excludePolicies")}
                  </Label>
                  <Input
                    id="sub-exclude-policies"
                    value={excludePoliciesText}
                    onChange={(e) => setExcludePoliciesText(e.target.value)}
                    placeholder={t(
                      "proxy.subscriptions.form.excludePoliciesPlaceholder",
                    )}
                  />
                </div>

                {/* 模板编辑器 + 实时校验提示 */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="sub-template">
                      {t("proxy.subscriptions.form.template")}
                    </Label>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs gap-1"
                      onClick={() => setTemplate(defaultTemplate)}
                    >
                      <RotateCcw className="w-3 h-3" />
                      {t("proxy.subscriptions.form.resetTemplate")}
                    </Button>
                  </div>
                  <textarea
                    id="sub-template"
                    rows={10}
                    value={template}
                    onChange={(e) => setTemplate(e.target.value)}
                    spellCheck={false}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                  <p className="text-[11px] text-muted-foreground">
                    {t("proxy.subscriptions.form.forbiddenKeysHint", {
                      keys: forbiddenKeys.join(", "),
                    })}
                  </p>

                  {templateIssues.length > 0 && (
                    <div
                      role="alert"
                      className="rounded-md border border-destructive/50 bg-destructive/10 p-2.5 space-y-1 text-xs text-destructive"
                    >
                      <div className="font-medium flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        {t("proxy.subscriptions.form.templateValidationTitle")}
                      </div>
                      <ul className="list-disc list-inside space-y-0.5 font-mono text-[11px]">
                        {templateIssues.map((iss, idx) => (
                          <li key={`${iss.kind}-${idx}`}>
                            {t(`proxy.subscriptions.form.issue.${iss.kind}`, {
                              detail: iss.detail,
                            })}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </>
            )}

            {formError && (
              <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                {formError}
              </div>
            )}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setFormOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                disabled={isSaving || templateIssues.length > 0}
              >
                {isSaving && (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                )}
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* 一次性 Token + 纯前端二维码弹窗 */}
      <Dialog
        open={Boolean(revealed)}
        onOpenChange={(open) => {
          if (!open) {
            setRevealed(null);
            setCopiedUrl(false);
          }
        }}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {revealed?.isRotated
                ? t("proxy.subscriptions.tokenModal.rotatedTitle")
                : t("proxy.subscriptions.tokenModal.createdTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.subscriptions.tokenModal.desc", {
                name: revealed?.name ?? "",
              })}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200">
              <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
              <span>{t("proxy.subscriptions.tokenModal.onceWarning")}</span>
            </div>

            {subAccessWarning && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200">
                <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
                <span>{subAccessWarning}</span>
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="revealed-sub-url">
                {t("proxy.subscriptions.tokenModal.urlLabel")}
              </Label>
              <div className="flex gap-2">
                <Input
                  id="revealed-sub-url"
                  readOnly
                  value={revealedUrl}
                  className="font-mono text-xs"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="shrink-0 gap-1.5"
                  onClick={() => {
                    void copyText(revealedUrl).then((ok) => {
                      if (ok) {
                        setCopiedUrl(true);
                        toast.success(
                          t("proxy.subscriptions.tokenModal.copied"),
                        );
                      }
                    });
                  }}
                >
                  {copiedUrl ? (
                    <Check className="w-3.5 h-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  {copiedUrl
                    ? t("proxy.subscriptions.tokenModal.copied")
                    : t("proxy.subscriptions.tokenModal.copy")}
                </Button>
              </div>
            </div>

            <div className="flex flex-col items-center justify-center gap-2 rounded-xl border bg-white p-4">
              <QrCodeSvg
                value={revealedUrl}
                size={196}
                title={t("proxy.subscriptions.tokenModal.qrTitle")}
              />
              <span className="text-xs text-zinc-600">
                {t("proxy.subscriptions.tokenModal.qrHint")}
              </span>
            </div>
          </div>

          <DialogFooter>
            <Button
              type="button"
              onClick={() => {
                setRevealed(null);
                setCopiedUrl(false);
              }}
            >
              {t("proxy.subscriptions.tokenModal.closeConfirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 生成预览弹窗（脱敏 YAML + 上游 URL / 空组 / 漂移告警） */}
      <Dialog open={previewOpen} onOpenChange={setPreviewOpen}>
        <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {t("proxy.subscriptions.previewModal.title", {
                name: previewTargetName,
              })}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.subscriptions.previewModal.desc")}
            </DialogDescription>
          </DialogHeader>

          {previewMut.isPending ? (
            <div className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span className="text-sm">{t("app.loading")}</span>
            </div>
          ) : previewError ? (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
              {previewError}
            </div>
          ) : previewData ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                  <div className="text-lg font-semibold tabular-nums">
                    {previewData.inline_proxy_count}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.previewModal.inlineProxies")}
                  </div>
                </div>
                <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                  <div className="text-lg font-semibold tabular-nums">
                    {previewData.kept_provider_count}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.previewModal.keptProviders")}
                  </div>
                </div>
                <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                  <div className="text-lg font-semibold tabular-nums">
                    {previewData.group_count}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.previewModal.groups")}
                  </div>
                </div>
                <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                  <div className="text-lg font-semibold tabular-nums">
                    {previewData.rule_count}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {t("proxy.subscriptions.previewModal.rules")}
                  </div>
                </div>
              </div>

              {(previewData.warnings?.length ?? 0) > 0 && (
                <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-1.5">
                  <div className="text-xs font-medium text-amber-900 dark:text-amber-200 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                    {t("proxy.subscriptions.previewModal.warningsTitle", {
                      count: previewData.warnings.length,
                    })}
                  </div>
                  <ul className="space-y-1 text-xs text-amber-900 dark:text-amber-200">
                    {previewData.warnings.map((w, idx) => {
                      const unreachableRules =
                        w.code === "rule_unreachable_after_match" &&
                        Array.isArray(w.detail?.rules)
                          ? (w.detail.rules as string[])
                          : null;
                      return (
                        <li key={`${w.code}-${idx}`} className="flex gap-2">
                          <Badge
                            variant="outline"
                            className="text-[10px] shrink-0 border-amber-500/40 h-fit"
                          >
                            {w.code}
                          </Badge>
                          {unreachableRules ? (
                            <div className="space-y-0.5">
                              <span>
                                {t(
                                  "proxy.subscriptions.previewModal.unreachableAfterMatchLabel",
                                )}
                              </span>
                              <ul className="list-disc list-inside font-mono">
                                {unreachableRules.map((ruleLine, ri) => (
                                  <li key={ri}>{ruleLine}</li>
                                ))}
                              </ul>
                            </div>
                          ) : (
                            <span>{w.message}</span>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-xs text-muted-foreground">
                  {t("proxy.subscriptions.previewModal.redactedNotice")}
                </div>
                <pre
                  onCopy={(e) => {
                    e.preventDefault();
                    toast.info(t("proxy.takeover.redactedNoCopyHint"));
                  }}
                  className="rounded-lg border bg-muted/40 p-3 font-mono text-xs overflow-x-auto max-h-[380px] select-none whitespace-pre"
                >
                  {previewData.redacted_yaml}
                </pre>
              </div>
            </div>
          ) : null}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setPreviewOpen(false)}
            >
              {t("common.close")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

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
