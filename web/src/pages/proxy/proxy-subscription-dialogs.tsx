import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  AlertTriangle,
  Check,
  Copy,
  Loader2,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import {
  buildDeviceSubURL,
  type DeviceSubFormat,
  type DeviceSubscriptionDTO,
  type DeviceSubscriptionInput,
  type DeviceSubscriptionPreviewResponse,
} from "@/lib/api/proxy-subscription-api";
import { copyToClipboard } from "@/lib/clipboard";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import { QrCodeSvg } from "@/components/common/qr-code-svg";
import {
  DEFAULT_FORBIDDEN_TEMPLATE_KEYS,
  validateDeviceTemplateClient,
} from "./device-template-validation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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

const NO_DEVICE_VALUE = "__none__";

export interface RevealedTokenModalState {
  name: string;
  token: string;
  isRotated: boolean;
}

interface ProxySubscriptionFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: DeviceSubscriptionDTO | null;
  devices: DeviceDTO[];
  deployedGroups: string[];
  forbiddenKeys: string[];
  defaultTemplate: string;
  isSaving: boolean;
  submitError: string;
  onClearSubmitError: () => void;
  onSubmit: (payload: DeviceSubscriptionInput, editingId: string | null) => void;
}

export function ProxySubscriptionFormDialog({
  open,
  onOpenChange,
  editing,
  devices,
  deployedGroups,
  forbiddenKeys,
  defaultTemplate,
  isSaving,
  submitError,
  onClearSubmitError,
  onSubmit,
}: ProxySubscriptionFormDialogProps) {
  const { t } = useTranslation();

  const [name, setName] = useState("");
  const [deviceId, setDeviceId] = useState(NO_DEVICE_VALUE);
  const [format, setFormat] = useState<DeviceSubFormat>("mihomo_profile");
  const [enabled, setEnabled] = useState(true);
  const [updateIntervalHours, setUpdateIntervalHours] = useState("24");
  const [includeUpstreamUrls, setIncludeUpstreamUrls] = useState(false);
  const [includeGroups, setIncludeGroups] = useState<string[]>([]);
  const [excludePoliciesText, setExcludePoliciesText] = useState("");
  const [template, setTemplate] = useState("");
  const [localError, setLocalError] = useState("");

  const editingId = editing?.id ?? null;
  const editingRef = useRef(editing);
  editingRef.current = editing;
  const defaultTemplateRef = useRef(defaultTemplate);
  defaultTemplateRef.current = defaultTemplate;
  const wasOpenRef = useRef(false);
  const prevEditingIdRef = useRef<string | null>(null);
  const templateTouchedRef = useRef(false);

  // 仅在弹窗打开或切换编辑对象时初始化表单；避免默认模板迟到或对象引用刷新抹掉用户输入草稿
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      prevEditingIdRef.current = null;
      templateTouchedRef.current = false;
      return;
    }
    if (wasOpenRef.current && prevEditingIdRef.current === editingId) {
      return;
    }
    wasOpenRef.current = true;
    prevEditingIdRef.current = editingId;
    templateTouchedRef.current = false;
    setLocalError("");
    const currentEditing = editingRef.current;
    if (currentEditing) {
      setName(currentEditing.name);
      setDeviceId(currentEditing.device || NO_DEVICE_VALUE);
      setFormat(currentEditing.format);
      setEnabled(currentEditing.enabled);
      setUpdateIntervalHours(String(currentEditing.update_interval_hours || 24));
      setIncludeUpstreamUrls(Boolean(currentEditing.include_upstream_urls));
      setIncludeGroups(currentEditing.include_groups ?? []);
      setExcludePoliciesText(
        (currentEditing.exclude_rules_with_policies ?? []).join(", "),
      );
      setTemplate(currentEditing.template ?? "");
    } else {
      setName("");
      setDeviceId(NO_DEVICE_VALUE);
      setFormat("mihomo_profile");
      setEnabled(true);
      setUpdateIntervalHours("24");
      setIncludeUpstreamUrls(false);
      setIncludeGroups([]);
      setExcludePoliciesText("");
      setTemplate(defaultTemplateRef.current);
    }
  }, [open, editingId]);

  // 默认模板异步迟到时，仅在新建且用户尚未修改模板且当前为空时补填，绝不触碰名称等已填草稿
  useEffect(() => {
    if (!open || editingId !== null || !defaultTemplate) return;
    if (templateTouchedRef.current) return;
    setTemplate((prev) => (prev === "" ? defaultTemplate : prev));
  }, [open, editingId, defaultTemplate]);

  const effectiveForbiddenKeys = useMemo(
    () =>
      forbiddenKeys.length > 0
        ? forbiddenKeys
        : DEFAULT_FORBIDDEN_TEMPLATE_KEYS,
    [forbiddenKeys],
  );

  const templateIssues = useMemo(
    () =>
      format === "mihomo_profile"
        ? validateDeviceTemplateClient(template, effectiveForbiddenKeys)
        : [],
    [format, template, effectiveForbiddenKeys],
  );

  const toggleGroupSelection = (groupName: string) => {
    setIncludeGroups((prev) =>
      prev.includes(groupName)
        ? prev.filter((g) => g !== groupName)
        : [...prev, groupName],
    );
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError("");
    onClearSubmitError();

    const cleanName = name.trim();
    if (!cleanName) {
      setLocalError(t("proxy.subscriptions.form.nameRequired"));
      return;
    }
    const interval = Number(updateIntervalHours);
    if (!Number.isInteger(interval) || interval < 1 || interval > 720) {
      setLocalError(t("proxy.subscriptions.form.intervalInvalid"));
      return;
    }
    if (templateIssues.length > 0) {
      setLocalError(t("proxy.subscriptions.form.templateInvalid"));
      return;
    }
    const excludePolicies = excludePoliciesText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    onSubmit(
      {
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
      },
      editing?.id ?? null,
    );
  };

  const displayError = localError || submitError;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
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
                    onClick={() => {
                      templateTouchedRef.current = true;
                      setTemplate(defaultTemplate);
                    }}
                  >
                    <RotateCcw className="w-3 h-3" />
                    {t("proxy.subscriptions.form.resetTemplate")}
                  </Button>
                </div>
                <textarea
                  id="sub-template"
                  rows={10}
                  value={template}
                  onChange={(e) => {
                    templateTouchedRef.current = true;
                    setTemplate(e.target.value);
                  }}
                  spellCheck={false}
                  className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("proxy.subscriptions.form.forbiddenKeysHint", {
                    keys: effectiveForbiddenKeys.join(", "),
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

          {displayError && (
            <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {displayError}
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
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
  );
}

interface ProxySubscriptionTokenDialogProps {
  revealed: RevealedTokenModalState | null;
  subAccessWarning: string | null;
  onClose: () => void;
}

export function ProxySubscriptionTokenDialog({
  revealed,
  subAccessWarning,
  onClose,
}: ProxySubscriptionTokenDialogProps) {
  const { t } = useTranslation();
  const [copiedUrl, setCopiedUrl] = useState(false);

  useEffect(() => {
    setCopiedUrl(false);
  }, [revealed]);

  const revealedUrl = revealed ? buildDeviceSubURL(revealed.token) : "";

  return (
    <Dialog
      open={Boolean(revealed)}
      onOpenChange={(open) => {
        if (!open) {
          setCopiedUrl(false);
          onClose();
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
                  void copyToClipboard(revealedUrl).then((ok) => {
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
              setCopiedUrl(false);
              onClose();
            }}
          >
            {t("proxy.subscriptions.tokenModal.closeConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface ProxySubscriptionPreviewDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetName: string;
  isPending: boolean;
  error: string;
  data: DeviceSubscriptionPreviewResponse | null;
}

export function ProxySubscriptionPreviewDialog({
  open,
  onOpenChange,
  targetName,
  isPending,
  error,
  data,
}: ProxySubscriptionPreviewDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {t("proxy.subscriptions.previewModal.title", {
              name: targetName,
            })}
          </DialogTitle>
          <DialogDescription>
            {t("proxy.subscriptions.previewModal.desc")}
          </DialogDescription>
        </DialogHeader>

        {isPending ? (
          <div className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span className="text-sm">{t("app.loading")}</span>
          </div>
        ) : error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
            {error}
          </div>
        ) : data ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                <div className="text-lg font-semibold tabular-nums">
                  {data.inline_proxy_count}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("proxy.subscriptions.previewModal.inlineProxies")}
                </div>
              </div>
              <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                <div className="text-lg font-semibold tabular-nums">
                  {data.kept_provider_count}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("proxy.subscriptions.previewModal.keptProviders")}
                </div>
              </div>
              <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                <div className="text-lg font-semibold tabular-nums">
                  {data.group_count}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("proxy.subscriptions.previewModal.groups")}
                </div>
              </div>
              <div className="rounded-lg border bg-muted/30 p-2.5 text-center">
                <div className="text-lg font-semibold tabular-nums">
                  {data.rule_count}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("proxy.subscriptions.previewModal.rules")}
                </div>
              </div>
            </div>

            {(data.warnings?.length ?? 0) > 0 && (
              <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 space-y-1.5">
                <div className="text-xs font-medium text-amber-900 dark:text-amber-200 flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                  {t("proxy.subscriptions.previewModal.warningsTitle", {
                    count: data.warnings.length,
                  })}
                </div>
                <ul className="space-y-1 text-xs text-amber-900 dark:text-amber-200">
                  {data.warnings.map((w, idx) => {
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
                {data.redacted_yaml}
              </pre>
            </div>
          </div>
        ) : null}

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
