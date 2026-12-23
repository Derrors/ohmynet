import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Check,
  Info,
  Link2,
  Loader2,
  Pencil,
  Radio,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { formatApiError } from "@/lib/format-api-error";
import {
  deviceApi,
  type ONTAdapterConfigInput,
} from "@/lib/api/device-api";
import { listDeviceLinkedSubscriptions } from "@/lib/api/proxy-subscription-api";
import { trafficApi } from "@/lib/api/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY } from "@/lib/hooks/use-devices";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

function formatUptime(secs?: number): string {
  if (secs == null || secs < 0) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function ontStateLabel(
  state: string,
  t: (key: string) => string,
): string {
  switch (state) {
    case "idle":
      return t("devicesPage.ont.states.idle");
    case "ok":
      return t("devicesPage.ont.states.ok");
    case "auth_failed":
      return t("devicesPage.ont.states.auth_failed");
    case "session_expired":
      return t("devicesPage.ont.states.session_expired");
    case "unreachable":
      return t("devicesPage.ont.states.unreachable");
    case "parse_failed":
      return t("devicesPage.ont.states.parse_failed");
    case "rate_limited":
      return t("devicesPage.ont.states.rate_limited");
    case "unsupported_firmware":
      return t("devicesPage.ont.states.unsupported_firmware");
    default:
      return state;
  }
}

export function DeviceDetailDialog({
  device,
  open,
  onOpenChange,
  isAdmin,
  onEdit,
}: {
  device: DeviceDTO | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isAdmin: boolean;
  onEdit?: (device: DeviceDTO) => void;
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const obsQuery = useQuery({
    queryKey: ["devices", "observations", device?.id],
    queryFn: () => deviceApi.listObservations(device!.id, 30),
    enabled: Boolean(open && device?.id),
    retry: false,
  });

  const linkedSubsQuery = useQuery({
    queryKey: ["proxy", "device-linked-subs", device?.id],
    queryFn: () => listDeviceLinkedSubscriptions(device!.id),
    enabled: Boolean(open && device?.id),
    retry: false,
  });

  // 光猫适配器表单状态（密码永不预填回显）
  const [ontAddress, setOntAddress] = React.useState("");
  const [ontUsername, setOntUsername] = React.useState("");
  const [ontAccountType, setOntAccountType] = React.useState<"user" | "admin">("user");
  const [ontPassword, setOntPassword] = React.useState("");
  const [ontPollSec, setOntPollSec] = React.useState(300);
  const [ontThreshold, setOntThreshold] = React.useState(-27);
  const [ontEnabled, setOntEnabled] = React.useState(false);
  const [ontError, setOntError] = React.useState("");

  React.useEffect(() => {
    if (!device) return;
    const cfg = device.adapter_config;
    setOntAddress(cfg?.address || device.ips[0] || "");
    setOntUsername(cfg?.username || "");
    setOntAccountType(cfg?.account_type === "admin" ? "admin" : "user");
    setOntPassword("");
    setOntPollSec(cfg?.poll_interval_sec || 300);
    setOntThreshold(cfg?.low_rx_power_threshold_dbm ?? -27);
    setOntEnabled(cfg?.enabled ?? false);
    setOntError("");
  }, [device]);

  const adoptHostnameMutation = useMutation({
    mutationFn: ({ id, hostname }: { id: string; hostname: string }) =>
      trafficApi.updateManagedDevice(id, { name: hostname }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.detail.hostnameAdoptedToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const removeAliasMacMutation = useMutation({
    mutationFn: ({ id, aliasMacs }: { id: string; aliasMacs: string[] }) =>
      trafficApi.updateManagedDevice(id, { alias_macs: aliasMacs }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.detail.aliasMacRemovedToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const restoreVendorAutoMutation = useMutation({
    mutationFn: (id: string) =>
      trafficApi.updateManagedDevice(id, { reset_vendor_auto: true }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.detail.vendorAutoRestoredToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const restoreModelAutoMutation = useMutation({
    mutationFn: (id: string) =>
      trafficApi.updateManagedDevice(id, { reset_model_auto: true }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.detail.modelAutoRestoredToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const restoreHostnameAutoMutation = useMutation({
    mutationFn: (id: string) =>
      trafficApi.updateManagedDevice(id, { reset_hostname_auto: true }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.detail.hostnameAutoRestoredToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const saveOntMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: ONTAdapterConfigInput }) =>
      deviceApi.configureONTAdapter(id, body),
    onSuccess: () => {
      setOntPassword("");
      setOntError("");
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.ont.savedToast"));
    },
    onError: (err) => {
      setOntError(formatApiError(t, err));
    },
  });

  const detachOntMutation = useMutation({
    mutationFn: (id: string) => deviceApi.detachONTAdapter(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      toast.success(t("devicesPage.ont.detachedToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const refreshOntMutation = useMutation({
    mutationFn: (id: string) => deviceApi.refreshONTAdapter(id),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: MANAGED_DEVICES_QUERY_KEY });
      if (res.cached) {
        toast.info(t("devicesPage.ont.cachedToast"));
      } else if (res.status.state === "ok") {
        toast.success(t("devicesPage.ont.refreshedToast"));
      } else {
        toast.warning(
          res.status.error_message ||
            t("devicesPage.ont.failedToast", {
              category: res.status.error_category || res.status.state,
            }),
        );
      }
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  if (!device) return null;

  const aliasMacs = device.alias_macs ?? [];
  const discoveredIPs = device.discovered_ips ?? [];
  const conflicts = device.ip_conflicts ?? [];
  const observations = obsQuery.data?.items ?? [];
  const ontStatus = device.adapter_status;
  const ontConfig = device.adapter_config;
  const rxLow =
    ontStatus?.rx_power_dbm != null &&
    ontStatus.rx_power_dbm < (ontConfig?.low_rx_power_threshold_dbm ?? -27);

  const handleSaveOnt = (e: React.FormEvent) => {
    e.preventDefault();
    if (!ontAddress.trim() || !ontUsername.trim()) {
      setOntError(t("devicesPage.ont.requiredFields"));
      return;
    }
    if (ontPollSec < 300) {
      setOntError(t("devicesPage.ont.minIntervalError"));
      return;
    }
    if (!ontConfig?.password_set && !ontPassword) {
      setOntError(t("devicesPage.ont.passwordRequired"));
      return;
    }
    setOntError("");
    const body: ONTAdapterConfigInput = {
      adapter: "zte-ont-web",
      address: ontAddress.trim(),
      username: ontUsername.trim(),
      account_type: ontAccountType,
      poll_interval_sec: ontPollSec,
      low_rx_power_threshold_dbm: ontThreshold,
      enabled: ontEnabled,
    };
    if (ontPassword) {
      body.password = ontPassword;
    }
    saveOntMutation.mutate({ id: device.id, body });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2 pr-8">
            <span>{device.name}</span>
            <Badge variant="secondary" className="text-xs">
              {t(`devicesPage.kinds.${device.kind}`, {
                defaultValue: device.kind,
              })}
            </Badge>
            {device.confirmed === false && (
              <Badge
                variant="outline"
                className="text-xs border-amber-500 text-amber-600"
              >
                {t("devicesPage.pendingBadge")}
              </Badge>
            )}
            {isAdmin && onEdit && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-xs gap-1 ml-auto"
                onClick={() => {
                  onOpenChange(false);
                  onEdit(device);
                }}
              >
                <Pencil className="w-3.5 h-3.5" />
                {t("devicesPage.edit")}
              </Button>
            )}
          </DialogTitle>
          <DialogDescription>
            {device.mac ? `MAC: ${device.mac}` : t("devicesPage.detail.noMac")}
            {device.vendor ? ` · ${device.vendor}` : ""}
            {device.model ? ` · ${device.model}` : ""}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-5 text-sm">
          {/* 随机 MAC 提示 */}
          {device.mac_randomized && (
            <div className="flex items-start gap-2 rounded-lg border border-info/25 bg-info-soft px-3 py-2 text-xs text-info">
              <Info className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{t("devicesPage.detail.randomizedMacHint")}</span>
            </div>
          )}

          {/* 附属 MAC 列表（支持管理员移除） */}
          {aliasMacs.length > 0 && (
            <div className="rounded-lg border border-border/60 p-3 space-y-2">
              <div className="text-xs font-medium text-muted-foreground">
                {t("devicesPage.detail.aliasMacs")} ({aliasMacs.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {aliasMacs.map((amac) => (
                  <Badge
                    key={amac}
                    variant="secondary"
                    className="font-mono text-xs gap-1 pr-1"
                  >
                    <span>{amac}</span>
                    {isAdmin && (
                      <button
                        type="button"
                        aria-label={t("devicesPage.detail.removeAliasMac", {
                          mac: amac,
                        })}
                        disabled={removeAliasMacMutation.isPending}
                        onClick={() =>
                          removeAliasMacMutation.mutate({
                            id: device.id,
                            aliasMacs: aliasMacs.filter((m) => m !== amac),
                          })
                        }
                        className="ml-0.5 rounded hover:bg-muted-foreground/20 p-0.5"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {/* 手动维护厂商（含手动清空）时提供「恢复自动识别」操作 */}
          {isAdmin &&
            device.vendor_source === "manual" &&
            device.mac &&
            !device.mac_randomized && (
              <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
                <div className="flex items-center gap-2 text-xs">
                  <Badge variant="outline" className="text-[10px]">
                    {t("devicesPage.detail.vendorManualBadge")}
                  </Badge>
                  <span className="text-muted-foreground">
                    {device.vendor || "—"}
                  </span>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs gap-1"
                  disabled={restoreVendorAutoMutation.isPending}
                  onClick={() => restoreVendorAutoMutation.mutate(device.id)}
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  {t("devicesPage.detail.restoreVendorAuto")}
                </Button>
              </div>
            )}

          {/* 手动维护设备型号（含手动清空）时提供「恢复自动识别型号」操作 */}
          {isAdmin && device.model_source === "manual" && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
              <div className="flex items-center gap-2 text-xs">
                <Badge variant="outline" className="text-[10px]">
                  {t("devicesPage.detail.modelManualBadge")}
                </Badge>
                <span className="text-muted-foreground">
                  {device.model || "—"}
                </span>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 text-xs gap-1"
                disabled={restoreModelAutoMutation.isPending}
                onClick={() => restoreModelAutoMutation.mutate(device.id)}
              >
                <RotateCcw className="w-3.5 h-3.5" />
                {t("devicesPage.detail.restoreModelAuto")}
              </Button>
            </div>
          )}

          {/* 手动维护主机名（含手动清空）时提供「恢复自动识别主机名」操作 */}
          {isAdmin && device.hostname_source === "manual" && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
              <div className="flex items-center gap-2 text-xs">
                <Badge variant="outline" className="text-[10px]">
                  {t("devicesPage.detail.hostnameManualBadge")}
                </Badge>
                <span className="font-mono text-muted-foreground">
                  {device.hostname || "—"}
                </span>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 text-xs gap-1"
                disabled={restoreHostnameAutoMutation.isPending}
                onClick={() => restoreHostnameAutoMutation.mutate(device.id)}
              >
                <RotateCcw className="w-3.5 h-3.5" />
                {t("devicesPage.detail.restoreHostnameAuto")}
              </Button>
            </div>
          )}

          {/* 主机名建议与一键采用（仅自动发现主机名，手动维护主机名已在上方展示） */}
          {device.hostname && device.hostname_source !== "manual" && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
              <div className="text-xs">
                <span className="text-muted-foreground">
                  {t("devicesPage.detail.hostnameSuggestion")}:{" "}
                </span>
                <span className="font-mono font-medium">{device.hostname}</span>
              </div>
              {isAdmin && device.hostname !== device.name && (
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs gap-1"
                  disabled={adoptHostnameMutation.isPending}
                  onClick={() =>
                    adoptHostnameMutation.mutate({
                      id: device.id,
                      hostname: device.hostname!,
                    })
                  }
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {t("devicesPage.detail.adoptHostname")}
                </Button>
              )}
            </div>
          )}

          {/* 手动 IP 与自动发现 IP 分开显示 */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="rounded-lg border border-border/60 p-3 space-y-2">
              <div className="text-xs font-medium text-muted-foreground">
                {t("devicesPage.detail.manualIps")}
              </div>
              {device.ips.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {device.ips.map((ip) => (
                    <Badge
                      key={ip}
                      variant="outline"
                      className="font-mono text-xs"
                    >
                      {ip}
                    </Badge>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">—</p>
              )}
            </div>

            <div className="rounded-lg border border-border/60 p-3 space-y-2">
              <div className="text-xs font-medium text-muted-foreground">
                {t("devicesPage.detail.discoveredIps")}
              </div>
              {discoveredIPs.length > 0 ? (
                <div className="space-y-1.5">
                  {discoveredIPs.map((dip) => (
                    <div
                      key={dip.ip}
                      className="flex flex-wrap items-center justify-between gap-1 text-xs"
                    >
                      <span className="font-mono">{dip.ip}</span>
                      <div className="flex items-center gap-1">
                        {dip.sources.map((src) => (
                          <Badge
                            key={src}
                            variant="secondary"
                            className="text-[10px] px-1.5 py-0"
                          >
                            {src}
                          </Badge>
                        ))}
                        <span className="text-[10px] text-muted-foreground">
                          {dip.last_seen.slice(0, 19).replace("T", " ")}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">—</p>
              )}
            </div>
          </div>

          {/* 手动 IP 冲突提示 */}
          {conflicts.length > 0 && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs space-y-1">
              <div className="font-medium flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                <Info className="w-3.5 h-3.5" />
                {t("devicesPage.detail.ipConflictTitle")}
              </div>
              {conflicts.map((c) => (
                <p key={`${c.ip}-${c.manual_device_id}`} className="text-muted-foreground">
                  {t("devicesPage.detail.ipConflictRow", {
                    ip: c.ip,
                    device: c.manual_device_name,
                  })}
                </p>
              ))}
            </div>
          )}

          {/* 光猫专属：最新状态卡片 + 适配器配置表单 */}
          {device.kind === "ont" && (
            <div className="space-y-4 rounded-xl border border-primary/25 bg-primary/5 p-4">
              <div className="flex items-center justify-between gap-2">
                <div className="font-semibold flex items-center gap-2">
                  <Radio className="w-4 h-4 text-primary" />
                  {t("devicesPage.ont.cardTitle")}
                </div>
                {isAdmin && ontConfig?.password_set && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs gap-1.5"
                    disabled={refreshOntMutation.isPending}
                    onClick={() => refreshOntMutation.mutate(device.id)}
                  >
                    <RefreshCw
                      className={`w-3.5 h-3.5 ${
                        refreshOntMutation.isPending ? "animate-spin" : ""
                      }`}
                    />
                    {t("devicesPage.ont.refreshNow")}
                  </Button>
                )}
              </div>

              {ontStatus && (
                <div className="space-y-2">
                  {ontStatus.auto_poll_paused && (
                    <div className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                      <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>
                        {ontStatus.error_category === "unsupported_firmware"
                          ? t("devicesPage.ont.unsupportedFirmwarePaused")
                          : ontStatus.error_category === "rate_limited"
                            ? t("devicesPage.ont.rateLimitedPaused")
                            : (ontStatus.consecutive_session_expired ?? 0) >= 3
                              ? t("devicesPage.ont.sessionExpiredEscalatedPaused")
                              : t("devicesPage.ont.authFailedPaused")}
                      </span>
                    </div>
                  )}
                  {!ontStatus.auto_poll_paused &&
                    ontStatus.error_category === "session_expired" && (
                      <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                        <span>{t("devicesPage.ont.sessionExpiredNotice")}</span>
                      </div>
                    )}
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.ponStatus")}
                      </div>
                      <div className="font-medium mt-0.5">
                        {ontStatus.pon_status || "—"}
                      </div>
                    </div>
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.rxPower")}
                      </div>
                      <div
                        className={`font-mono font-medium mt-0.5 ${
                          rxLow ? "text-amber-600 dark:text-amber-400" : ""
                        }`}
                      >
                        {ontStatus.rx_power_dbm != null
                          ? `${ontStatus.rx_power_dbm} dBm`
                          : "—"}
                      </div>
                    </div>
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.txPower")}
                      </div>
                      <div className="font-mono font-medium mt-0.5">
                        {ontStatus.tx_power_dbm != null
                          ? `${ontStatus.tx_power_dbm} dBm`
                          : "—"}
                      </div>
                    </div>
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.wanIpv4")}
                      </div>
                      <div className="font-mono mt-0.5 truncate">
                        {ontStatus.wan_ipv4 || "—"}
                      </div>
                    </div>
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.wanIpv6")}
                      </div>
                      <div className="font-mono mt-0.5 truncate">
                        {ontStatus.wan_ipv6 || "—"}
                      </div>
                    </div>
                    <div className="rounded-md bg-card p-2.5 border border-border/50">
                      <div className="text-muted-foreground">
                        {t("devicesPage.ont.uptime")}
                      </div>
                      <div className="font-mono mt-0.5">
                        {formatUptime(ontStatus.uptime_seconds)}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
                    <span>
                      {t("devicesPage.ont.state")}:{" "}
                      {ontStateLabel(ontStatus.state, t)}
                    </span>
                    {ontStatus.last_read_at && (
                      <span>
                        {t("devicesPage.ont.lastRead")}:{" "}
                        {ontStatus.last_read_at.slice(0, 19).replace("T", " ")}
                      </span>
                    )}
                    {ontStatus.error_category &&
                      (ontStatus.error_category !== ontStatus.state ||
                        Boolean(ontStatus.error_message)) && (
                        <span
                          className={
                            ontStatus.error_category === "session_expired"
                              ? "text-amber-700 dark:text-amber-300"
                              : "text-destructive"
                          }
                        >
                          {ontStatus.error_category !== ontStatus.state
                            ? `${ontStateLabel(ontStatus.error_category, t)}${ontStatus.error_message ? ` (${ontStatus.error_message})` : ""}`
                            : ontStatus.error_message}
                        </span>
                      )}
                  </div>
                </div>
              )}

              {isAdmin && (
                <form
                  onSubmit={handleSaveOnt}
                  className="space-y-3 border-t border-border/50 pt-3"
                >
                  <div className="text-xs font-medium">
                    {t("devicesPage.ont.configTitle")} (zte-ont-web)
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <Label htmlFor="ont-address" className="text-xs">
                        {t("devicesPage.ont.address")}
                      </Label>
                      <Input
                        id="ont-address"
                        value={ontAddress}
                        onChange={(e) => setOntAddress(e.target.value)}
                        placeholder="http://192.168.1.1"
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="ont-username" className="text-xs">
                        {t("devicesPage.ont.username")}
                      </Label>
                      <Input
                        id="ont-username"
                        value={ontUsername}
                        onChange={(e) => setOntUsername(e.target.value)}
                        placeholder="user"
                        className="h-8 text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="ont-account-type" className="text-xs">
                        {t("devicesPage.ont.accountType")}
                      </Label>
                      <select
                        id="ont-account-type"
                        value={ontAccountType}
                        onChange={(e) =>
                          setOntAccountType(
                            e.target.value === "admin" ? "admin" : "user",
                          )
                        }
                        className="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs focus:outline-none focus:ring-2 focus:ring-ring"
                      >
                        <option value="user">
                          {t("devicesPage.ont.accountTypeUser")}
                        </option>
                        <option value="admin">
                          {t("devicesPage.ont.accountTypeAdmin")}
                        </option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <Label
                        htmlFor="ont-password"
                        className="text-xs flex items-center gap-1.5"
                      >
                        <span>{t("devicesPage.ont.password")}</span>
                        {ontConfig?.password_set && (
                          <Badge
                            variant="secondary"
                            className="text-[10px] px-1.5 py-0 gap-0.5"
                          >
                            <Check className="w-2.5 h-2.5" />
                            {t("devicesPage.ont.passwordSet")}
                          </Badge>
                        )}
                      </Label>
                      <Input
                        id="ont-password"
                        type="password"
                        autoComplete="new-password"
                        value={ontPassword}
                        onChange={(e) => setOntPassword(e.target.value)}
                        placeholder={
                          ontConfig?.password_set
                            ? t("devicesPage.ont.passwordKeepPlaceholder")
                            : t("devicesPage.ont.passwordPlaceholder")
                        }
                        className="h-8 text-xs"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div className="space-y-1">
                        <Label htmlFor="ont-poll-sec" className="text-xs">
                          {t("devicesPage.ont.pollInterval")}
                        </Label>
                        <Input
                          id="ont-poll-sec"
                          type="number"
                          min={300}
                          max={86400}
                          value={ontPollSec}
                          onChange={(e) =>
                            setOntPollSec(Number(e.target.value) || 300)
                          }
                          className="h-8 text-xs"
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="ont-rx-threshold" className="text-xs">
                          {t("devicesPage.ont.rxThreshold")}
                        </Label>
                        <Input
                          id="ont-rx-threshold"
                          type="number"
                          step="0.5"
                          min={-40}
                          max={0}
                          value={ontThreshold}
                          onChange={(e) =>
                            setOntThreshold(Number(e.target.value))
                          }
                          className="h-8 text-xs"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <div className="flex items-center gap-2">
                      <Switch
                        id="ont-enabled"
                        checked={ontEnabled}
                        onCheckedChange={setOntEnabled}
                      />
                      <Label htmlFor="ont-enabled" className="text-xs">
                        {t("devicesPage.ont.enableAutoPoll")}
                      </Label>
                    </div>
                    <div className="flex items-center gap-2">
                      {ontConfig && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 text-xs text-destructive gap-1"
                          disabled={detachOntMutation.isPending}
                          onClick={() => detachOntMutation.mutate(device.id)}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          {t("devicesPage.ont.detach")}
                        </Button>
                      )}
                      <Button
                        type="submit"
                        size="sm"
                        className="h-7 text-xs"
                        disabled={saveOntMutation.isPending}
                      >
                        {saveOntMutation.isPending
                          ? t("devicesPage.saving")
                          : t("devicesPage.ont.saveConfig")}
                      </Button>
                    </div>
                  </div>
                  {ontError && (
                    <p className="text-xs text-destructive" role="alert">
                      {ontError}
                    </p>
                  )}
                </form>
              )}
            </div>
          )}

          {/* 关联订阅 */}
          <div className="space-y-2">
            <div className="text-xs font-medium text-muted-foreground">
              {t("devicesPage.linkedSubscriptions")} (
              {(linkedSubsQuery.data ?? []).length})
            </div>
            {linkedSubsQuery.isLoading ? (
              <div className="py-2 flex items-center text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" />
              </div>
            ) : (linkedSubsQuery.data ?? []).length === 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("devicesPage.detail.noLinkedSubscriptions")}
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {(linkedSubsQuery.data ?? []).map((sub) => {
                  const badge = (
                    <Badge
                      variant={sub.enabled ? "outline" : "secondary"}
                      className="text-xs gap-1 font-normal"
                    >
                      <Link2 className="w-3 h-3 shrink-0" />
                      <span className="font-medium">{sub.name}</span>
                      <span className="font-mono text-[10px] text-muted-foreground">
                        {sub.token_prefix}…
                      </span>
                      {!sub.enabled && (
                        <span className="text-[10px] text-muted-foreground">
                          ({t("common.disabled")})
                        </span>
                      )}
                    </Badge>
                  );
                  const tooltip = t("devicesPage.linkedSubsTooltip", {
                    instance: sub.instance_name || sub.instance,
                    count: sub.fetch_count,
                  });
                  return isAdmin ? (
                    <Link
                      key={sub.id}
                      to={`/proxy/subscriptions?instance=${encodeURIComponent(sub.instance)}`}
                      title={tooltip}
                      onClick={() => onOpenChange(false)}
                      className="hover:opacity-80 transition-opacity"
                    >
                      {badge}
                    </Link>
                  ) : (
                    <span key={sub.id} title={tooltip}>
                      {badge}
                    </span>
                  );
                })}
              </div>
            )}
          </div>

          {/* 最近观测记录 */}
          <div className="space-y-2">
            <div className="text-xs font-medium text-muted-foreground">
              {t("devicesPage.detail.observations")} ({observations.length})
            </div>
            {obsQuery.isLoading ? (
              <div className="py-4 flex items-center justify-center text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" />
              </div>
            ) : observations.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("devicesPage.detail.noObservations")}
              </p>
            ) : (
              <div className="rounded-lg border border-border/60 divide-y divide-border/50 max-h-48 overflow-y-auto">
                {observations.map((obs) => (
                  <div
                    key={obs.id}
                    className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <Badge variant="outline" className="text-[10px]">
                        {obs.source}
                      </Badge>
                      <span className="font-mono">{obs.ip || "—"}</span>
                      {obs.hostname && (
                        <span className="text-muted-foreground">
                          ({obs.hostname})
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-muted-foreground">
                      {obs.last_seen
                        ? obs.last_seen.slice(0, 19).replace("T", " ")
                        : ""}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
