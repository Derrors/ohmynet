import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ExternalLink,
  Info,
  Loader2,
  Network,
  Play,
  Radar,
  RefreshCw,
  Save,
} from "lucide-react";
import { toast } from "sonner";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import {
  deviceApi,
  type DiscoverySettingsDTO,
  type OrphanPortMappingScanResultDTO,
} from "@/lib/api/device-api";
import { MANAGED_DEVICES_QUERY_KEY } from "@/lib/hooks/use-devices";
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

const DEFAULT_SETTINGS: DiscoverySettingsDTO = {
  enabled: false,
  neighbor_enabled: true,
  mdns_enabled: true,
  ssdp_enabled: true,
  ptr_enabled: false,
  traffic_enabled: true,
  subnet_scan_enabled: false,
  neighbor_interval_sec: 60,
  active_interval_sec: 300,
  subnet_scan_interval_sec: 1800,
  ipv4_ttl_hours: 24,
  ipv6_ttl_hours: 2,
  interface: "",
};

const AUTO_IFACE = "__auto__";

function DiscoverySettingsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const statusQuery = useQuery({
    queryKey: ["devices", "discovery", "status"],
    queryFn: () => deviceApi.getDiscoveryStatus(),
    enabled: isAdmin,
  });

  // UPnP 端口映射全局设置、受管映射与孤儿扫描
  const pmSettingsQuery = useQuery({
    queryKey: ["devices", "port-mapping", "settings"],
    queryFn: () => deviceApi.getPortMappingSettings(),
    enabled: isAdmin,
  });

  const pmListQuery = useQuery({
    queryKey: ["devices", "port-mapping", "list"],
    queryFn: () => deviceApi.listPortMappings(),
    enabled: isAdmin,
  });

  const [pmLeaseText, setPmLeaseText] = React.useState("3600");
  const [pmError, setPmError] = React.useState("");
  const [pmConfirmOpen, setPmConfirmOpen] = React.useState(false);
  const [pmScanResult, setPmScanResult] =
    React.useState<OrphanPortMappingScanResultDTO | null>(null);

  React.useEffect(() => {
    if (pmSettingsQuery.data?.lease_seconds) {
      setPmLeaseText(String(pmSettingsQuery.data.lease_seconds));
    }
  }, [pmSettingsQuery.data?.lease_seconds]);

  const pmUpdateMutation = useMutation({
    mutationFn: (body: {
      enabled?: boolean;
      lease_seconds?: number;
      confirm?: boolean;
    }) => deviceApi.updatePortMappingSettings(body),
    onSuccess: (saved) => {
      setPmError("");
      setPmLeaseText(String(saved.lease_seconds));
      setPmConfirmOpen(false);
      void queryClient.invalidateQueries({
        queryKey: ["devices", "port-mapping", "settings"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["exposure", "port-forward-availability"],
      });
      toast.success(t("portMappingSettings.savedToast"));
    },
    onError: (err) => {
      setPmError(formatApiError(t, err));
    },
  });

  const pmScanOrphansMutation = useMutation({
    mutationFn: () => deviceApi.scanOrphanPortMappings(),
    onSuccess: (res) => {
      setPmError("");
      setPmScanResult(res);
      void queryClient.invalidateQueries({
        queryKey: ["devices", "port-mapping", "list"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["exposure", "orphans"],
      });
      toast.success(
        t("portMappingSettings.scanDoneToast", {
          scanned: res.scanned_count,
          orphans: res.orphans.length,
        }),
      );
    },
    onError: (err) => {
      const msg = formatApiError(t, err);
      setPmError(msg);
      toast.error(msg);
    },
  });

  const [form, setForm] = React.useState<DiscoverySettingsDTO>(DEFAULT_SETTINGS);
  const [formError, setFormError] = React.useState("");

  React.useEffect(() => {
    if (statusQuery.data?.settings) {
      setForm({
        ...DEFAULT_SETTINGS,
        ...statusQuery.data.settings,
      });
    }
  }, [statusQuery.data?.settings]);

  const saveMutation = useMutation({
    mutationFn: (body: DiscoverySettingsDTO) =>
      deviceApi.updateDiscoverySettings(body),
    onSuccess: (saved) => {
      setForm({
        ...DEFAULT_SETTINGS,
        ...saved,
      });
      setFormError("");
      void queryClient.invalidateQueries({
        queryKey: ["devices", "discovery", "status"],
      });
      toast.success(t("discoverySettings.savedToast"));
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const runNowMutation = useMutation({
    mutationFn: () => deviceApi.runDiscoveryNow(),
    onSuccess: (summary) => {
      void queryClient.invalidateQueries({
        queryKey: ["devices", "discovery", "status"],
      });
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      if (summary.active_rate_limited) {
        toast.info(t("discoverySettings.runRateLimitedToast"));
      } else if (summary.subnet_scan_rate_limited) {
        toast.info(t("discoverySettings.runSubnetScanRateLimitedToast"));
      } else {
        toast.success(
          t("discoverySettings.runDoneToast", {
            created: summary.created_devices,
            updated: summary.updated_devices,
          }),
        );
      }
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    if (form.active_interval_sec < 60) {
      setFormError(t("discoverySettings.activeIntervalMinError"));
      return;
    }
    if (form.neighbor_interval_sec < 15) {
      setFormError(t("discoverySettings.neighborIntervalMinError"));
      return;
    }
    if ((form.subnet_scan_interval_sec ?? 1800) < 600) {
      setFormError(t("discoverySettings.subnetScanIntervalMinError"));
      return;
    }
    setFormError("");
    saveMutation.mutate(form);
  };

  const status = statusQuery.data;
  const interfaces = status?.available_interfaces ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Radar className="w-5 h-5 text-primary" />
            {t("discoverySettings.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("discoverySettings.description")}
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          disabled={!form.enabled || runNowMutation.isPending}
          onClick={() => runNowMutation.mutate()}
          className="gap-1.5"
        >
          {runNowMutation.isPending ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4" />
          )}
          {t("discoverySettings.runNow")}
        </Button>
      </div>

      <div className="flex items-start gap-2.5 rounded-xl border border-border/60 bg-muted/40 px-4 py-3 text-xs text-muted-foreground">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-primary" />
        <p>{t("discoverySettings.passiveSafetyNote")}</p>
      </div>

      {statusQuery.isLoading ? (
        <div className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
          <Loader2 className="w-4 h-4 animate-spin" />
          <span className="text-sm">{t("app.loading")}</span>
        </div>
      ) : (
        <form onSubmit={handleSave} className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                {t("discoverySettings.switchesCardTitle")}
              </CardTitle>
              <CardDescription>
                {t("discoverySettings.switchesCardDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center justify-between gap-4 rounded-lg border border-border/60 p-3">
                <div>
                  <Label htmlFor="disc-master-switch" className="font-medium">
                    {t("discoverySettings.masterSwitch")}
                  </Label>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {t("discoverySettings.masterSwitchDesc")}
                  </p>
                </div>
                <Switch
                  id="disc-master-switch"
                  checked={form.enabled}
                  onCheckedChange={(checked) =>
                    setForm((prev) => ({ ...prev, enabled: checked }))
                  }
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {(
                  [
                    ["neighbor_enabled", "neighbor"],
                    ["mdns_enabled", "mdns"],
                    ["ssdp_enabled", "ssdp"],
                    ["ptr_enabled", "ptr"],
                    ["traffic_enabled", "traffic"],
                    ["subnet_scan_enabled", "subnetScan"],
                  ] as const
                ).map(([field, key]) => (
                  <div
                    key={field}
                    className="flex items-center justify-between gap-3 rounded-lg border border-border/50 px-3 py-2.5"
                  >
                    <div>
                      <Label htmlFor={`disc-${field}`} className="text-sm">
                        {t(`discoverySettings.sources.${key}.label`)}
                      </Label>
                      <p className="text-xs text-muted-foreground">
                        {t(`discoverySettings.sources.${key}.desc`)}
                      </p>
                    </div>
                    <Switch
                      id={`disc-${field}`}
                      checked={Boolean(form[field])}
                      onCheckedChange={(checked) =>
                        setForm((prev) => ({ ...prev, [field]: checked }))
                      }
                    />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                {t("discoverySettings.paramsCardTitle")}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="disc-neighbor-int">
                    {t("discoverySettings.neighborInterval")}
                  </Label>
                  <Input
                    id="disc-neighbor-int"
                    type="number"
                    min={15}
                    max={3600}
                    value={form.neighbor_interval_sec}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        neighbor_interval_sec: Number(e.target.value) || 0,
                      }))
                    }
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="disc-active-int">
                    {t("discoverySettings.activeInterval")}
                  </Label>
                  <Input
                    id="disc-active-int"
                    type="number"
                    min={60}
                    max={86400}
                    value={form.active_interval_sec}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        active_interval_sec: Number(e.target.value) || 0,
                      }))
                    }
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("discoverySettings.activeIntervalHint")}
                  </p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="disc-subnet-scan-int">
                    {t("discoverySettings.subnetScanInterval")}
                  </Label>
                  <Input
                    id="disc-subnet-scan-int"
                    type="number"
                    min={600}
                    max={86400}
                    value={form.subnet_scan_interval_sec ?? 1800}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        subnet_scan_interval_sec: Number(e.target.value) || 0,
                      }))
                    }
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("discoverySettings.subnetScanIntervalHint")}
                  </p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="disc-v4-ttl">
                    {t("discoverySettings.ipv4Ttl")}
                  </Label>
                  <Input
                    id="disc-v4-ttl"
                    type="number"
                    min={1}
                    max={720}
                    value={form.ipv4_ttl_hours}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        ipv4_ttl_hours: Number(e.target.value) || 1,
                      }))
                    }
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="disc-v6-ttl">
                    {t("discoverySettings.ipv6Ttl")}
                  </Label>
                  <Input
                    id="disc-v6-ttl"
                    type="number"
                    min={1}
                    max={168}
                    value={form.ipv6_ttl_hours}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        ipv6_ttl_hours: Number(e.target.value) || 1,
                      }))
                    }
                  />
                </div>
              </div>

              <div className="space-y-1.5 max-w-sm">
                <Label>{t("discoverySettings.interface")}</Label>
                <Select
                  value={form.interface || AUTO_IFACE}
                  onValueChange={(v) =>
                    setForm((prev) => ({
                      ...prev,
                      interface: v === AUTO_IFACE ? "" : v,
                    }))
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={AUTO_IFACE}>
                      {t("discoverySettings.interfaceAuto", {
                        iface: status?.default_egress_interface || "auto",
                      })}
                    </SelectItem>
                    {interfaces.map((iface) => (
                      <SelectItem key={iface} value={iface}>
                        {iface}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              {formError && (
                <p className="text-xs text-destructive" role="alert">
                  {formError}
                </p>
              )}

              <div className="flex justify-end">
                <Button
                  type="submit"
                  disabled={saveMutation.isPending}
                  className="gap-1.5"
                >
                  {saveMutation.isPending ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Save className="w-4 h-4" />
                  )}
                  {t("common.save")}
                </Button>
              </div>
            </CardContent>
          </Card>

          {status?.last_run && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base">
                  {t("discoverySettings.lastRunTitle")}
                </CardTitle>
                <CardDescription>{status.last_run.run_at}</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2 text-xs">
                <Badge variant="secondary">
                  {t("discoverySettings.stats.runs", {
                    count: status.total_runs,
                  })}
                </Badge>
                <Badge variant="secondary">
                  {t("discoverySettings.stats.neighbor", {
                    count: status.last_run.neighbor_stats.accepted_rows ?? 0,
                  })}
                </Badge>
                <Badge variant="secondary">
                  {t("discoverySettings.stats.mdns", {
                    count: status.last_run.mdns_stats.accepted_rows ?? 0,
                  })}
                </Badge>
                <Badge variant="secondary">
                  {t("discoverySettings.stats.ssdp", {
                    count: status.last_run.ssdp_stats.accepted_rows ?? 0,
                  })}
                </Badge>
                {(status.last_run.subnet_scanned ||
                  (status.total_subnet_scan_rounds ?? 0) > 0) && (
                  <Badge variant="secondary">
                    {t("discoverySettings.stats.subnetScan", {
                      probes:
                        status.last_run.subnet_scan_stats?.queries_sent ?? 0,
                      rounds: status.total_subnet_scan_rounds ?? 0,
                    })}
                  </Badge>
                )}
                <Badge variant="outline">
                  {t("discoverySettings.stats.rejectedSsdp", {
                    count: status.total_rejected_ssdp_locations,
                  })}
                </Badge>
              </CardContent>
            </Card>
          )}
        </form>
      )}

      {/* UPnP 端口映射全局设置、二次确认开关、租期与孤儿扫描 */}
      <Card data-testid="port-mapping-settings-card">
        <CardHeader>
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <Network className="w-4 h-4 text-primary" />
                {t("portMappingSettings.title")}
              </CardTitle>
              <CardDescription className="mt-0.5">
                {t("portMappingSettings.description")}
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              data-testid="port-mapping-scan-orphans-btn"
              disabled={
                !pmSettingsQuery.data?.enabled ||
                pmScanOrphansMutation.isPending
              }
              onClick={() => pmScanOrphansMutation.mutate()}
              className="gap-1.5"
            >
              {pmScanOrphansMutation.isPending ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <RefreshCw className="w-3.5 h-3.5" />
              )}
              {t("portMappingSettings.scanOrphans")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4 rounded-lg border border-border/60 p-3">
            <div>
              <Label htmlFor="pm-enabled-switch" className="font-medium">
                {t("portMappingSettings.enableSwitch")}
              </Label>
              <p className="text-xs text-muted-foreground mt-0.5">
                {t("portMappingSettings.enableSwitchDesc")}
              </p>
            </div>
            <Switch
              id="pm-enabled-switch"
              data-testid="port-mapping-switch"
              checked={Boolean(pmSettingsQuery.data?.enabled)}
              disabled={pmUpdateMutation.isPending}
              onCheckedChange={(checked) => {
                setPmError("");
                if (checked) {
                  setPmConfirmOpen(true);
                } else {
                  pmUpdateMutation.mutate({ enabled: false });
                }
              }}
            />
          </div>

          <div className="flex flex-col sm:flex-row sm:items-end gap-3">
            <div className="space-y-1.5 max-w-xs flex-1">
              <Label htmlFor="pm-lease-seconds">
                {t("portMappingSettings.leaseSeconds")}
              </Label>
              <Input
                id="pm-lease-seconds"
                data-testid="port-mapping-lease-input"
                type="number"
                min={1800}
                max={86400}
                value={pmLeaseText}
                onChange={(e) => setPmLeaseText(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t("portMappingSettings.leaseSecondsHint")}
              </p>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={pmUpdateMutation.isPending}
              onClick={() => {
                const parsed = Number.parseInt(pmLeaseText, 10);
                if (!Number.isFinite(parsed) || parsed < 1800 || parsed > 86400) {
                  setPmError(t("portMappingSettings.leaseRangeError"));
                  return;
                }
                setPmError("");
                pmUpdateMutation.mutate({ lease_seconds: parsed });
              }}
              className="gap-1.5"
            >
              {pmUpdateMutation.isPending ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Save className="w-3.5 h-3.5" />
              )}
              {t("portMappingSettings.saveLease")}
            </Button>
          </div>

          {pmError && (
            <p className="text-xs text-destructive" role="alert">
              {pmError}
            </p>
          )}

          {/* 受管映射列表（只读） */}
          <div className="space-y-2">
            <div className="text-xs font-medium text-muted-foreground">
              {t("portMappingSettings.managedTitle")} (
              {pmListQuery.data?.items?.length ?? 0})
            </div>
            {(pmListQuery.data?.items?.length ?? 0) === 0 ? (
              <div className="rounded-lg border border-dashed p-3 text-xs text-muted-foreground">
                {t("portMappingSettings.managedEmpty")}
              </div>
            ) : (
              <div className="rounded-lg border divide-y text-xs">
                {pmListQuery.data?.items.map((m) => (
                  <div
                    key={m.id}
                    className="p-2.5 flex flex-wrap items-center justify-between gap-2"
                  >
                    <div className="space-y-0.5">
                      <div className="font-mono">
                        {m.external_port}/{m.protocol} → {m.internal_client}:
                        {m.internal_port}
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        {m.description} ({m.igd_location_host})
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline" className="text-[10px]">
                        {m.permanent_lease || m.lease_seconds === 0
                          ? t("exposure.detail.permanentLeaseBadge")
                          : t("exposure.detail.leaseSecondsValue", {
                              seconds: m.lease_seconds,
                            })}
                      </Badge>
                      <Badge
                        variant={
                          m.status === "active" ? "secondary" : "destructive"
                        }
                        className="text-[10px]"
                      >
                        {m.status}
                      </Badge>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 孤儿扫描结果（手动触发或最近缓存） */}
          {(() => {
            const orphans =
              pmScanResult?.orphans ?? pmListQuery.data?.router_orphans ?? [];
            const scannedAt =
              pmScanResult?.scanned_at ?? pmListQuery.data?.last_orphan_scan_at;
            if (!scannedAt && orphans.length === 0) return null;
            return (
              <div
                className="rounded-lg border p-3 space-y-2 text-xs"
                data-testid="port-mapping-orphan-results"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium">
                    {t("portMappingSettings.orphanResultTitle", {
                      count: orphans.length,
                    })}
                  </span>
                  {scannedAt && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {scannedAt}
                    </span>
                  )}
                </div>
                {orphans.length === 0 ? (
                  <p className="text-muted-foreground">
                    {t("portMappingSettings.noOrphansFound")}
                  </p>
                ) : (
                  <div className="space-y-1.5">
                    {orphans.map((o, idx) => (
                      <div
                        key={`${o.igd_location_host}-${o.external_port}-${idx}`}
                        className="font-mono text-[11px] flex flex-wrap items-center justify-between gap-2 rounded bg-muted/40 px-2 py-1"
                      >
                        <span>
                          {o.external_port}/{o.protocol} → {o.internal_client}:
                          {o.internal_port} ({o.description})
                        </span>
                      </div>
                    ))}
                    <Link
                      to="/reachability/exposures"
                      className="text-primary underline inline-flex items-center gap-1 pt-1"
                    >
                      {t("portMappingSettings.cleanupInExposures")}
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </div>
                )}
              </div>
            );
          })()}
        </CardContent>
      </Card>

      {/* 开启 UPnP 端口映射开关二次确认弹窗 */}
      <AlertDialog open={pmConfirmOpen} onOpenChange={setPmConfirmOpen}>
        <AlertDialogContent data-testid="port-mapping-confirm-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500" />
              {t("portMappingSettings.confirmEnableTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("portMappingSettings.confirmEnableDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel data-testid="port-mapping-confirm-cancel">
              {t("common.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              data-testid="port-mapping-confirm-ok"
              onClick={() => {
                const parsed = Number.parseInt(pmLeaseText, 10);
                pmUpdateMutation.mutate({
                  enabled: true,
                  lease_seconds:
                    Number.isFinite(parsed) && parsed >= 1800 && parsed <= 86400
                      ? parsed
                      : 3600,
                  confirm: true,
                });
              }}
            >
              {t("portMappingSettings.confirmEnableAction")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default DiscoverySettingsPage;
