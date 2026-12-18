import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  Globe,
  Image,
  Loader2,
  RefreshCw,
  Save,
  ShieldAlert,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { trafficApi } from "@/lib/traffic-api";
import {
  clearFaviconMemoryCache,
  FAVICON_CONFIG_QUERY_KEY,
} from "@/lib/use-favicon";
import { formatTimestamp } from "@/lib/utils";
import type {
  FaviconProvider,
  GeoIPDownloadSource,
  GeoIPMode,
  TrafficSettings,
  TrafficSettingsResponse,
} from "@/lib/traffic-types";
import { AdminOnlyGuard } from "./admin-only-guard";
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
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";

const SECRET_NONE = "__none__";

function faviconProviderLabel(provider: FaviconProvider): string {
  if (provider === "faviconim") return "favicon.im";
  if (provider === "google") return "Google Favicon (google.com/s2/favicons)";
  return "off";
}

export function TrafficSettingsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const isAdmin = user?.role === "admin";

  const settingsQuery = useQuery({
    queryKey: ["traffic", "settings"],
    queryFn: () => trafficApi.getTrafficSettings(),
    enabled: isAdmin,
    refetchInterval: (query) =>
      query.state.data?.favicon_cache_clear_pending ? 5_000 : false,
  });

  const statusQuery = useQuery({
    queryKey: ["traffic", "status"],
    queryFn: () => trafficApi.getTrafficStatus(),
    enabled: isAdmin,
    refetchInterval: 10_000,
  });

  const secretsQuery = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
    enabled: isAdmin,
  });

  const geoipSecrets = React.useMemo(
    () =>
      (secretsQuery.data?.items ?? []).filter((s) => {
        const k = s.kind.toLowerCase();
        return k === "geoip" || k === "maxmind";
      }),
    [secretsQuery.data?.items],
  );

  // Local editable form state synced from server settings
  const [form, setForm] = React.useState<TrafficSettings>({
    retention_minute_days: 7,
    retention_hourly_days: 30,
    retention_cumulative_days: 90,
    auto_cleanup: true,
    geoip_mode: "local_first",
    geoip_mmdb_dir: "",
    geoip_online_api_url: "",
    geoip_auto_download: false,
    geoip_download_source: "maxmind",
    geoip_maxmind_account_id: "",
    geoip_maxmind_license_secret: "",
    geoip_custom_city_url: "",
    geoip_custom_asn_url: "",
    geoip_custom_country_url: "",
    favicon_provider: "off",
  });
  // 使用受控字符串保存累计天数输入，避免清空或输入 "0" 时被 falsy 回退覆盖。
  const [cumulativeDaysInput, setCumulativeDaysInput] = React.useState("90");
  const [initialized, setInitialized] = React.useState(false);
  const [saveError, setSaveError] = React.useState("");

  // 开启网站图标代理前的明确隐私确认弹窗
  const [pendingFaviconProvider, setPendingFaviconProvider] =
    React.useState<FaviconProvider | null>(null);

  React.useEffect(() => {
    const data = settingsQuery.data;
    if (!data || initialized) return;
    const cumulativeDays = data.retention_cumulative_days ?? 90;
    setForm({
      retention_minute_days: data.retention_minute_days,
      retention_hourly_days: data.retention_hourly_days,
      retention_cumulative_days: cumulativeDays,
      auto_cleanup: data.auto_cleanup,
      geoip_mode: data.geoip_mode,
      geoip_mmdb_dir: data.geoip_mmdb_dir,
      geoip_online_api_url: data.geoip_online_api_url,
      geoip_auto_download: data.geoip_auto_download,
      geoip_download_source: data.geoip_download_source || "maxmind",
      geoip_maxmind_account_id: data.geoip_maxmind_account_id || "",
      geoip_maxmind_license_secret: data.geoip_maxmind_license_secret || "",
      geoip_custom_city_url: data.geoip_custom_city_url || "",
      geoip_custom_asn_url: data.geoip_custom_asn_url || "",
      geoip_custom_country_url: data.geoip_custom_country_url || "",
      favicon_provider: data.favicon_provider || "off",
    });
    setCumulativeDaysInput(String(cumulativeDays));
    setInitialized(true);
  }, [settingsQuery.data, initialized]);

  const saveMutation = useMutation({
    mutationFn: (body: Partial<TrafficSettings>) =>
      trafficApi.updateTrafficSettings(body),
    onSuccess: (updated) => {
      setSaveError("");
      const cumulativeDays = updated.retention_cumulative_days ?? 90;
      setForm({
        retention_minute_days: updated.retention_minute_days,
        retention_hourly_days: updated.retention_hourly_days,
        retention_cumulative_days: cumulativeDays,
        auto_cleanup: updated.auto_cleanup,
        geoip_mode: updated.geoip_mode,
        geoip_mmdb_dir: updated.geoip_mmdb_dir,
        geoip_online_api_url: updated.geoip_online_api_url,
        geoip_auto_download: updated.geoip_auto_download,
        geoip_download_source: updated.geoip_download_source || "maxmind",
        geoip_maxmind_account_id: updated.geoip_maxmind_account_id || "",
        geoip_maxmind_license_secret:
          updated.geoip_maxmind_license_secret || "",
        geoip_custom_city_url: updated.geoip_custom_city_url || "",
        geoip_custom_asn_url: updated.geoip_custom_asn_url || "",
        geoip_custom_country_url: updated.geoip_custom_country_url || "",
        favicon_provider: updated.favicon_provider || "off",
      });
      setCumulativeDaysInput(String(cumulativeDays));
      const prevSettings = queryClient.getQueryData<TrafficSettingsResponse>([
        "traffic",
        "settings",
      ]);
      const prevProvider = prevSettings?.favicon_provider || "off";
      const nextProvider = updated.favicon_provider || "off";
      const shouldResetFaviconCache =
        prevProvider !== nextProvider ||
        nextProvider === "off" ||
        Boolean(prevSettings?.favicon_cache_clear_pending) ||
        Boolean(updated.favicon_cache_clear_pending);

      queryClient.setQueryData(["traffic", "settings"], updated);
      // 仅当网站图标服务商实际变化、切为关闭或涉及待清理/暂停状态切换时清空前端内存缓存与递增代次；
      // 修改保留天数/GeoIP 等无关设置且维持同一稳定启用服务商时，不无谓作废同 provider 的在途图标请求。
      if (shouldResetFaviconCache) {
        clearFaviconMemoryCache();
      }
      void queryClient.invalidateQueries({ queryKey: ["traffic", "settings"] });
      void queryClient.invalidateQueries({ queryKey: ["traffic", "status"] });
      void queryClient.invalidateQueries({
        queryKey: FAVICON_CONFIG_QUERY_KEY,
      });
      if (updated.favicon_cache_clear_pending) {
        toast.warning(t("settings.traffic.savedFaviconClearPendingToast"));
      } else {
        toast.success(t("settings.traffic.savedToast"));
      }
    },
    onError: (err) => {
      const msg = err instanceof APIError ? err.message : String(err);
      setSaveError(msg);
      toast.error(msg);
    },
  });

  const downloadMutation = useMutation({
    mutationFn: () => trafficApi.downloadGeoIP(),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["traffic", "settings"] });
      void queryClient.invalidateQueries({ queryKey: ["traffic", "status"] });
      toast.success(t("settings.traffic.downloadSuccess"));
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const handleFaviconChange = (next: FaviconProvider) => {
    if (next === "off") {
      setForm((prev) => ({ ...prev, favicon_provider: "off" }));
      return;
    }
    if (form.favicon_provider !== next) {
      setPendingFaviconProvider(next);
    }
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSaveError("");
    const trimmed = cumulativeDaysInput.trim();
    const parsedCumulative = trimmed === "" ? NaN : Number(trimmed);
    if (
      !/^\d+$/.test(trimmed) ||
      !Number.isInteger(parsedCumulative) ||
      parsedCumulative < 0 ||
      parsedCumulative > 3650
    ) {
      const msg = t("settings.traffic.cumulativeDaysInvalid");
      setSaveError(msg);
      toast.error(msg);
      return;
    }
    saveMutation.mutate({
      ...form,
      retention_cumulative_days: parsedCumulative,
    });
  };

  const faviconClearPending = Boolean(
    settingsQuery.data?.favicon_cache_clear_pending,
  );
  const prevFaviconClearPendingRef = React.useRef(faviconClearPending);
  React.useEffect(() => {
    if (prevFaviconClearPendingRef.current && !faviconClearPending) {
      void queryClient.invalidateQueries({
        queryKey: FAVICON_CONFIG_QUERY_KEY,
      });
    }
    prevFaviconClearPendingRef.current = faviconClearPending;
  }, [faviconClearPending, queryClient]);

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const geoStatus = settingsQuery.data?.geoip_status ?? statusQuery.data?.geoip;
  const writer = statusQuery.data?.writer;
  const collectors = statusQuery.data?.instances ?? [];
  const isOnlineGeoMode =
    form.geoip_mode === "local_first" || form.geoip_mode === "online";

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Activity className="w-5 h-5 text-primary" />
            {t("settings.traffic.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("settings.traffic.description")}
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void statusQuery.refetch();
            void settingsQuery.refetch();
          }}
          disabled={statusQuery.isFetching}
          className="gap-1.5 self-start sm:self-auto"
        >
          <RefreshCw
            className={`w-4 h-4 ${statusQuery.isFetching ? "animate-spin" : ""}`}
          />
          {t("settings.traffic.refreshStatus")}
        </Button>
      </div>

      {/* Section 1: Collector & Writer Status */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Activity className="w-4 h-4 text-primary" />
            {t("settings.traffic.collectorTitle")}
          </CardTitle>
          <CardDescription>
            {t("settings.traffic.collectorDesc")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {writer && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="rounded-xl border border-border/60 bg-muted/40 p-3">
                <div className="text-xs text-muted-foreground">
                  {t("settings.traffic.writerFlushes")}
                </div>
                <div className="text-base font-semibold font-mono mt-1">
                  {writer.flush_count} /{" "}
                  <span
                    className={
                      writer.failed_flushes > 0 ? "text-destructive" : ""
                    }
                  >
                    {writer.failed_flushes}
                  </span>
                </div>
              </div>
              <div className="rounded-xl border border-border/60 bg-muted/40 p-3">
                <div className="text-xs text-muted-foreground">
                  {t("settings.traffic.writerP95")}
                </div>
                <div className="text-base font-semibold font-mono mt-1">
                  {writer.p95_duration_ms} ms / {writer.max_duration_ms} ms
                </div>
              </div>
              <div className="rounded-xl border border-border/60 bg-muted/40 p-3">
                <div className="text-xs text-muted-foreground">
                  {t("settings.traffic.wsClients")}
                </div>
                <div className="text-base font-semibold font-mono mt-1">
                  {statusQuery.data?.ws_clients ?? 0}
                </div>
              </div>
            </div>
          )}

          {collectors.length === 0 ? (
            <p className="text-xs text-muted-foreground py-2">
              {t("settings.traffic.noCollectors")}
            </p>
          ) : (
            <div className="space-y-3">
              {collectors.map((inst) => (
                <div
                  key={inst.instance_id}
                  className="rounded-xl border border-border/60 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-sm">{inst.name}</span>
                    <div className="flex items-center gap-1.5">
                      <Badge
                        variant={inst.connected ? "default" : "secondary"}
                        className="text-[11px]"
                      >
                        {inst.connected
                          ? t("settings.mihomo.connected")
                          : t("settings.mihomo.disconnected")}
                      </Badge>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
                    <div>
                      <span className="text-muted-foreground block">
                        {t("settings.traffic.trackedConnections")}
                      </span>
                      <span className="font-mono font-medium">
                        {inst.tracked_connections}
                      </span>
                    </div>
                    <div>
                      <span className="text-muted-foreground block">
                        {t("settings.traffic.bufferSize")}
                      </span>
                      <span className="font-mono font-medium">
                        {inst.buffer_size}
                      </span>
                    </div>
                    <div>
                      <span className="text-muted-foreground block">
                        {t("settings.traffic.geoBufferSize")}
                      </span>
                      <span className="font-mono font-medium">
                        {inst.geo_buffer_size}
                      </span>
                    </div>
                    <div>
                      <span className="text-muted-foreground block">
                        {t("settings.traffic.capacityEvictions")}
                      </span>
                      <span className="font-mono font-medium">
                        {inst.capacity_evictions}
                      </span>
                    </div>
                    <div>
                      <span className="text-muted-foreground block">
                        {t("settings.traffic.lastFlush")}
                      </span>
                      <span className="font-mono">
                        {inst.last_flush_at
                          ? formatTimestamp(inst.last_flush_at, locale)
                          : "—"}
                      </span>
                    </div>
                  </div>
                  {inst.last_flush_error && (
                    <div className="rounded-md border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
                      {t("settings.traffic.lastFlushError")}:{" "}
                      {inst.last_flush_error}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Editable Settings Form */}
      {settingsQuery.isLoading ? (
        <Card>
          <CardContent className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span className="text-sm">{t("app.loading")}</span>
          </CardContent>
        </Card>
      ) : (
        <form onSubmit={handleSave} className="space-y-6">
          {/* Section 2: Retention */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Database className="w-4 h-4 text-primary" />
                {t("settings.traffic.retentionTitle")}
              </CardTitle>
              <CardDescription>
                {t("settings.traffic.retentionDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="retention-minute-days">
                    {t("settings.traffic.minuteDays")}
                  </Label>
                  <Input
                    id="retention-minute-days"
                    type="number"
                    min={1}
                    max={90}
                    value={form.retention_minute_days}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        retention_minute_days: Number(e.target.value) || 1,
                      }))
                    }
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="retention-hourly-days">
                    {t("settings.traffic.hourlyDays")}
                  </Label>
                  <Input
                    id="retention-hourly-days"
                    type="number"
                    min={1}
                    max={365}
                    value={form.retention_hourly_days}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        retention_hourly_days: Number(e.target.value) || 1,
                      }))
                    }
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="retention-cumulative-days">
                    {t("settings.traffic.cumulativeDays")}
                  </Label>
                  <Input
                    id="retention-cumulative-days"
                    type="number"
                    min={0}
                    max={3650}
                    step={1}
                    value={cumulativeDaysInput}
                    onChange={(e) => {
                      const raw = e.target.value;
                      setCumulativeDaysInput(raw);
                      const trimmed = raw.trim();
                      if (/^\d+$/.test(trimmed)) {
                        setForm((prev) => ({
                          ...prev,
                          retention_cumulative_days: Number(trimmed),
                        }));
                      }
                    }}
                  />
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                {t("settings.traffic.cumulativeDaysHint")}
              </p>

              <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
                <Label htmlFor="auto-cleanup" className="cursor-pointer">
                  {t("settings.traffic.autoCleanup")}
                </Label>
                <Switch
                  id="auto-cleanup"
                  checked={form.auto_cleanup}
                  onCheckedChange={(checked) =>
                    setForm((prev) => ({ ...prev, auto_cleanup: checked }))
                  }
                />
              </div>
            </CardContent>
          </Card>

          {/* Section 3: GeoIP */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Globe className="w-4 h-4 text-primary" />
                {t("settings.traffic.geoipTitle")}
              </CardTitle>
              <CardDescription>
                {t("settings.traffic.geoipDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label>{t("settings.traffic.geoipMode")}</Label>
                <RadioGroup
                  value={form.geoip_mode}
                  onValueChange={(v) =>
                    setForm((prev) => ({ ...prev, geoip_mode: v as GeoIPMode }))
                  }
                  className="space-y-2"
                >
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem value="local" id="geoip-local" />
                    <span className="text-sm">
                      {t("settings.traffic.geoipModeLocal")}
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem
                      value="local_first"
                      id="geoip-local-first"
                    />
                    <span className="text-sm">
                      {t("settings.traffic.geoipModeLocalFirst")}
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem value="online" id="geoip-online" />
                    <span className="text-sm">
                      {t("settings.traffic.geoipModeOnline")}
                    </span>
                  </label>
                </RadioGroup>
              </div>

              {/* Mandatory prominent privacy warning when online GeoIP is selected */}
              {isOnlineGeoMode && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-xl border-2 border-amber-500/60 bg-amber-500/10 px-4 py-3 text-amber-900 dark:text-amber-200"
                >
                  <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  <div className="space-y-0.5 text-xs">
                    <p className="font-semibold text-sm">
                      {t("settings.traffic.geoipOnlineWarningTitle")}
                    </p>
                    <p>{t("settings.traffic.geoipOnlineWarningBody")}</p>
                  </div>
                </div>
              )}

              {/* MMDB Status & Download Now */}
              <div className="rounded-xl border border-border/60 bg-muted/30 p-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <div className="space-y-1 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-foreground">
                      {t("settings.traffic.mmdbStatus")}:
                    </span>
                    {geoStatus?.local_mmdb_ready ? (
                      <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30">
                        <CheckCircle2 className="w-3 h-3 mr-1" />
                        {t("settings.traffic.mmdbReady")}
                      </Badge>
                    ) : (
                      <Badge variant="secondary">
                        {t("settings.traffic.mmdbMissing", {
                          files:
                            geoStatus?.missing_mmdb_files?.join(", ") ||
                            "GeoLite2-City.mmdb, GeoLite2-ASN.mmdb",
                        })}
                      </Badge>
                    )}
                  </div>
                  {geoStatus?.mmdb_dir && (
                    <p className="text-muted-foreground font-mono break-all">
                      {t("settings.traffic.mmdbDir")}: {geoStatus.mmdb_dir}
                    </p>
                  )}
                </div>

                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={downloadMutation.isPending}
                  onClick={() => downloadMutation.mutate()}
                  className="gap-1.5 shrink-0"
                >
                  {downloadMutation.isPending ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Download className="w-4 h-4" />
                  )}
                  {downloadMutation.isPending
                    ? t("settings.traffic.downloading")
                    : t("settings.traffic.downloadNow")}
                </Button>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="geoip-online-url">
                  {t("settings.traffic.onlineApiUrl")}
                </Label>
                <Input
                  id="geoip-online-url"
                  value={form.geoip_online_api_url}
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      geoip_online_api_url: e.target.value,
                    }))
                  }
                  className="font-mono text-sm"
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
                <Label htmlFor="geoip-auto-download" className="cursor-pointer">
                  {t("settings.traffic.autoDownload")}
                </Label>
                <Switch
                  id="geoip-auto-download"
                  checked={form.geoip_auto_download}
                  onCheckedChange={(checked) =>
                    setForm((prev) => ({
                      ...prev,
                      geoip_auto_download: checked,
                    }))
                  }
                />
              </div>

              <div className="space-y-1.5">
                <Label>{t("settings.traffic.downloadSource")}</Label>
                <Select
                  value={form.geoip_download_source}
                  onValueChange={(v) =>
                    setForm((prev) => ({
                      ...prev,
                      geoip_download_source: v as GeoIPDownloadSource,
                    }))
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="maxmind">
                      {t("settings.traffic.sourceMaxmind")}
                    </SelectItem>
                    <SelectItem value="custom">
                      {t("settings.traffic.sourceCustom")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {form.geoip_download_source === "maxmind" ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="maxmind-account-id">
                      {t("settings.traffic.maxmindAccountId")}
                    </Label>
                    <Input
                      id="maxmind-account-id"
                      value={form.geoip_maxmind_account_id}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          geoip_maxmind_account_id: e.target.value,
                        }))
                      }
                      className="font-mono text-sm"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("settings.traffic.maxmindSecret")}</Label>
                    <Select
                      value={form.geoip_maxmind_license_secret || SECRET_NONE}
                      onValueChange={(v) =>
                        setForm((prev) => ({
                          ...prev,
                          geoip_maxmind_license_secret:
                            v === SECRET_NONE ? "" : v,
                        }))
                      }
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={SECRET_NONE}>
                          {t("settings.traffic.maxmindSecretNone")}
                        </SelectItem>
                        {geoipSecrets.map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name} ({s.kind})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-[11px] text-muted-foreground">
                      {t("settings.traffic.maxmindSecretHint")}
                    </p>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="custom-city-url">
                      {t("settings.traffic.customCityUrl")}
                    </Label>
                    <Input
                      id="custom-city-url"
                      value={form.geoip_custom_city_url}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          geoip_custom_city_url: e.target.value,
                        }))
                      }
                      className="font-mono text-sm"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="custom-asn-url">
                      {t("settings.traffic.customAsnUrl")}
                    </Label>
                    <Input
                      id="custom-asn-url"
                      value={form.geoip_custom_asn_url}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          geoip_custom_asn_url: e.target.value,
                        }))
                      }
                      className="font-mono text-sm"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="custom-country-url">
                      {t("settings.traffic.customCountryUrl")}
                    </Label>
                    <Input
                      id="custom-country-url"
                      value={form.geoip_custom_country_url}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          geoip_custom_country_url: e.target.value,
                        }))
                      }
                      className="font-mono text-sm"
                    />
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Section 4: Website Favicon Proxy */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Image className="w-4 h-4 text-primary" />
                {t("settings.traffic.faviconTitle")}
              </CardTitle>
              <CardDescription>
                {t("settings.traffic.faviconDesc")}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label>{t("settings.traffic.faviconProvider")}</Label>
                <RadioGroup
                  value={form.favicon_provider}
                  onValueChange={(v) =>
                    handleFaviconChange(v as FaviconProvider)
                  }
                  className="space-y-2"
                >
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem value="off" id="favicon-off" />
                    <span className="text-sm">
                      {t("settings.traffic.faviconOff")}
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem value="faviconim" id="favicon-im" />
                    <span className="text-sm">
                      {t("settings.traffic.faviconIm")}
                    </span>
                  </label>
                  <label className="flex items-center gap-2.5 rounded-lg border border-border/60 px-3 py-2.5 cursor-pointer hover:bg-muted/40">
                    <RadioGroupItem value="google" id="favicon-google" />
                    <span className="text-sm">
                      {t("settings.traffic.faviconGoogle")}
                    </span>
                  </label>
                </RadioGroup>
              </div>

              {faviconClearPending && (
                <div
                  role="alert"
                  data-testid="favicon-clear-pending-alert"
                  className="flex items-start gap-2 rounded-xl border border-amber-500/50 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200"
                >
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  <div className="space-y-0.5">
                    <div className="font-medium">
                      {t("settings.traffic.faviconClearPendingTitle")}
                    </div>
                    <div>{t("settings.traffic.faviconClearPendingDesc")}</div>
                  </div>
                </div>
              )}

              {form.favicon_provider !== "off" && (
                <div className="flex items-start gap-2 rounded-xl border border-amber-500/50 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  <span>
                    {t("settings.traffic.faviconPrivacyNotice", {
                      provider: faviconProviderLabel(form.favicon_provider),
                    })}
                  </span>
                </div>
              )}
            </CardContent>
          </Card>

          {saveError && (
            <div className="rounded-xl border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
              {saveError}
            </div>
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
              {saveMutation.isPending
                ? t("settings.traffic.saving")
                : t("settings.traffic.save")}
            </Button>
          </div>
        </form>
      )}

      {/* Explicit privacy confirmation before enabling Favicon proxy */}
      <AlertDialog
        open={Boolean(pendingFaviconProvider)}
        onOpenChange={(open) => {
          if (!open) setPendingFaviconProvider(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("settings.traffic.faviconConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("settings.traffic.faviconConfirmBody", {
                provider: pendingFaviconProvider
                  ? faviconProviderLabel(pendingFaviconProvider)
                  : "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("devicesPage.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (pendingFaviconProvider) {
                  setForm((prev) => ({
                    ...prev,
                    favicon_provider: pendingFaviconProvider,
                  }));
                }
                setPendingFaviconProvider(null);
              }}
            >
              {t("settings.traffic.faviconConfirmButton")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default TrafficSettingsPage;
