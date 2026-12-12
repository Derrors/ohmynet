import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Info,
  Loader2,
  Play,
  Radar,
  Save,
  ShieldAlert,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  deviceApi,
  type DiscoverySettingsDTO,
} from "@/lib/device-api";
import { MANAGED_DEVICES_QUERY_KEY } from "@/lib/use-devices";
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
  traffic_enabled: true,
  neighbor_interval_sec: 60,
  active_interval_sec: 300,
  ipv4_ttl_hours: 24,
  ipv6_ttl_hours: 2,
  interface: "",
};

const AUTO_IFACE = "__auto__";

export function DiscoverySettingsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const statusQuery = useQuery({
    queryKey: ["devices", "discovery", "status"],
    queryFn: () => deviceApi.getDiscoveryStatus(),
    enabled: isAdmin,
  });

  const [form, setForm] = React.useState<DiscoverySettingsDTO>(DEFAULT_SETTINGS);
  const [formError, setFormError] = React.useState("");

  React.useEffect(() => {
    if (statusQuery.data?.settings) {
      setForm(statusQuery.data.settings);
    }
  }, [statusQuery.data?.settings]);

  const saveMutation = useMutation({
    mutationFn: (body: DiscoverySettingsDTO) =>
      deviceApi.updateDiscoverySettings(body),
    onSuccess: (saved) => {
      setForm(saved);
      setFormError("");
      void queryClient.invalidateQueries({
        queryKey: ["devices", "discovery", "status"],
      });
      toast.success(t("discoverySettings.savedToast"));
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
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
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  if (!isAdmin) {
    return (
      <Card>
        <CardContent className="py-10 flex items-center justify-center gap-2 text-sm text-muted-foreground">
          <ShieldAlert className="w-4 h-4" />
          <span>{t("discoverySettings.adminOnly")}</span>
        </CardContent>
      </Card>
    );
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
                    ["traffic_enabled", "traffic"],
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
                      checked={form[field]}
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
    </div>
  );
}

export default DiscoverySettingsPage;
