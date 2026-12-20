import * as React from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Loader2, Pencil, Radio, SlidersHorizontal } from "lucide-react";
import { toast } from "sonner";
import { formatApiError } from "@/lib/format-api-error";
import { trafficApi } from "@/lib/api/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY } from "@/lib/hooks/use-devices";
import type { DeviceDTO, DeviceUpdateInput } from "@/lib/api/traffic-types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";

/** 组合去重后的设备副标题：厂商 · 型号 · 主机名（忽略与主名或前项重复的字段）。 */
function buildDeviceSubtitle(dev: DeviceDTO): string {
  const parts: string[] = [];
  const seen = new Set<string>();
  const nameKey = dev.name.trim().toLowerCase();

  const pushUnique = (raw?: string, skipIfMatchesName = false) => {
    const clean = (raw || "").trim();
    if (!clean) return;
    const key = clean.toLowerCase();
    if (skipIfMatchesName && key === nameKey) return;
    if (seen.has(key)) return;
    seen.add(key);
    parts.push(clean);
  };

  pushUnique(dev.vendor, false);
  pushUnique(dev.model, true);
  pushUnique(dev.hostname, true);

  return parts.join(" · ");
}

export function DeviceNameQuickEditCell({
  device,
  isAdmin,
  onOpenDetail,
  onOpenFullEdit,
}: {
  device: DeviceDTO;
  isAdmin: boolean;
  onOpenDetail: (deviceId: string) => void;
  onOpenFullEdit: (device: DeviceDTO) => void;
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [open, setOpen] = React.useState(false);
  const [draftName, setDraftName] = React.useState(device.name);
  const [draftModel, setDraftModel] = React.useState(device.model || "");
  const [draftHostname, setDraftHostname] = React.useState(
    device.hostname || "",
  );
  const [errorMsg, setErrorMsg] = React.useState("");

  React.useEffect(() => {
    if (open) {
      setDraftName(device.name);
      setDraftModel(device.model || "");
      setDraftHostname(device.hostname || "");
      setErrorMsg("");
    }
  }, [open, device.name, device.model, device.hostname]);

  const quickUpdateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: DeviceUpdateInput }) =>
      trafficApi.updateManagedDevice(id, body),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.updatedToast"));
      setOpen(false);
    },
    onError: (err) => {
      setErrorMsg(formatApiError(t, err));
    },
  });

  const subtitle = buildDeviceSubtitle(device);

  const ontBadge =
    device.kind === "ont" && device.adapter_status ? (
      <Badge
        variant={
          device.adapter_status.state === "ok" ? "outline" : "destructive"
        }
        className="text-[10px] gap-0.5 font-normal"
      >
        <Radio className="w-2.5 h-2.5" />
        {device.adapter_status.rx_power_dbm != null
          ? `${device.adapter_status.rx_power_dbm} dBm`
          : device.adapter_status.state}
      </Badge>
    ) : null;

  if (!isAdmin) {
    return (
      <div className="flex flex-col gap-0.5 min-w-0 max-w-full">
        <button
          type="button"
          onClick={() => onOpenDetail(device.id)}
          className="text-left hover:underline cursor-pointer inline-flex items-center gap-1.5 min-w-0 max-w-full"
        >
          <span className="truncate" title={device.name}>
            {device.name}
          </span>
          {ontBadge}
        </button>
        {subtitle && (
          <span
            className="text-[11px] font-normal text-muted-foreground truncate"
            title={subtitle}
          >
            {subtitle}
          </span>
        )}
      </div>
    );
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = draftName.trim();
    if (!trimmedName) {
      setErrorMsg(t("devicesPage.requiredName"));
      return;
    }
    const trimmedModel = draftModel.trim();
    const origModel = (device.model || "").trim();
    const trimmedHostname = draftHostname.trim();
    const origHostname = (device.hostname || "").trim();

    const body: DeviceUpdateInput = {};
    if (trimmedName !== device.name) {
      body.name = trimmedName;
    }
    if (trimmedModel !== origModel) {
      body.model = trimmedModel;
    }
    if (trimmedHostname !== origHostname) {
      body.hostname = trimmedHostname;
    }
    if (Object.keys(body).length === 0) {
      setOpen(false);
      return;
    }
    setErrorMsg("");
    quickUpdateMutation.mutate({ id: device.id, body });
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          title={t("devicesPage.quickEdit.triggerTooltip")}
          className="group flex flex-col gap-0.5 text-left rounded-md -mx-1.5 px-1.5 py-0.5 hover:bg-muted/70 transition-colors cursor-pointer min-w-0 max-w-full lg:max-w-[280px]"
        >
          <span className="inline-flex items-center gap-1.5 min-w-0 max-w-full">
            <span
              className="truncate group-hover:text-primary transition-colors"
              title={device.name}
            >
              {device.name}
            </span>
            {ontBadge}
            <Pencil className="w-3 h-3 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity shrink-0" />
          </span>
          {subtitle && (
            <span
              className="text-[11px] font-normal text-muted-foreground truncate max-w-full"
              title={subtitle}
            >
              {subtitle}
            </span>
          )}
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 p-3.5">
        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold">
              {t("devicesPage.quickEdit.title")}
            </span>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onOpenFullEdit(device);
              }}
              className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <SlidersHorizontal className="w-3 h-3" />
              {t("devicesPage.quickEdit.moreFields")}
            </button>
          </div>

          <div className="space-y-1.5">
            <Label
              htmlFor={`quick-name-${device.id}`}
              className="text-xs font-normal text-muted-foreground"
            >
              {t("devicesPage.name")}
            </Label>
            <Input
              id={`quick-name-${device.id}`}
              value={draftName}
              onChange={(e) => setDraftName(e.target.value)}
              placeholder={t("devicesPage.namePlaceholder")}
              className="h-8 text-sm"
              autoFocus
            />
          </div>

          <div className="space-y-1.5">
            <Label
              htmlFor={`quick-model-${device.id}`}
              className="text-xs font-normal text-muted-foreground"
            >
              {t("devicesPage.model")}
            </Label>
            <Input
              id={`quick-model-${device.id}`}
              value={draftModel}
              onChange={(e) => setDraftModel(e.target.value)}
              placeholder={t("devicesPage.modelPlaceholder")}
              className="h-8 text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <Label
              htmlFor={`quick-hostname-${device.id}`}
              className="text-xs font-normal text-muted-foreground"
            >
              {t("devicesPage.hostname")}
            </Label>
            <Input
              id={`quick-hostname-${device.id}`}
              value={draftHostname}
              onChange={(e) => setDraftHostname(e.target.value)}
              placeholder={t("devicesPage.hostnameQuickPlaceholder")}
              className="h-8 text-sm font-mono"
            />
          </div>

          {errorMsg && (
            <p className="text-xs text-destructive" role="alert">
              {errorMsg}
            </p>
          )}

          <div className="flex justify-end gap-1.5 pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2.5 text-xs"
              onClick={() => setOpen(false)}
            >
              {t("devicesPage.cancel")}
            </Button>
            <Button
              type="submit"
              size="sm"
              className="h-7 px-3 text-xs gap-1"
              disabled={quickUpdateMutation.isPending}
            >
              {quickUpdateMutation.isPending && (
                <Loader2 className="w-3 h-3 animate-spin" />
              )}
              {t("devicesPage.save")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}
