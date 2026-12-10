import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { APIError } from "@/lib/api";
import { normalizeIP } from "@/lib/device-ip";
import { trafficApi } from "@/lib/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY } from "@/lib/use-devices";
import type { DeviceDTO, DeviceKind } from "@/lib/traffic-types";

interface DeviceAssignDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sourceIP: string | null;
  devices: DeviceDTO[];
  allowedKinds: DeviceKind[];
}

export function DeviceAssignDialog({
  open,
  onOpenChange,
  sourceIP,
  devices,
  allowedKinds,
}: DeviceAssignDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [mode, setMode] = useState<"new" | "existing">("new");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<DeviceKind>("client");
  const [mac, setMac] = useState("");
  const [notes, setNotes] = useState("");
  const [selectedDeviceId, setSelectedDeviceId] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setMode("new");
      setName("");
      setKind("client");
      setMac("");
      setNotes("");
      setSelectedDeviceId(devices[0]?.id ?? "");
      setErrorMsg(null);
    }
  }, [open, sourceIP, devices]);

  const mutation = useMutation({
    mutationFn: async () => {
      if (!sourceIP) return;
      const canonical = normalizeIP(sourceIP);
      if (mode === "new") {
        const trimmedName = name.trim();
        if (!trimmedName) {
          throw new Error(t("devicesPage.requiredName"));
        }
        await trafficApi.createManagedDevice({
          name: trimmedName,
          kind,
          mac: mac.trim() || undefined,
          ips: [canonical],
          notes: notes.trim() || undefined,
        });
      } else {
        const target = devices.find((d) => d.id === selectedDeviceId);
        if (!target) {
          throw new Error(t("traffic.devices.selectExistingDevice"));
        }
        const nextIPs = Array.from(
          new Set([...(target.ips || []).map(normalizeIP), canonical]),
        ).filter(Boolean);
        await trafficApi.updateManagedDevice(target.id, { ips: nextIPs });
      }
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("traffic.devices.assignSuccess"));
      onOpenChange(false);
    },
    onError: (err) => {
      const msg =
        err instanceof APIError
          ? err.message
          : err instanceof Error
            ? err.message
            : "Operation failed";
      setErrorMsg(msg);
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[460px]">
        <DialogHeader>
          <DialogTitle>{t("traffic.devices.assignTitle")}</DialogTitle>
          <DialogDescription>
            {t("traffic.devices.assignDesc", { ip: sourceIP ?? "" })}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <RadioGroup
            value={mode}
            onValueChange={(v) => setMode(v as "new" | "existing")}
            className="grid grid-cols-2 gap-3"
          >
            <label className="flex items-center gap-2 rounded-lg border border-border/60 p-3 cursor-pointer has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-primary/5">
              <RadioGroupItem value="new" id="assign-mode-new" />
              <span className="text-sm font-medium">
                {t("traffic.devices.assignModeNew")}
              </span>
            </label>
            <label
              className={`flex items-center gap-2 rounded-lg border border-border/60 p-3 ${
                devices.length === 0
                  ? "opacity-50 cursor-not-allowed"
                  : "cursor-pointer has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-primary/5"
              }`}
            >
              <RadioGroupItem
                value="existing"
                id="assign-mode-existing"
                disabled={devices.length === 0}
              />
              <span className="text-sm font-medium">
                {t("traffic.devices.assignModeExisting")}
              </span>
            </label>
          </RadioGroup>

          {mode === "new" ? (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="assign-dev-name">{t("devicesPage.name")}</Label>
                <Input
                  id="assign-dev-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("devicesPage.namePlaceholder")}
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label>{t("devicesPage.kind")}</Label>
                  <Select
                    value={kind}
                    onValueChange={(v) => setKind(v as DeviceKind)}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {allowedKinds.map((k) => (
                        <SelectItem key={k} value={k}>
                          {t(`devicesPage.kinds.${k}`)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="assign-dev-mac">{t("devicesPage.mac")}</Label>
                  <Input
                    id="assign-dev-mac"
                    value={mac}
                    onChange={(e) => setMac(e.target.value)}
                    placeholder={t("devicesPage.macPlaceholder")}
                    className="font-mono text-xs"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="assign-dev-notes">
                  {t("devicesPage.notes")}
                </Label>
                <Input
                  id="assign-dev-notes"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t("devicesPage.notesPlaceholder")}
                />
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <Label>{t("traffic.devices.selectExistingDevice")}</Label>
              <Select
                value={selectedDeviceId}
                onValueChange={setSelectedDeviceId}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {devices.map((d) => (
                    <SelectItem key={d.id} value={d.id}>
                      {d.name} ({d.ips.join(", ") || "-"})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}

          {errorMsg && (
            <p className="text-xs text-destructive" role="alert">
              {errorMsg}
            </p>
          )}
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {t("devicesPage.cancel")}
          </Button>
          <Button
            type="button"
            disabled={mutation.isPending}
            onClick={() => mutation.mutate()}
          >
            {mutation.isPending
              ? t("devicesPage.saving")
              : t("devicesPage.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
