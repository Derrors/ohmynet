import type * as React from "react";
import { useTranslation } from "react-i18next";
import { Loader2 } from "lucide-react";
import type {
  FrpServerStatus,
  ICMPCapability,
  LinkTargetKind,
  LinkTargetRegion,
} from "@/lib/netdiag-api";
import { cn } from "@/lib/utils";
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
import { Switch } from "@/components/ui/switch";
import type { TargetFormState } from "./link-diagnostics-helpers";

export interface LinkTargetEditorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  form: TargetFormState;
  setForm: React.Dispatch<React.SetStateAction<TargetFormState>>;
  icmpCap: ICMPCapability;
  showPort22Warning: boolean;
  frpServers: FrpServerStatus[];
  isSaving: boolean;
  onSave: () => void;
}

export function LinkTargetEditorDialog({
  open,
  onOpenChange,
  form,
  setForm,
  icmpCap,
  showPort22Warning,
  frpServers,
  isSaving,
  onSave,
}: LinkTargetEditorDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {form.id
              ? t("linkDiag.dialog.editTitle")
              : t("linkDiag.dialog.createTitle")}
          </DialogTitle>
          <DialogDescription>{t("linkDiag.dialog.desc")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="link-target-name">
                {t("linkDiag.dialog.name")}
              </Label>
              <Input
                id="link-target-name"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="link-target-kind">
                {t("linkDiag.dialog.kind")}
              </Label>
              <select
                id="link-target-kind"
                value={form.kind}
                onChange={(e) => {
                  const nextKind = e.target.value as LinkTargetKind;
                  setForm({
                    ...form,
                    kind: nextKind,
                    proxy: nextKind === "https" ? form.proxy : false,
                    direct: nextKind === "https" ? form.direct : true,
                  });
                }}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="dns">DNS (UDP)</option>
                <option value="tcp">TCP</option>
                <option value="https">HTTPS (HEAD)</option>
                <option value="icmp" disabled={!icmpCap.available}>
                  ICMP{" "}
                  {!icmpCap.available
                    ? `(${t("linkDiag.icmp.optionDisabled")})`
                    : ""}
                </option>
              </select>
              {!icmpCap.available && (
                <p className="text-[11px] text-muted-foreground">
                  {t("linkDiag.icmp.unavailableReason", {
                    reason: icmpCap.reason || "net.ipv4.ping_group_range",
                  })}
                </p>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="link-target-address">
              {t("linkDiag.dialog.address")}
            </Label>
            <Input
              id="link-target-address"
              className="font-mono text-xs"
              value={form.address}
              placeholder={
                form.kind === "dns" || form.kind === "icmp"
                  ? "223.5.5.5"
                  : form.kind === "tcp"
                    ? "example.com:443"
                    : "https://www.baidu.com/"
              }
              onChange={(e) => setForm({ ...form, address: e.target.value })}
            />
          </div>

          {form.kind === "dns" && (
            <div className="space-y-1.5">
              <Label htmlFor="link-target-qname">
                {t("linkDiag.dialog.queryName")}
              </Label>
              <Input
                id="link-target-qname"
                className="font-mono text-xs"
                value={form.query_name}
                onChange={(e) =>
                  setForm({ ...form, query_name: e.target.value })
                }
              />
            </div>
          )}

          {showPort22Warning && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2 text-xs">
              <p className="font-medium text-amber-700 dark:text-amber-300">
                {t("linkDiag.dialog.port22Warning")}
              </p>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.allow_ssh_port}
                  onChange={(e) =>
                    setForm({ ...form, allow_ssh_port: e.target.checked })
                  }
                />
                <span>{t("linkDiag.dialog.port22Confirm")}</span>
              </label>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="link-target-region">
                {t("linkDiag.dialog.region")}
              </Label>
              <select
                id="link-target-region"
                value={form.region}
                onChange={(e) =>
                  setForm({
                    ...form,
                    region: e.target.value as LinkTargetRegion,
                  })
                }
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="cn">{t("linkDiag.region.cn")}</option>
                <option value="intl">{t("linkDiag.region.intl")}</option>
                <option value="vps">{t("linkDiag.region.vps")}</option>
                <option value="other">{t("linkDiag.region.other")}</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="link-target-interval">
                {t("linkDiag.dialog.intervalSec")}
              </Label>
              <Input
                id="link-target-interval"
                type="number"
                min={60}
                max={86400}
                value={form.interval_sec}
                onChange={(e) =>
                  setForm({ ...form, interval_sec: e.target.value })
                }
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>{t("linkDiag.dialog.paths")}</Label>
            <div className="flex flex-wrap items-center gap-4 text-sm">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.direct}
                  onChange={(e) =>
                    setForm({ ...form, direct: e.target.checked })
                  }
                />
                <span>{t("linkDiag.path.direct")}</span>
              </label>
              <label
                className={cn(
                  "flex items-center gap-2",
                  form.kind !== "https" && "opacity-50",
                )}
              >
                <input
                  type="checkbox"
                  checked={form.proxy && form.kind === "https"}
                  disabled={form.kind !== "https"}
                  onChange={(e) =>
                    setForm({ ...form, proxy: e.target.checked })
                  }
                />
                <span>{t("linkDiag.path.proxy")}</span>
              </label>
            </div>
            {form.kind !== "https" && (
              <p className="text-[11px] text-muted-foreground">
                {t("linkDiag.dialog.proxyHttpsOnly")}
              </p>
            )}
          </div>

          {frpServers.length > 0 && (
            <div className="space-y-1.5">
              <Label htmlFor="link-target-frp">
                {t("linkDiag.dialog.frpServer")}
              </Label>
              <select
                id="link-target-frp"
                value={form.frp_server}
                onChange={(e) =>
                  setForm({ ...form, frp_server: e.target.value })
                }
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">{t("linkDiag.dialog.frpNone")}</option>
                {frpServers.map((fs) => (
                  <option key={fs.id} value={fs.id}>
                    {fs.name} ({fs.state})
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="flex items-center gap-2.5">
            <Switch
              id="link-target-enabled"
              checked={form.enabled}
              onCheckedChange={(checked) =>
                setForm({ ...form, enabled: checked })
              }
            />
            <Label htmlFor="link-target-enabled" className="text-sm">
              {t("linkDiag.dialog.enabled")}
            </Label>
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button onClick={onSave} disabled={isSaving}>
            {isSaving && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{t("common.save")}</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface LinkSettingsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  draftProxyUrl: string;
  onChangeProxyUrl: (v: string) => void;
  draftWindowRounds: string;
  onChangeWindowRounds: (v: string) => void;
  draftNotify: boolean;
  onChangeNotify: (v: boolean) => void;
  isSaving: boolean;
  onSave: () => void;
}

export function LinkSettingsDialog({
  open,
  onOpenChange,
  draftProxyUrl,
  onChangeProxyUrl,
  draftWindowRounds,
  onChangeWindowRounds,
  draftNotify,
  onChangeNotify,
  isSaving,
  onSave,
}: LinkSettingsDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t("linkDiag.settings.title")}</DialogTitle>
          <DialogDescription>{t("linkDiag.settings.desc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="modal-link-proxy-url">
              {t("linkDiag.settings.proxyUrl")}
            </Label>
            <Input
              id="modal-link-proxy-url"
              className="font-mono text-xs"
              placeholder="http://127.0.0.1:7890"
              value={draftProxyUrl}
              onChange={(e) => onChangeProxyUrl(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {t("linkDiag.settings.proxyUrlHint")}
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="modal-link-window">
              {t("linkDiag.settings.windowRounds")}
            </Label>
            <Input
              id="modal-link-window"
              type="number"
              min={3}
              max={20}
              value={draftWindowRounds}
              onChange={(e) => onChangeWindowRounds(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {t("linkDiag.settings.windowRoundsHint")}
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            <Switch
              id="modal-link-notify"
              checked={draftNotify}
              onCheckedChange={onChangeNotify}
            />
            <Label htmlFor="modal-link-notify" className="text-sm">
              {t("linkDiag.settings.notify")}
            </Label>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button onClick={onSave} disabled={isSaving}>
            {isSaving && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{t("common.save")}</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
