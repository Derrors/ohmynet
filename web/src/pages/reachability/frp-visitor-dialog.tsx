import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Loader2,
} from "lucide-react";
import { toast } from "sonner";
import type { SecretMetadata } from "@/lib/api/secrets-api";
import { SECRET_NONE } from "@/lib/queries/secrets-queries";
import {
  tunnelApi,
  type FRPVisitorDTO,
  type FRPVisitorInput,
} from "@/lib/api/tunnel-api";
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
import {
  formatTunnelAPIError,
  VISITOR_TYPES,
} from "./frp-dialog-shared";

// ==================== Visitor Form Dialog ====================

interface VisitorFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  serverId: string;
  editing: FRPVisitorDTO | null;
  frpSecrets: SecretMetadata[];
  onSaved: () => void;
}

export function VisitorFormDialog({
  open,
  onOpenChange,
  serverId,
  editing,
  frpSecrets,
  onSaved,
}: VisitorFormDialogProps) {
  const { t } = useTranslation();
  const [name, setName] = React.useState("");
  const [visitorType, setVisitorType] = React.useState("stcp");
  const [serverName, setServerName] = React.useState("");
  const [serverUser, setServerUser] = React.useState("");
  const [secretKey, setSecretKey] = React.useState(SECRET_NONE);
  const [bindAddr, setBindAddr] = React.useState("127.0.0.1");
  const [bindPort, setBindPort] = React.useState("6000");
  const [keepTunnelOpen, setKeepTunnelOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(true);
  const [formError, setFormError] = React.useState("");

  React.useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setVisitorType(editing.visitor_type || "stcp");
      setServerName(editing.server_name);
      setServerUser(editing.server_user || "");
      setSecretKey(editing.secret_key || SECRET_NONE);
      setBindAddr(editing.bind_addr || "127.0.0.1");
      setBindPort(String(editing.bind_port ?? 6000));
      setKeepTunnelOpen(editing.keep_tunnel_open);
      setEnabled(editing.enabled);
    } else {
      setName("");
      setVisitorType("stcp");
      setServerName("");
      setServerUser("");
      setSecretKey(SECRET_NONE);
      setBindAddr("127.0.0.1");
      setBindPort("6000");
      setKeepTunnelOpen(false);
      setEnabled(true);
    }
    setFormError("");
  }, [open, editing]);

  const saveMutation = useMutation({
    mutationFn: (body: FRPVisitorInput) =>
      editing
        ? tunnelApi.updateVisitor(editing.id, body)
        : tunnelApi.createVisitor(serverId, body),
    onSuccess: () => {
      toast.success(
        editing ? t("tunnel.visitorUpdated") : t("tunnel.visitorCreated"),
      );
      onSaved();
      onOpenChange(false);
    },
    onError: (err) => {
      setFormError(formatTunnelAPIError(err, t));
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    saveMutation.mutate({
      name: name.trim(),
      visitor_type: visitorType,
      server_name: serverName.trim(),
      server_user: serverUser.trim(),
      secret_key: secretKey === SECRET_NONE ? "" : secretKey,
      bind_addr: bindAddr.trim(),
      bind_port: Number(bindPort),
      keep_tunnel_open: keepTunnelOpen,
      enabled,
    });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form onSubmit={handleSubmit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>
              {editing ? t("tunnel.editVisitor") : t("tunnel.addVisitor")}
            </DialogTitle>
            <DialogDescription>{t("tunnel.visitorDialogDesc")}</DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="frp-vis-name">{t("tunnel.name")}</Label>
              <Input
                id="frp-vis-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t("tunnel.visitorType")}</Label>
              <Select value={visitorType} onValueChange={setVisitorType}>
                <SelectTrigger aria-label={t("tunnel.visitorType")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {VISITOR_TYPES.map((vt) => (
                    <SelectItem
                      key={vt.value}
                      value={vt.value}
                      disabled={vt.disabled}
                    >
                      {vt.value}
                      {vt.disabled ? ` (${t("tunnel.q1DisabledShort")})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-vis-srvname">{t("tunnel.visitorServerName")}</Label>
              <Input
                id="frp-vis-srvname"
                value={serverName}
                onChange={(e) => setServerName(e.target.value)}
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-vis-srvuser">{t("tunnel.visitorServerUser")}</Label>
              <Input
                id="frp-vis-srvuser"
                value={serverUser}
                onChange={(e) => setServerUser(e.target.value)}
                placeholder={t("tunnel.optional")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-vis-addr">{t("tunnel.bindAddr")}</Label>
              <Input
                id="frp-vis-addr"
                value={bindAddr}
                onChange={(e) => setBindAddr(e.target.value)}
                className="font-mono text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-vis-port">{t("tunnel.bindPort")}</Label>
              <Input
                id="frp-vis-port"
                type="number"
                min={-1}
                max={65535}
                value={bindPort}
                onChange={(e) => setBindPort(e.target.value)}
                className="font-mono text-sm"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>{t("tunnel.secretKeyRef")}</Label>
            <Select value={secretKey} onValueChange={setSecretKey}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={SECRET_NONE}>{t("tunnel.noSecret")}</SelectItem>
                {frpSecrets.map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {s.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
              <Label htmlFor="frp-vis-keep" className="cursor-pointer">
                {t("tunnel.keepTunnelOpen")}
              </Label>
              <Switch
                id="frp-vis-keep"
                checked={keepTunnelOpen}
                onCheckedChange={setKeepTunnelOpen}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
              <Label htmlFor="frp-vis-enabled" className="cursor-pointer">
                {t("tunnel.enabled")}
              </Label>
              <Switch
                id="frp-vis-enabled"
                checked={enabled}
                onCheckedChange={setEnabled}
              />
            </div>
          </div>

          {formError && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {formError}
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
            <Button type="submit" disabled={saveMutation.isPending}>
              {saveMutation.isPending && (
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
