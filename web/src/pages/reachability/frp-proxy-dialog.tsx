import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Loader2,
  ShieldAlert,
} from "lucide-react";
import { toast } from "sonner";
import type { SecretMetadata } from "@/lib/api/secrets-api";
import { SECRET_NONE } from "@/lib/queries/secrets-queries";
import {
  tunnelApi,
  type FRPProxyDTO,
  type FRPProxyInput,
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
  PROXY_TYPES,
  PROXY_PLUGINS,
  textareaClass,
} from "./frp-dialog-shared";

// ==================== Proxy Form Dialog ====================

interface ProxyFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  serverId: string;
  editing: FRPProxyDTO | null;
  frpSecrets: SecretMetadata[];
  onSaved: () => void;
}

export function ProxyFormDialog({
  open,
  onOpenChange,
  serverId,
  editing,
  frpSecrets,
  onSaved,
}: ProxyFormDialogProps) {
  const { t } = useTranslation();
  const [name, setName] = React.useState("");
  const [proxyType, setProxyType] = React.useState("tcp");
  const [localIP, setLocalIP] = React.useState("127.0.0.1");
  const [localPort, setLocalPort] = React.useState("80");
  const [remotePort, setRemotePort] = React.useState("0");
  const [subdomain, setSubdomain] = React.useState("");
  const [customDomains, setCustomDomains] = React.useState("");
  const [proxyProtocolVersion, setProxyProtocolVersion] = React.useState("__none__");
  const [pluginType, setPluginType] = React.useState("__none__");
  const [pluginLocalAddr, setPluginLocalAddr] = React.useState("");
  const [pluginLocalPath, setPluginLocalPath] = React.useState("");
  const [pluginUnixPath, setPluginUnixPath] = React.useState("");
  const [pluginCrtPem, setPluginCrtPem] = React.useState("");
  const [httpUser, setHttpUser] = React.useState("");
  const [secretKey, setSecretKey] = React.useState(SECRET_NONE);
  const [httpPassword, setHttpPassword] = React.useState(SECRET_NONE);
  const [pluginPassword, setPluginPassword] = React.useState(SECRET_NONE);
  const [pluginTLSKey, setPluginTLSKey] = React.useState(SECRET_NONE);
  const [description, setDescription] = React.useState("");
  const [enabled, setEnabled] = React.useState(true);
  const [formError, setFormError] = React.useState("");

  React.useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setProxyType(editing.proxy_type || "tcp");
      setLocalIP(editing.local_ip || "127.0.0.1");
      setLocalPort(String(editing.local_port ?? 0));
      setRemotePort(String(editing.remote_port ?? 0));
      setSubdomain(editing.subdomain || "");
      setCustomDomains((editing.custom_domains ?? []).join(", "));
      const ppv =
        typeof editing.transport?.proxyProtocolVersion === "string"
          ? editing.transport.proxyProtocolVersion
          : "__none__";
      setProxyProtocolVersion(ppv || "__none__");
      const pt =
        typeof editing.plugin?.type === "string" ? editing.plugin.type : "__none__";
      setPluginType(pt || "__none__");
      setPluginLocalAddr(
        typeof editing.plugin?.localAddr === "string"
          ? editing.plugin.localAddr
          : "",
      );
      setPluginLocalPath(
        typeof editing.plugin?.localPath === "string"
          ? editing.plugin.localPath
          : "",
      );
      setPluginUnixPath(
        typeof editing.plugin?.unixPath === "string"
          ? editing.plugin.unixPath
          : "",
      );
      setPluginCrtPem(
        typeof editing.plugin?.crtPath === "string"
          ? editing.plugin.crtPath
          : "",
      );
      setHttpUser(
        typeof editing.options?.httpUser === "string"
          ? editing.options.httpUser
          : "",
      );
      setSecretKey(editing.secret_key || SECRET_NONE);
      setHttpPassword(editing.http_password || SECRET_NONE);
      setPluginPassword(editing.plugin_password || SECRET_NONE);
      setPluginTLSKey(editing.plugin_tls_key || SECRET_NONE);
      setDescription(editing.description || "");
      setEnabled(editing.enabled);
    } else {
      setName("");
      setProxyType("tcp");
      setLocalIP("127.0.0.1");
      setLocalPort("80");
      setRemotePort("0");
      setSubdomain("");
      setCustomDomains("");
      setProxyProtocolVersion("__none__");
      setPluginType("__none__");
      setPluginLocalAddr("");
      setPluginLocalPath("");
      setPluginUnixPath("");
      setPluginCrtPem("");
      setHttpUser("");
      setSecretKey(SECRET_NONE);
      setHttpPassword(SECRET_NONE);
      setPluginPassword(SECRET_NONE);
      setPluginTLSKey(SECRET_NONE);
      setDescription("");
      setEnabled(true);
    }
    setFormError("");
  }, [open, editing]);

  const saveMutation = useMutation({
    mutationFn: (body: FRPProxyInput) =>
      editing
        ? tunnelApi.updateProxy(editing.id, body)
        : tunnelApi.createProxy(serverId, body),
    onSuccess: () => {
      toast.success(
        editing ? t("tunnel.proxyUpdated") : t("tunnel.proxyCreated"),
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
    const domains = customDomains
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);

    const transport: Record<string, unknown> = { ...(editing?.transport ?? {}) };
    if (proxyProtocolVersion !== "__none__") {
      transport.proxyProtocolVersion = proxyProtocolVersion;
    } else {
      delete transport.proxyProtocolVersion;
    }

    const plugin: Record<string, unknown> = {};
    if (pluginType !== "__none__") {
      plugin.type = pluginType;
      if (pluginLocalAddr.trim()) plugin.localAddr = pluginLocalAddr.trim();
      if (pluginLocalPath.trim()) plugin.localPath = pluginLocalPath.trim();
      if (pluginUnixPath.trim()) plugin.unixPath = pluginUnixPath.trim();
      if (pluginCrtPem.trim()) plugin.crtPath = pluginCrtPem.trim();
    }

    const options: Record<string, unknown> = { ...(editing?.options ?? {}) };
    if (httpUser.trim()) {
      options.httpUser = httpUser.trim();
    } else {
      delete options.httpUser;
    }

    saveMutation.mutate({
      name: name.trim(),
      proxy_type: proxyType,
      local_ip: localIP.trim(),
      local_port: Number(localPort) || 0,
      remote_port: Number(remotePort) || 0,
      subdomain: subdomain.trim(),
      custom_domains: domains,
      transport,
      plugin,
      options,
      secret_key: secretKey === SECRET_NONE ? "" : secretKey,
      http_password: httpPassword === SECRET_NONE ? "" : httpPassword,
      plugin_password: pluginPassword === SECRET_NONE ? "" : pluginPassword,
      plugin_tls_key: pluginTLSKey === SECRET_NONE ? "" : pluginTLSKey,
      description: description.trim(),
      enabled,
    });
  };

  const isWeb = proxyType === "http" || proxyType === "https" || proxyType === "tcpmux";
  const isSecretType = proxyType === "stcp" || proxyType === "sudp" || proxyType === "xtcp";
  const isTLSPlugin =
    pluginType === "https2http" ||
    pluginType === "https2https" ||
    pluginType === "tls2raw";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl max-h-[90vh] overflow-y-auto">
        <form onSubmit={handleSubmit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>
              {editing ? t("tunnel.editProxy") : t("tunnel.addProxy")}
            </DialogTitle>
            <DialogDescription>{t("tunnel.proxyDialogDesc")}</DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="frp-proxy-name">{t("tunnel.name")}</Label>
              <Input
                id="frp-proxy-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="web-service"
                required
              />
            </div>

            <div className="space-y-1.5">
              <Label>{t("tunnel.proxyType")}</Label>
              <Select value={proxyType} onValueChange={setProxyType}>
                <SelectTrigger aria-label={t("tunnel.proxyType")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {PROXY_TYPES.map((pt) => (
                    <SelectItem
                      key={pt.value}
                      value={pt.value}
                      disabled={pt.disabled}
                    >
                      {pt.value}
                      {pt.disabled ? ` (${t("tunnel.q1DisabledShort")})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="frp-proxy-localip">{t("tunnel.localIP")}</Label>
              <Input
                id="frp-proxy-localip"
                value={localIP}
                onChange={(e) => setLocalIP(e.target.value)}
                placeholder="127.0.0.1"
                className="font-mono text-sm"
              />
              <p className="text-[11px] text-muted-foreground">
                {t("tunnel.localIPQ1Hint")}
              </p>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="frp-proxy-localport">{t("tunnel.localPort")}</Label>
              <Input
                id="frp-proxy-localport"
                type="number"
                min={0}
                max={65535}
                value={localPort}
                onChange={(e) => setLocalPort(e.target.value)}
                className="font-mono text-sm"
              />
            </div>

            {(proxyType === "tcp" || proxyType === "udp") && (
              <div className="space-y-1.5">
                <Label htmlFor="frp-proxy-remoteport">
                  {t("tunnel.remotePort")}
                </Label>
                <Input
                  id="frp-proxy-remoteport"
                  type="number"
                  min={0}
                  max={65535}
                  value={remotePort}
                  onChange={(e) => setRemotePort(e.target.value)}
                  className="font-mono text-sm"
                />
              </div>
            )}

            <div className="space-y-1.5">
              <Label>{t("tunnel.proxyProtocolVersion")}</Label>
              <Select
                value={proxyProtocolVersion}
                onValueChange={setProxyProtocolVersion}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">{t("tunnel.none")}</SelectItem>
                  <SelectItem value="v1">v1</SelectItem>
                  <SelectItem value="v2">v2</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {isWeb && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="frp-proxy-domains">
                  {t("tunnel.customDomains")}
                </Label>
                <Input
                  id="frp-proxy-domains"
                  value={customDomains}
                  onChange={(e) => setCustomDomains(e.target.value)}
                  placeholder="app.example.com"
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="frp-proxy-sub">{t("tunnel.subdomain")}</Label>
                <Input
                  id="frp-proxy-sub"
                  value={subdomain}
                  onChange={(e) => setSubdomain(e.target.value)}
                  placeholder={t("tunnel.optional")}
                  className="font-mono text-xs"
                />
              </div>
              {proxyType === "http" && (
                <>
                  <div className="space-y-1.5">
                    <Label htmlFor="frp-proxy-httpuser">
                      {t("tunnel.httpUser")}
                    </Label>
                    <Input
                      id="frp-proxy-httpuser"
                      value={httpUser}
                      onChange={(e) => setHttpUser(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("tunnel.httpPasswordSecret")}</Label>
                    <Select value={httpPassword} onValueChange={setHttpPassword}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={SECRET_NONE}>
                          {t("tunnel.noSecret")}
                        </SelectItem>
                        {frpSecrets.map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </>
              )}
            </div>
          )}

          {isSecretType && (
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
          )}

          {/* Client Plugin (whitelist) */}
          <div className="rounded-lg border border-border/60 p-3 space-y-3">
            <div className="space-y-1.5">
              <Label>{t("tunnel.pluginType")}</Label>
              <Select value={pluginType} onValueChange={setPluginType}>
                <SelectTrigger aria-label={t("tunnel.pluginType")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {PROXY_PLUGINS.map((pl) => (
                    <SelectItem
                      key={pl.value}
                      value={pl.value}
                      disabled={pl.disabled}
                    >
                      {pl.value === "__none__" ? t("tunnel.none") : pl.value}
                      {pl.disabled ? ` (${t("tunnel.q1DisabledShort")})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-[11px] text-muted-foreground">
                {t("tunnel.pluginQ1Note")}
              </p>
            </div>

            {pluginType !== "__none__" && pluginType !== "static_file" && pluginType !== "unix_domain_socket" && (
              <div className="space-y-1.5">
                <Label htmlFor="frp-plug-addr">{t("tunnel.pluginLocalAddr")}</Label>
                <Input
                  id="frp-plug-addr"
                  value={pluginLocalAddr}
                  onChange={(e) => setPluginLocalAddr(e.target.value)}
                  placeholder="127.0.0.1:8080"
                  className="font-mono text-xs"
                />
              </div>
            )}

            {pluginType === "static_file" && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label htmlFor="frp-plug-path">
                    {t("tunnel.pluginLocalPath")}
                  </Label>
                  <Input
                    id="frp-plug-path"
                    value={pluginLocalPath}
                    onChange={(e) => setPluginLocalPath(e.target.value)}
                    placeholder="/srv/public"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("tunnel.pluginPasswordSecret")}</Label>
                  <Select
                    value={pluginPassword}
                    onValueChange={setPluginPassword}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={SECRET_NONE}>
                        {t("tunnel.noSecret")}
                      </SelectItem>
                      {frpSecrets.map((s) => (
                        <SelectItem key={s.id} value={s.id}>
                          {s.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            )}

            {pluginType === "unix_domain_socket" && (
              <div className="space-y-1.5">
                <Label htmlFor="frp-plug-unix">{t("tunnel.pluginUnixPath")}</Label>
                <Input
                  id="frp-plug-unix"
                  value={pluginUnixPath}
                  onChange={(e) => setPluginUnixPath(e.target.value)}
                  placeholder="/var/run/service.sock"
                  className="font-mono text-xs"
                />
              </div>
            )}

            {isTLSPlugin && (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <Label>{t("tunnel.pluginTLSKeySecret")}</Label>
                  <Select value={pluginTLSKey} onValueChange={setPluginTLSKey}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={SECRET_NONE}>
                        {t("tunnel.noSecret")}
                      </SelectItem>
                      {frpSecrets.map((s) => (
                        <SelectItem key={s.id} value={s.id}>
                          {s.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="frp-plug-crt">{t("tunnel.pluginCertPEM")}</Label>
                  <textarea
                    id="frp-plug-crt"
                    className={textareaClass}
                    value={pluginCrtPem}
                    onChange={(e) => setPluginCrtPem(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                  />
                </div>
              </div>
            )}
          </div>

          {/* Header credential security warning */}
          <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{t("tunnel.q3HeaderCredentialWarning")}</span>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
            <Label htmlFor="frp-proxy-enabled" className="cursor-pointer">
              {t("tunnel.enabled")}
            </Label>
            <Switch
              id="frp-proxy-enabled"
              checked={enabled}
              onCheckedChange={setEnabled}
            />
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
