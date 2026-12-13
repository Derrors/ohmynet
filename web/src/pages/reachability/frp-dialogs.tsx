import * as React from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Copy,
  Download,
  FileUp,
  KeyRound,
  Loader2,
  Pause,
  Play,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { APIError, type SecretMetadata } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import type { AgentDTO } from "@/lib/agent-api";
import {
  tunnelApi,
  type FRPImportConflictMode,
  type FRPImportPreviewResponse,
  type FRPProxyDTO,
  type FRPProxyInput,
  type FRPServerDTO,
  type FRPServerInput,
  type FRPVisitorDTO,
  type FRPVisitorInput,
} from "@/lib/tunnel-api";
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

const SECRET_NONE = "__none__";
const AGENT_NONE = "__none__";

function extractHostFromAgentURL(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return "";
  }
}

const SERVER_PROTOCOLS: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "websocket" },
  { value: "wss" },
  { value: "kcp", disabled: true },
  { value: "quic", disabled: true },
];

const SERVER_AUTH_METHODS: Array<{ value: string; disabled?: boolean }> = [
  { value: "token" },
  { value: "none" },
  { value: "oidc", disabled: true },
];

const PROXY_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "udp" },
  { value: "http" },
  { value: "https" },
  { value: "tcpmux" },
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

const PROXY_PLUGINS: Array<{ value: string; disabled?: boolean }> = [
  { value: "__none__" },
  { value: "https2http" },
  { value: "https2https" },
  { value: "http2http" },
  { value: "http2https" },
  { value: "tls2raw" },
  { value: "static_file" },
  { value: "unix_domain_socket" },
  { value: "http_proxy", disabled: true },
  { value: "socks5", disabled: true },
];

const VISITOR_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

const textareaClass =
  "flex min-h-[84px] w-full rounded-md border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50";

// ==================== Server Form Dialog ====================

export interface ServerFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: FRPServerDTO | null;
  frpSecrets: SecretMetadata[];
  agents?: AgentDTO[];
  onSaved: () => void;
}

export function ServerFormDialog({
  open,
  onOpenChange,
  editing,
  frpSecrets,
  agents = [],
  onSaved,
}: ServerFormDialogProps) {
  const { t } = useTranslation();
  const [name, setName] = React.useState("");
  const [agentId, setAgentId] = React.useState(AGENT_NONE);
  const [serverAddr, setServerAddr] = React.useState("");
  const [serverPort, setServerPort] = React.useState("7000");
  const [user, setUser] = React.useState("");
  const [authMethod, setAuthMethod] = React.useState("token");
  const [authSecret, setAuthSecret] = React.useState(SECRET_NONE);
  const [protocol, setProtocol] = React.useState("tcp");
  const [tlsEnable, setTlsEnable] = React.useState(true);
  const [tlsServerName, setTlsServerName] = React.useState("");
  const [tlsClientKey, setTlsClientKey] = React.useState(SECRET_NONE);
  const [tlsClientCert, setTlsClientCert] = React.useState("");
  const [tlsTrustedCA, setTlsTrustedCA] = React.useState("");
  const [tlsInsecureSkipVerify, setTlsInsecureSkipVerify] = React.useState(false);
  const [description, setDescription] = React.useState("");
  const [enabled, setEnabled] = React.useState(true);
  const [autoStart, setAutoStart] = React.useState(false);
  const [formError, setFormError] = React.useState("");

  const isAgentLinked = agentId !== AGENT_NONE;
  const linkedAgent = React.useMemo(
    () => agents.find((a) => a.id === agentId) ?? null,
    [agents, agentId],
  );

  React.useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setAgentId(editing.agent_id || AGENT_NONE);
      setServerAddr(editing.server_addr);
      setServerPort(String(editing.server_port || 7000));
      setUser(editing.user || "");
      setAuthMethod(editing.auth_method || "token");
      setAuthSecret(editing.auth_secret || SECRET_NONE);
      setProtocol(editing.transport?.protocol || "tcp");
      setTlsEnable(editing.transport?.tls?.enable ?? true);
      setTlsServerName(editing.transport?.tls?.server_name || "");
      setTlsClientKey(editing.tls_client_key || SECRET_NONE);
      setTlsClientCert(editing.tls_client_cert || "");
      setTlsTrustedCA(editing.tls_trusted_ca || "");
      setTlsInsecureSkipVerify(Boolean(editing.tls_insecure_skip_verify));
      setDescription(editing.description || "");
      setEnabled(editing.enabled);
      setAutoStart(editing.auto_start);
    } else {
      setName("");
      setAgentId(AGENT_NONE);
      setServerAddr("");
      setServerPort("7000");
      setUser("");
      setAuthMethod("token");
      setAuthSecret(SECRET_NONE);
      setProtocol("tcp");
      setTlsEnable(true);
      setTlsServerName("");
      setTlsClientKey(SECRET_NONE);
      setTlsClientCert("");
      setTlsTrustedCA("");
      setTlsInsecureSkipVerify(false);
      setDescription("");
      setEnabled(true);
      setAutoStart(false);
    }
    setFormError("");
  }, [open, editing]);

  const handleAgentChange = (val: string) => {
    setAgentId(val);
    if (val === AGENT_NONE) return;
    const found = agents.find((a) => a.id === val);
    if (!found) return;
    const host = extractHostFromAgentURL(found.url);
    if (host) setServerAddr(host);
    const appliedPort = found.desired_frps_config?.applied_config?.bind_port;
    if (appliedPort) setServerPort(String(appliedPort));
    setAuthMethod("token");
    const appliedSec = found.desired_frps_config?.applied_auth_token_secret_id;
    if (appliedSec) setAuthSecret(appliedSec);
    setTlsEnable(true);
    setTlsServerName("ohmynet-frps.internal");
    setTlsInsecureSkipVerify(false);
  };

  const saveMutation = useMutation({
    mutationFn: (body: FRPServerInput) =>
      editing
        ? tunnelApi.updateServer(editing.id, body)
        : tunnelApi.createServer(body),
    onSuccess: (saved) => {
      toast.success(
        editing ? t("tunnel.serverUpdated") : t("tunnel.serverCreated"),
      );
      if (saved.warnings?.length) {
        for (const w of saved.warnings) {
          toast.warning(w);
        }
      }
      onSaved();
      onOpenChange(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const port = Number(serverPort);
    if (
      !name.trim() ||
      (!isAgentLinked &&
        (!serverAddr.trim() ||
          !Number.isInteger(port) ||
          port < 1 ||
          port > 65535))
    ) {
      setFormError(t("tunnel.serverInvalidFields"));
      return;
    }
    saveMutation.mutate({
      name: name.trim(),
      agent_id: isAgentLinked ? agentId : "",
      server_addr: serverAddr.trim(),
      server_port: Number.isInteger(port) && port >= 1 ? port : 7000,
      user: user.trim(),
      auth_method: isAgentLinked ? "token" : authMethod,
      auth_secret: authSecret === SECRET_NONE ? "" : authSecret,
      transport: {
        protocol,
        tls: {
          enable: isAgentLinked ? true : tlsEnable,
          server_name: isAgentLinked
            ? "ohmynet-frps.internal"
            : tlsServerName.trim() || undefined,
        },
      },
      tls_client_key: tlsClientKey === SECRET_NONE ? "" : tlsClientKey,
      tls_client_cert: tlsClientCert.trim(),
      tls_trusted_ca: tlsTrustedCA.trim(),
      tls_insecure_skip_verify: isAgentLinked ? false : tlsInsecureSkipVerify,
      description: description.trim(),
      enabled,
      auto_start: autoStart,
    });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl max-h-[90vh] overflow-y-auto">
        <form onSubmit={handleSubmit} className="space-y-4">
          <DialogHeader>
            <DialogTitle>
              {editing ? t("tunnel.editServer") : t("tunnel.addServer")}
            </DialogTitle>
            <DialogDescription>{t("tunnel.serverDialogDesc")}</DialogDescription>
          </DialogHeader>

          {agents.length > 0 && (
            <div className="space-y-2 rounded-lg border border-border/60 bg-muted/30 p-3">
              <div className="space-y-1.5">
                <Label>{t("tunnel.linkAgent")}</Label>
                <Select value={agentId} onValueChange={handleAgentChange}>
                  <SelectTrigger aria-label={t("tunnel.linkAgent")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={AGENT_NONE}>
                      {t("tunnel.linkAgentNone")}
                    </SelectItem>
                    {agents.map((a) => {
                      const ready = Boolean(
                        a.desired_frps_config?.applied_config &&
                          a.desired_frps_config?.applied_auth_token_secret_id,
                      );
                      return (
                        <SelectItem
                          key={a.id}
                          value={a.id}
                          disabled={!ready && editing?.agent_id !== a.id}
                        >
                          {a.name}
                          {!ready
                            ? ` (${t("tunnel.agentNotAppliedShort")})`
                            : ""}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>
              {isAgentLinked && (
                <p className="text-[11px] text-muted-foreground">
                  {t("tunnel.agentDerivedFieldsHint", {
                    name: linkedAgent?.name || editing?.agent_name || agentId,
                  })}
                </p>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="frp-srv-name">{t("tunnel.name")}</Label>
              <Input
                id="frp-srv-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="edge-frps"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-srv-user">{t("tunnel.user")}</Label>
              <Input
                id="frp-srv-user"
                value={user}
                onChange={(e) => setUser(e.target.value)}
                placeholder={t("tunnel.optional")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-srv-addr">{t("tunnel.serverAddr")}</Label>
              <Input
                id="frp-srv-addr"
                value={serverAddr}
                onChange={(e) => setServerAddr(e.target.value)}
                placeholder="frps.example.com"
                className="font-mono text-sm"
                disabled={isAgentLinked}
                required={!isAgentLinked}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="frp-srv-port">{t("tunnel.serverPort")}</Label>
              <Input
                id="frp-srv-port"
                type="number"
                min={1}
                max={65535}
                value={serverPort}
                onChange={(e) => setServerPort(e.target.value)}
                className="font-mono text-sm"
                disabled={isAgentLinked}
                required={!isAgentLinked}
              />
            </div>

            <div className="space-y-1.5">
              <Label>{t("tunnel.protocol")}</Label>
              <Select value={protocol} onValueChange={setProtocol}>
                <SelectTrigger aria-label={t("tunnel.protocol")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SERVER_PROTOCOLS.map((p) => (
                    <SelectItem
                      key={p.value}
                      value={p.value}
                      disabled={p.disabled}
                    >
                      {p.value}
                      {p.disabled ? ` (${t("tunnel.q1DisabledShort")})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-[11px] text-muted-foreground">
                {t("tunnel.protocolQ1Note")}
              </p>
            </div>

            <div className="space-y-1.5">
              <Label>{t("tunnel.authMethod")}</Label>
              <Select
                value={authMethod}
                onValueChange={setAuthMethod}
                disabled={isAgentLinked}
              >
                <SelectTrigger aria-label={t("tunnel.authMethod")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SERVER_AUTH_METHODS.map((m) => (
                    <SelectItem
                      key={m.value}
                      value={m.value}
                      disabled={m.disabled}
                    >
                      {m.value}
                      {m.disabled ? ` (${t("tunnel.q1DisabledShort")})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-[11px] text-muted-foreground">
                {t("tunnel.authQ1Note")}
              </p>
            </div>
          </div>

          {authMethod !== "none" && (
            <div className="space-y-1.5">
              <Label>{t("tunnel.authSecret")}</Label>
              <Select
                value={authSecret}
                onValueChange={setAuthSecret}
                disabled={isAgentLinked}
              >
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
              <p className="text-[11px] text-muted-foreground">
                {t("tunnel.frpSecretHint")}
              </p>
            </div>
          )}

          <div className="rounded-lg border border-border/60 p-3 space-y-3">
            <div className="flex items-center justify-between">
              <Label htmlFor="frp-tls-enable" className="cursor-pointer font-medium">
                {t("tunnel.tlsEnable")}
              </Label>
              <Switch
                id="frp-tls-enable"
                checked={isAgentLinked ? true : tlsEnable}
                onCheckedChange={setTlsEnable}
                disabled={isAgentLinked}
              />
            </div>

            {(isAgentLinked || tlsEnable || protocol === "wss") && (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="frp-tls-sni">{t("tunnel.tlsServerName")}</Label>
                    <Input
                      id="frp-tls-sni"
                      value={isAgentLinked ? "ohmynet-frps.internal" : tlsServerName}
                      onChange={(e) => setTlsServerName(e.target.value)}
                      placeholder={t("tunnel.tlsServerNamePlaceholder")}
                      className="font-mono text-xs"
                      disabled={isAgentLinked}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("tunnel.tlsClientKey")}</Label>
                    <Select value={tlsClientKey} onValueChange={setTlsClientKey}>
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
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="frp-tls-ca">{t("tunnel.tlsTrustedCA")}</Label>
                  <textarea
                    id="frp-tls-ca"
                    className={textareaClass}
                    value={
                      isAgentLinked && !tlsTrustedCA
                        ? t("tunnel.agentCADerivedPlaceholder")
                        : tlsTrustedCA
                    }
                    onChange={(e) => setTlsTrustedCA(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    disabled={isAgentLinked}
                  />
                </div>
                <div className="flex items-center justify-between rounded-lg border border-border/60 bg-background/60 px-3 py-2">
                  <div className="space-y-0.5 pr-3">
                    <Label htmlFor="frp-tls-insecure" className="cursor-pointer text-xs font-medium">
                      {t("tunnel.tlsInsecureSkipVerify")}
                    </Label>
                    <p className="text-[11px] text-muted-foreground">
                      {t("tunnel.tlsInsecureSkipVerifyHint")}
                    </p>
                  </div>
                  <Switch
                    id="frp-tls-insecure"
                    checked={isAgentLinked ? false : tlsInsecureSkipVerify}
                    onCheckedChange={setTlsInsecureSkipVerify}
                    disabled={isAgentLinked}
                  />
                </div>
                {tlsInsecureSkipVerify && !tlsTrustedCA.trim() && (
                  <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-2.5 py-2 text-xs text-destructive flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{t("tunnel.tlsUnverifiedWarning")}</span>
                  </div>
                )}
                {tlsInsecureSkipVerify && tlsTrustedCA.trim() && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-xs text-amber-800 dark:text-amber-300">
                    {t("tunnel.tlsCAPrecedenceHint")}
                  </div>
                )}
                <div className="space-y-1.5">
                  <Label htmlFor="frp-tls-cert">{t("tunnel.tlsClientCert")}</Label>
                  <textarea
                    id="frp-tls-cert"
                    className={textareaClass}
                    value={tlsClientCert}
                    onChange={(e) => setTlsClientCert(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="frp-srv-desc">{t("tunnel.description")}</Label>
            <Input
              id="frp-srv-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={t("tunnel.optional")}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
              <Label htmlFor="frp-srv-enabled" className="cursor-pointer">
                {t("tunnel.enabled")}
              </Label>
              <Switch
                id="frp-srv-enabled"
                checked={enabled}
                onCheckedChange={setEnabled}
              />
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
              <Label htmlFor="frp-srv-autostart" className="cursor-pointer">
                {t("tunnel.autoStart")}
              </Label>
              <Switch
                id="frp-srv-autostart"
                checked={autoStart}
                onCheckedChange={setAutoStart}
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

// ==================== Proxy Form Dialog ====================

export interface ProxyFormDialogProps {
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
      setFormError(err instanceof APIError ? err.message : String(err));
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

          {/* Client Plugin (Q1 whitelist) */}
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

          {/* Q3 #4 security warning */}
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

// ==================== Visitor Form Dialog ====================

export interface VisitorFormDialogProps {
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
      setFormError(err instanceof APIError ? err.message : String(err));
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

// ==================== Podux Import Dialog (§6) ====================

export interface ImportPoduxDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}

export function ImportPoduxDialog({
  open,
  onOpenChange,
  onImported,
}: ImportPoduxDialogProps) {
  const { t } = useTranslation();
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null);
  const [tomlText, setTomlText] = React.useState("");
  const [preview, setPreview] = React.useState<FRPImportPreviewResponse | null>(
    null,
  );
  const [conflictMode, setConflictMode] =
    React.useState<FRPImportConflictMode>("skip");
  const [serverNameOverride, setServerNameOverride] = React.useState("");
  const [errorMsg, setErrorMsg] = React.useState("");

  React.useEffect(() => {
    if (!open) {
      setSelectedFile(null);
      setTomlText("");
      setPreview(null);
      setConflictMode("skip");
      setServerNameOverride("");
      setErrorMsg("");
    }
  }, [open]);

  const previewMutation = useMutation({
    mutationFn: () =>
      selectedFile
        ? tunnelApi.previewImportFile(selectedFile)
        : tunnelApi.previewImportToml(tomlText),
    onSuccess: (data) => {
      setPreview(data);
      setServerNameOverride(data.server.name);
      setErrorMsg("");
    },
    onError: (err) => {
      setErrorMsg(err instanceof APIError ? err.message : String(err));
    },
  });

  const confirmMutation = useMutation({
    mutationFn: () => {
      const opts = {
        conflict_mode: conflictMode,
        server_name_override: serverNameOverride.trim() || undefined,
      };
      return selectedFile
        ? tunnelApi.confirmImportFile(selectedFile, opts)
        : tunnelApi.confirmImportToml(tomlText, opts);
    },
    onSuccess: (res) => {
      toast.success(
        t("tunnel.importSuccess", {
          proxies: res.proxies_created + res.proxies_renamed,
          visitors: res.visitors_created + res.visitors_renamed,
          secrets: res.secrets_created,
        }),
      );
      onImported();
      onOpenChange(false);
    },
    onError: (err) => {
      setErrorMsg(err instanceof APIError ? err.message : String(err));
    },
  });

  const canPreview = Boolean(selectedFile || tomlText.trim());

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileUp className="w-5 h-5 text-primary" />
            {t("tunnel.importTitle")}
          </DialogTitle>
          <DialogDescription>{t("tunnel.importDesc")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="frp-import-file">{t("tunnel.importUploadLabel")}</Label>
            <Input
              id="frp-import-file"
              type="file"
              accept=".toml,.zip"
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null;
                setSelectedFile(f);
                setPreview(null);
                setErrorMsg("");
              }}
            />
            <p className="text-[11px] text-muted-foreground">
              {t("tunnel.importSizeLimit")}
            </p>
          </div>

          {!selectedFile && (
            <div className="space-y-1.5">
              <Label htmlFor="frp-import-toml">{t("tunnel.importPasteLabel")}</Label>
              <textarea
                id="frp-import-toml"
                className={`${textareaClass} min-h-[120px]`}
                value={tomlText}
                onChange={(e) => {
                  setTomlText(e.target.value);
                  setPreview(null);
                }}
                placeholder={'serverAddr = "frps.example.com"\nserverPort = 7000'}
              />
            </div>
          )}

          <div className="flex justify-end">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!canPreview || previewMutation.isPending}
              onClick={() => previewMutation.mutate()}
            >
              {previewMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("tunnel.importPreviewBtn")}
            </Button>
          </div>

          {preview && (
            <div className="space-y-3 rounded-xl border border-border/70 bg-muted/30 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-sm">
                  {preview.server.server_addr}:{preview.server.server_port} (
                  {preview.server.protocol})
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline">{preview.format.toUpperCase()}</Badge>
                  {preview.server.is_duplicate && (
                    <Badge variant="secondary">
                      {t("tunnel.importDuplicate")}
                    </Badge>
                  )}
                  {preview.server.will_disable && (
                    <Badge variant="destructive">
                      {t("tunnel.importWillDisable")}
                    </Badge>
                  )}
                  {preview.server.secret_fields.length > 0 && (
                    <Badge variant="outline" className="gap-1">
                      <KeyRound className="w-3 h-3" />
                      {t("tunnel.importVaultBadge", {
                        count: preview.server.secret_fields.length,
                      })}
                    </Badge>
                  )}
                </div>
              </div>

              {preview.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 space-y-1 text-amber-800 dark:text-amber-300">
                  <div className="font-medium flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    {t("tunnel.importWarnings", {
                      count: preview.warnings.length,
                    })}
                  </div>
                  <ul className="list-disc pl-5 space-y-0.5">
                    {preview.warnings.map((w, idx) => (
                      <li key={idx}>
                        <span className="font-mono">{w.code}</span>
                        {w.target ? ` [${w.target}]` : ""}
                        {w.detail ? `: ${w.detail}` : ""}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="font-medium">
                  {t("tunnel.proxies")} ({preview.proxies.length})
                </div>
                {preview.proxies.length === 0 ? (
                  <p className="text-muted-foreground">{t("tunnel.noProxies")}</p>
                ) : (
                  <div className="space-y-1 max-h-40 overflow-y-auto">
                    {preview.proxies.map((p) => (
                      <div
                        key={p.name}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/50"
                      >
                        <div>
                          <span className="font-medium font-mono">{p.name}</span>{" "}
                          <Badge variant="outline" className="text-[10px]">
                            {p.proxy_type}
                          </Badge>
                          {p.original_name && (
                            <span className="text-muted-foreground ml-1.5">
                              ({p.original_name})
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          {p.secret_fields.length > 0 && (
                            <Badge variant="outline" className="text-[10px] gap-1">
                              <KeyRound className="w-2.5 h-2.5" />
                              {t("tunnel.importVaultBadge", {
                                count: p.secret_fields.length,
                              })}
                            </Badge>
                          )}
                          {p.is_duplicate && (
                            <Badge variant="secondary" className="text-[10px]">
                              {t("tunnel.importDuplicate")}
                            </Badge>
                          )}
                          {p.will_reject && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillReject")}
                            </Badge>
                          )}
                          {p.will_disable && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillDisable")}
                            </Badge>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <div className="font-medium">
                  {t("tunnel.visitors")} ({preview.visitors.length})
                </div>
                {preview.visitors.length === 0 ? (
                  <p className="text-muted-foreground">{t("tunnel.noVisitors")}</p>
                ) : (
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {preview.visitors.map((v) => (
                      <div
                        key={v.name}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/50"
                      >
                        <div>
                          <span className="font-medium font-mono">{v.name}</span>{" "}
                          <Badge variant="outline" className="text-[10px]">
                            {v.visitor_type}
                          </Badge>
                          <span className="text-muted-foreground ml-1.5 font-mono">
                            → {v.server_name}
                          </span>
                        </div>
                        <div className="flex items-center gap-1">
                          {v.secret_fields.length > 0 && (
                            <Badge variant="outline" className="text-[10px] gap-1">
                              <KeyRound className="w-2.5 h-2.5" />
                              {t("tunnel.importVaultBadge", {
                                count: v.secret_fields.length,
                              })}
                            </Badge>
                          )}
                          {v.will_disable && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillDisable")}
                            </Badge>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-border/50">
                <div className="space-y-1">
                  <Label htmlFor="frp-import-srv-name">
                    {t("tunnel.importServerName")}
                  </Label>
                  <Input
                    id="frp-import-srv-name"
                    value={serverNameOverride}
                    onChange={(e) => setServerNameOverride(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <Label>{t("tunnel.importConflictMode")}</Label>
                  <Select
                    value={conflictMode}
                    onValueChange={(v) =>
                      setConflictMode(v as FRPImportConflictMode)
                    }
                  >
                    <SelectTrigger aria-label={t("tunnel.importConflictMode")}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="skip">
                        {t("tunnel.conflictSkip")}
                      </SelectItem>
                      <SelectItem value="rename">
                        {t("tunnel.conflictRename")}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </div>
          )}

          {errorMsg && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {errorMsg}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            disabled={!preview || Boolean(preview.server.will_reject) || confirmMutation.isPending}
            onClick={() => confirmMutation.mutate()}
          >
            {confirmMutation.isPending && (
              <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
            )}
            {t("tunnel.importConfirmBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ==================== Export TOML Dialog ====================

export interface ExportTomlDialogProps {
  server: FRPServerDTO | null;
  onClose: () => void;
  isAdmin: boolean;
}

export function ExportTomlDialog({
  server,
  onClose,
  isAdmin,
}: ExportTomlDialogProps) {
  const { t } = useTranslation();
  const [includeSecrets, setIncludeSecrets] = React.useState(false);

  React.useEffect(() => {
    if (!server) setIncludeSecrets(false);
  }, [server]);

  const exportQuery = useQuery({
    queryKey: ["tunnel", "export", server?.id, includeSecrets],
    queryFn: () => tunnelApi.exportServer(server!.id, includeSecrets),
    enabled: Boolean(server),
  });

  const handleCopy = async () => {
    if (!exportQuery.data?.toml) return;
    const ok = await copyToClipboard(exportQuery.data.toml);
    if (ok) {
      toast.success(t("tunnel.copiedToast"));
    }
  };

  const handleDownload = () => {
    if (!exportQuery.data?.toml || !server) return;
    const blob = new Blob([exportQuery.data.toml], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${server.name}-frpc.toml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog open={Boolean(server)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {t("tunnel.exportTitle", { name: server?.name ?? "" })}
          </DialogTitle>
          <DialogDescription>{t("tunnel.exportDesc")}</DialogDescription>
        </DialogHeader>

        {isAdmin && (
          <div className="flex items-center justify-between rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs">
            <Label htmlFor="frp-export-secrets" className="cursor-pointer">
              {t("tunnel.exportIncludeSecrets")}
            </Label>
            <Switch
              id="frp-export-secrets"
              checked={includeSecrets}
              onCheckedChange={setIncludeSecrets}
            />
          </div>
        )}

        {exportQuery.isLoading ? (
          <div className="py-10 flex justify-center">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : exportQuery.error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {exportQuery.error instanceof APIError
              ? exportQuery.error.message
              : String(exportQuery.error)}
          </div>
        ) : (
          <pre className="rounded-lg border border-border bg-muted/40 p-3 text-xs font-mono overflow-x-auto max-h-[50vh] whitespace-pre-wrap break-all">
            {exportQuery.data?.toml ?? ""}
          </pre>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={!exportQuery.data?.toml}
            onClick={() => void handleCopy()}
            className="gap-1.5"
          >
            <Copy className="w-3.5 h-3.5" />
            {t("tunnel.copy")}
          </Button>
          <Button
            type="button"
            disabled={!exportQuery.data?.toml}
            onClick={handleDownload}
            className="gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            {t("tunnel.download")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ==================== Live SSE Logs Dialog ====================

export interface ServerLogsDialogProps {
  server: FRPServerDTO | null;
  onClose: () => void;
}

const LOG_SSE_INITIAL_BACKOFF_MS = 1000;
const LOG_SSE_MAX_BACKOFF_MS = 30_000;
const LOG_SSE_MAX_RETRIES = 10;

export function ServerLogsDialog({ server, onClose }: ServerLogsDialogProps) {
  const { t } = useTranslation();
  const [lines, setLines] = React.useState<string[]>([]);
  const [paused, setPaused] = React.useState(false);
  const [level, setLevel] = React.useState("info");
  const [connected, setConnected] = React.useState(false);
  const pausedRef = React.useRef(paused);
  pausedRef.current = paused;

  React.useEffect(() => {
    if (!server) {
      setLines([]);
      setConnected(false);
      return;
    }
    let closed = false;
    let es: EventSource | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let retryAttempt = 0;
    let tailLoaded = false;

    const closeEventSource = () => {
      if (!es) return;
      es.onopen = null;
      es.onmessage = null;
      es.onerror = null;
      es.close();
      es = null;
    };

    const scheduleReconnect = () => {
      if (closed || retryAttempt >= LOG_SSE_MAX_RETRIES) return;
      const delay = Math.min(
        LOG_SSE_INITIAL_BACKOFF_MS * Math.pow(2, retryAttempt),
        LOG_SSE_MAX_BACKOFF_MS,
      );
      retryAttempt += 1;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
      }
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (closed) return;
      try {
        if (!tailLoaded) {
          const tail = await tunnelApi.tailLogs(server.id, level, 200);
          if (closed) return;
          setLines(tail.lines ?? []);
          tailLoaded = true;
        }
        // 每次建连都申请全新一次性 ticket，避免浏览器原生重连复用过期票据
        const ticket = await tunnelApi.issueLogTicket();
        if (closed) return;
        const url = `/api/tunnel/servers/${encodeURIComponent(server.id)}/logs/stream?ticket=${encodeURIComponent(ticket.ticket)}&level=${encodeURIComponent(level)}`;
        const source = new EventSource(url);
        es = source;
        source.onopen = () => {
          if (closed || es !== source) return;
          retryAttempt = 0;
          setConnected(true);
        };
        source.onmessage = (ev) => {
          if (closed || es !== source || pausedRef.current) return;
          setLines((prev) => {
            const next = [...prev, String(ev.data)];
            return next.length > 500 ? next.slice(next.length - 500) : next;
          });
        };
        source.onerror = () => {
          if (es === source) {
            closeEventSource();
          } else {
            source.close();
          }
          if (!closed) {
            setConnected(false);
            scheduleReconnect();
          }
        };
      } catch {
        if (!closed) {
          setConnected(false);
          scheduleReconnect();
        }
      }
    };

    void connect();
    return () => {
      closed = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      closeEventSource();
    };
  }, [server, level]);

  return (
    <Dialog open={Boolean(server)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-3xl max-h-[90vh] flex flex-col">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {t("tunnel.logsTitle", { name: server?.name ?? "" })}
            <Badge variant={connected ? "default" : "secondary"} className="text-[10px]">
              {connected ? t("tunnel.logsLive") : t("tunnel.logsDisconnected")}
            </Badge>
          </DialogTitle>
          <DialogDescription>{t("tunnel.logsDesc")}</DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Select value={level} onValueChange={setLevel}>
              <SelectTrigger className="w-28 h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="debug">debug</SelectItem>
                <SelectItem value="info">info</SelectItem>
                <SelectItem value="warn">warn</SelectItem>
                <SelectItem value="error">error</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPaused((p) => !p)}
              className="gap-1.5"
            >
              {paused ? (
                <>
                  <Play className="w-3.5 h-3.5" />
                  {t("tunnel.logsResume")}
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5" />
                  {t("tunnel.logsPause")}
                </>
              )}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setLines([])}
              className="gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              {t("tunnel.logsClear")}
            </Button>
          </div>
        </div>

        <pre className="flex-1 min-h-[280px] max-h-[55vh] overflow-auto rounded-lg border border-border bg-zinc-950 text-zinc-100 p-3 text-xs font-mono whitespace-pre-wrap break-all">
          {lines.length > 0 ? lines.join("\n") : t("tunnel.logsEmpty")}
        </pre>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
