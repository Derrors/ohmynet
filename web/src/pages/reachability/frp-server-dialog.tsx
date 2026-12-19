import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Loader2,
} from "lucide-react";
import { toast } from "sonner";
import type { SecretMetadata } from "@/lib/api/secrets-api";
import type { AgentDTO } from "@/lib/api/agent-api";
import { SECRET_NONE } from "@/lib/queries/secrets-queries";
import {
  tunnelApi,
  type FRPServerDTO,
  type FRPServerInput,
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
  AGENT_NONE,
  extractHostFromAgentURL,
  SERVER_PROTOCOLS,
  SERVER_AUTH_METHODS,
  textareaClass,
} from "./frp-dialog-shared";

// ==================== Server Form Dialog ====================

interface ServerFormDialogProps {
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
      setFormError(formatTunnelAPIError(err, t));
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
