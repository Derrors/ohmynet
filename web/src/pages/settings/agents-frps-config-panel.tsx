import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Loader2, Save, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { type SecretMetadata } from "@/lib/api/secrets-api";
import { agentApi, type AgentDTO, type FRPSConfig } from "@/lib/api/agent-api";
import { formatApiError } from "@/lib/format-api-error";
import { SECRET_NONE } from "@/lib/queries/secrets-queries";
import { formatTimestamp } from "@/lib/utils";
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
import {
  formatAllowPorts,
  LOG_LEVELS,
  parseAllowPorts,
} from "./agents-helpers";

interface AgentsFRPSConfigPanelProps {
  agent: AgentDTO;
  frpSecrets: SecretMetadata[];
  isAdmin: boolean;
  locale: string;
  /** apply/revert 成功后递增，用于重置脏状态并允许从服务端最新状态回填 */
  resetSignal: number;
  isPreviewPending: boolean;
  onPreview: (agentId: string) => void;
  onChanged: () => void;
}

export function AgentsFRPSConfigPanel({
  agent,
  frpSecrets,
  isAdmin,
  locale,
  resetSignal,
  isPreviewPending,
  onPreview,
  onChanged,
}: AgentsFRPSConfigPanelProps) {
  const { t } = useTranslation();

  // frps 期望配置表单状态
  const [bindPort, setBindPort] = React.useState("7000");
  const [vhostHTTPPort, setVhostHTTPPort] = React.useState("0");
  const [vhostHTTPSPort, setVhostHTTPSPort] = React.useState("0");
  const [subdomainHost, setSubdomainHost] = React.useState("");
  const [tlsForce, setTlsForce] = React.useState(true);
  const [maxPoolCount, setMaxPoolCount] = React.useState("5");
  const [maxPortsPerClient, setMaxPortsPerClient] = React.useState("0");
  const [allowPortsText, setAllowPortsText] = React.useState("");
  const [logLevel, setLogLevel] = React.useState("info");
  const [authTokenSecretId, setAuthTokenSecretId] = React.useState(SECRET_NONE);
  const [cfgError, setCfgError] = React.useState("");
  const [cfgDirty, setCfgDirty] = React.useState(false);
  const hydratedAgentIdRef = React.useRef<string | null>(null);
  const lastResetSignalRef = React.useRef<number>(resetSignal);

  React.useEffect(() => {
    const agentChanged = hydratedAgentIdRef.current !== agent.id;
    const forceReset = lastResetSignalRef.current !== resetSignal;
    // 仅在切换 Agent、显式重置或用户尚未编辑时从服务端回填，避免 30s 轮询覆盖未保存修改
    if (!agentChanged && !forceReset && cfgDirty) {
      return;
    }
    hydratedAgentIdRef.current = agent.id;
    lastResetSignalRef.current = resetSignal;
    const cfg = agent.desired_frps_config?.config;
    setBindPort(String(cfg?.bind_port ?? 7000));
    setVhostHTTPPort(String(cfg?.vhost_http_port ?? 0));
    setVhostHTTPSPort(String(cfg?.vhost_https_port ?? 0));
    setSubdomainHost(cfg?.sub_domain_host ?? "");
    setTlsForce(cfg?.tls_force ?? true);
    setMaxPoolCount(String(cfg?.max_pool_count ?? 5));
    setMaxPortsPerClient(String(cfg?.max_ports_per_client ?? 0));
    setAllowPortsText(formatAllowPorts(cfg?.allow_ports));
    setLogLevel(cfg?.log_level || "info");
    setAuthTokenSecretId(
      agent.desired_frps_config?.auth_token_secret_id || SECRET_NONE,
    );
    setCfgError("");
    if (agentChanged || forceReset) {
      setCfgDirty(false);
    }
  }, [agent, cfgDirty, resetSignal]);

  const saveFRPSMutation = useMutation({
    mutationFn: ({
      id,
      config,
      secretId,
    }: {
      id: string;
      config: FRPSConfig;
      secretId: string;
    }) =>
      agentApi.saveFRPSConfig(id, {
        config,
        auth_token_secret_id: secretId,
      }),
    onSuccess: () => {
      setCfgDirty(false);
      toast.success(t("agents.frpsSaved"));
      onChanged();
    },
    onError: (err) => {
      setCfgError(formatApiError(t, err, { domain: "agent" }));
    },
  });

  const buildCurrentFRPSConfig = (): FRPSConfig | null => {
    setCfgError("");
    const bp = Number(bindPort);
    const hp = Number(vhostHTTPPort || 0);
    const hsp = Number(vhostHTTPSPort || 0);
    const pool = Number(maxPoolCount || 5);
    const maxP = Number(maxPortsPerClient || 0);
    if (!Number.isInteger(bp) || bp < 1 || bp > 65535) {
      setCfgError(t("agents.invalidBindPort"));
      return null;
    }
    if (
      !Number.isInteger(hp) ||
      hp < 0 ||
      hp > 65535 ||
      !Number.isInteger(hsp) ||
      hsp < 0 ||
      hsp > 65535
    ) {
      setCfgError(t("agents.invalidVhostPort"));
      return null;
    }
    const parsedAllow = parseAllowPorts(allowPortsText);
    if (parsedAllow === null) {
      setCfgError(t("agents.invalidAllowPorts"));
      return null;
    }
    if (authTokenSecretId === SECRET_NONE) {
      setCfgError(t("agents.authTokenRequired"));
      return null;
    }
    return {
      bind_port: bp,
      vhost_http_port: hp,
      vhost_https_port: hsp,
      sub_domain_host: subdomainHost.trim(),
      tls_force: tlsForce,
      max_pool_count: pool > 0 ? pool : 5,
      allow_ports: parsedAllow,
      max_ports_per_client: maxP >= 0 ? maxP : 0,
      log_level: logLevel,
    };
  };

  const handleSaveConfig = (e: React.FormEvent) => {
    e.preventDefault();
    const cfg = buildCurrentFRPSConfig();
    if (!cfg) return;
    saveFRPSMutation.mutate({
      id: agent.id,
      config: cfg,
      secretId: authTokenSecretId,
    });
  };

  const handleSaveAndPreview = async () => {
    const cfg = buildCurrentFRPSConfig();
    if (!cfg) return;
    try {
      await saveFRPSMutation.mutateAsync({
        id: agent.id,
        config: cfg,
        secretId: authTokenSecretId,
      });
      onPreview(agent.id);
    } catch {
      // 错误信息已在 saveFRPSMutation.onError 中写入 cfgError
    }
  };

  const hasAppliedFRPS = Boolean(
    agent.desired_frps_config?.applied_config &&
      agent.desired_frps_config?.applied_auth_token_secret_id,
  );

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-primary" />
              {t("agents.frpsConfigTitle", { name: agent.name })}
            </CardTitle>
            <CardDescription>{t("agents.frpsConfigDesc")}</CardDescription>
          </div>
          {agent.desired_frps_config?.applied_version && (
            <Badge variant="outline" className="font-mono text-xs self-start">
              v{agent.desired_frps_config.applied_version}
              {agent.desired_frps_config.last_applied_at
                ? ` · ${formatTimestamp(agent.desired_frps_config.last_applied_at, locale)}`
                : ""}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent>
        {!hasAppliedFRPS && (
          <div className="mb-4 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-900 dark:text-sky-200">
            {t("agents.notAppliedYetHint")}
          </div>
        )}

        <form onSubmit={handleSaveConfig} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-bind-port">
                {t("agents.fields.bindPort")}
              </Label>
              <Input
                id="agent-frps-bind-port"
                type="number"
                min={1}
                max={65535}
                value={bindPort}
                onChange={(e) => {
                  setCfgDirty(true);
                  setBindPort(e.target.value);
                }}
                disabled={!isAdmin}
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-http-port">
                {t("agents.fields.vhostHTTPPort")}
              </Label>
              <Input
                id="agent-frps-http-port"
                type="number"
                min={0}
                max={65535}
                value={vhostHTTPPort}
                onChange={(e) => {
                  setCfgDirty(true);
                  setVhostHTTPPort(e.target.value);
                }}
                disabled={!isAdmin}
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-https-port">
                {t("agents.fields.vhostHTTPSPort")}
              </Label>
              <Input
                id="agent-frps-https-port"
                type="number"
                min={0}
                max={65535}
                value={vhostHTTPSPort}
                onChange={(e) => {
                  setCfgDirty(true);
                  setVhostHTTPSPort(e.target.value);
                }}
                disabled={!isAdmin}
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-subdomain">
                {t("agents.fields.subdomainHost")}
              </Label>
              <Input
                id="agent-frps-subdomain"
                value={subdomainHost}
                onChange={(e) => {
                  setCfgDirty(true);
                  setSubdomainHost(e.target.value);
                }}
                placeholder="frp.example.com"
                disabled={!isAdmin}
                className="font-mono text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t("agents.fields.authToken")}</Label>
              <Select
                value={authTokenSecretId}
                onValueChange={(v) => {
                  setCfgDirty(true);
                  setAuthTokenSecretId(v);
                }}
                disabled={!isAdmin}
              >
                <SelectTrigger aria-label={t("agents.fields.authToken")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={SECRET_NONE}>
                    {t("agents.selectFrpSecret")}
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
              <Label>{t("agents.fields.logLevel")}</Label>
              <Select
                value={logLevel}
                onValueChange={(v) => {
                  setCfgDirty(true);
                  setLogLevel(v);
                }}
                disabled={!isAdmin}
              >
                <SelectTrigger aria-label={t("agents.fields.logLevel")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {LOG_LEVELS.map((lvl) => (
                    <SelectItem key={lvl} value={lvl}>
                      {lvl}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-allow-ports">
                {t("agents.fields.allowPorts")}
              </Label>
              <Input
                id="agent-frps-allow-ports"
                value={allowPortsText}
                onChange={(e) => {
                  setCfgDirty(true);
                  setAllowPortsText(e.target.value);
                }}
                placeholder="10000-20000, 8080"
                disabled={!isAdmin}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-pool">
                {t("agents.fields.maxPoolCount")}
              </Label>
              <Input
                id="agent-frps-pool"
                type="number"
                min={1}
                max={200}
                value={maxPoolCount}
                onChange={(e) => {
                  setCfgDirty(true);
                  setMaxPoolCount(e.target.value);
                }}
                disabled={!isAdmin}
                className="font-mono"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="agent-frps-max-ports">
                {t("agents.fields.maxPortsPerClient")}
              </Label>
              <Input
                id="agent-frps-max-ports"
                type="number"
                min={0}
                max={1000}
                value={maxPortsPerClient}
                onChange={(e) => {
                  setCfgDirty(true);
                  setMaxPortsPerClient(e.target.value);
                }}
                disabled={!isAdmin}
                className="font-mono"
              />
            </div>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
            <div className="space-y-0.5 pr-3">
              <Label
                htmlFor="agent-frps-tls-force"
                className="text-sm font-medium cursor-pointer"
              >
                {t("agents.fields.tlsForce")}
              </Label>
              <p className="text-xs text-muted-foreground">
                {t("agents.fields.tlsForceHint")}
              </p>
            </div>
            <Switch
              id="agent-frps-tls-force"
              checked={tlsForce}
              onCheckedChange={(checked) => {
                setCfgDirty(true);
                setTlsForce(checked);
              }}
              disabled={!isAdmin}
            />
          </div>

          {cfgError && (
            <p className="text-xs text-destructive" role="alert">
              {cfgError}
            </p>
          )}

          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="submit"
                variant="outline"
                size="sm"
                disabled={saveFRPSMutation.isPending}
                className="gap-1.5"
              >
                {saveFRPSMutation.isPending ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Save className="w-3.5 h-3.5" />
                )}
                {t("agents.saveConfig")}
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => void handleSaveAndPreview()}
                disabled={saveFRPSMutation.isPending || isPreviewPending}
                className="gap-1.5"
              >
                {isPreviewPending ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" />
                )}
                {t("agents.previewAndApply")}
              </Button>
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
