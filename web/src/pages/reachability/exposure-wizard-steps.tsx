import type * as React from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ExternalLink, Loader2, Plus } from "lucide-react";
import type { ACMEAccountDTO } from "@/lib/acme-api";
import type { DNSProviderDTO, IPSourceDTO } from "@/lib/ddns-api";
import type {
  ExposureAccessMode,
  ExposureStrategy,
  ExposureTLSMode,
  PortForwardAvailabilityDTO,
  ServiceDTO,
} from "@/lib/exposure-api";
import type { SecretMetadata } from "@/lib/secrets-api";
import type { FRPServerDTO } from "@/lib/tunnel-api";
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
import { Switch } from "@/components/ui/switch";
import { NONE_VAL, type WizardForm } from "./exposure-wizard-form";

export interface WizardStepServiceProps {
  form: WizardForm;
  setForm: React.Dispatch<React.SetStateAction<WizardForm>>;
  services: ServiceDTO[];
  showInlineService: boolean;
  setShowInlineService: (show: boolean) => void;
  inlineSvcName: string;
  setInlineSvcName: (v: string) => void;
  inlineSvcScheme: "http" | "https";
  setInlineSvcScheme: (v: "http" | "https") => void;
  inlineSvcHost: string;
  setInlineSvcHost: (v: string) => void;
  inlineSvcPort: string;
  setInlineSvcPort: (v: string) => void;
  creatingSvc: boolean;
  onCreateInlineService: () => void;
}

export function WizardStepService({
  form,
  setForm,
  services,
  showInlineService,
  setShowInlineService,
  inlineSvcName,
  setInlineSvcName,
  inlineSvcScheme,
  setInlineSvcScheme,
  inlineSvcHost,
  setInlineSvcHost,
  inlineSvcPort,
  setInlineSvcPort,
  creatingSvc,
  onCreateInlineService,
}: WizardStepServiceProps) {
  const { t } = useTranslation();

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label>{t("exposure.wizard.selectService")}</Label>
        <Select
          value={form.service || NONE_VAL}
          onValueChange={(v) =>
            setForm({ ...form, service: v === NONE_VAL ? "" : v })
          }
        >
          <SelectTrigger data-testid="wizard-service-select">
            <SelectValue
              placeholder={t("exposure.wizard.selectServicePlaceholder")}
            />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={NONE_VAL}>
              {t("exposure.wizard.selectServicePlaceholder")}
            </SelectItem>
            {services.map((s) => (
              <SelectItem key={s.id} value={s.id}>
                {s.name} ({s.scheme}://{s.host}:{s.port})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {!showInlineService ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setShowInlineService(true)}
        >
          <Plus className="w-4 h-4 mr-1.5" />
          {t("exposure.wizard.createInlineService")}
        </Button>
      ) : (
        <div className="rounded-lg border p-3 space-y-3 bg-muted/20">
          <div className="text-xs font-medium">
            {t("exposure.wizard.createInlineService")}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <Input
              value={inlineSvcName}
              onChange={(e) => setInlineSvcName(e.target.value)}
              placeholder={t("services.fields.name")}
            />
            <Select
              value={inlineSvcScheme}
              onValueChange={(v) => setInlineSvcScheme(v as "http" | "https")}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="http">http</SelectItem>
                <SelectItem value="https">https</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={inlineSvcHost}
              onChange={(e) => setInlineSvcHost(e.target.value)}
              placeholder="192.168.1.50"
            />
            <Input
              type="number"
              value={inlineSvcPort}
              onChange={(e) => setInlineSvcPort(e.target.value)}
              placeholder="8080"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => setShowInlineService(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={onCreateInlineService}
              disabled={creatingSvc}
            >
              {creatingSvc && (
                <Loader2 className="w-3.5 h-3.5 mr-1 animate-spin" />
              )}
              {t("common.save")}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export interface WizardStepHostnameProps {
  form: WizardForm;
  setForm: React.Dispatch<React.SetStateAction<WizardForm>>;
  providers: DNSProviderDTO[];
  eligibleIPv6Sources: IPSourceDTO[];
  selectedIPv6Source?: IPSourceDTO;
}

export function WizardStepHostname({
  form,
  setForm,
  providers,
  eligibleIPv6Sources,
  selectedIPv6Source,
}: WizardStepHostnameProps) {
  const { t } = useTranslation();

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="exp-hostname">{t("exposure.fields.hostname")}</Label>
        <Input
          id="exp-hostname"
          value={form.hostname}
          onChange={(e) => setForm({ ...form, hostname: e.target.value })}
          placeholder="app.example.com"
          data-testid="wizard-hostname-input"
        />
        <p className="text-xs text-muted-foreground">
          {t("exposure.fields.hostnameHint")}
        </p>
      </div>

      <div className="space-y-1.5">
        <Label>{t("exposure.fields.dnsProvider")}</Label>
        <Select
          value={form.dns_provider || NONE_VAL}
          onValueChange={(v) =>
            setForm({ ...form, dns_provider: v === NONE_VAL ? "" : v })
          }
        >
          <SelectTrigger data-testid="wizard-dns-provider-select">
            <SelectValue
              placeholder={t("exposure.fields.dnsProviderPlaceholder")}
            />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={NONE_VAL}>
              {t("exposure.fields.dnsProviderPlaceholder")}
            </SelectItem>
            {providers.map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.name} ({p.type})
                {p.zones && p.zones.length > 0 ? ` [${p.zones.join(", ")}]` : ""}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div className="space-y-1.5">
          <Label htmlFor="exp-ttl">{t("exposure.fields.dnsTTL")}</Label>
          <Input
            id="exp-ttl"
            type="number"
            min={60}
            max={86400}
            value={form.dns_ttl}
            onChange={(e) => setForm({ ...form, dns_ttl: e.target.value })}
          />
        </div>
        <div className="flex items-center justify-between rounded-lg border p-3">
          <Label className="text-xs">{t("exposure.fields.dnsProxied")}</Label>
          <Switch
            checked={form.dns_proxied}
            onCheckedChange={(v) => setForm({ ...form, dns_proxied: v })}
          />
        </div>
      </div>

      <div className="space-y-1.5">
        <Label>{t("exposure.fields.ipv6IPSource")}</Label>
        <Select
          value={form.ipv6_ip_source || NONE_VAL}
          onValueChange={(v) =>
            setForm({
              ...form,
              ipv6_ip_source: v === NONE_VAL ? "" : v,
            })
          }
        >
          <SelectTrigger>
            <SelectValue placeholder={t("exposure.fields.ipv6IPSourceAuto")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={NONE_VAL}>
              {t("exposure.fields.ipv6IPSourceAuto")}
            </SelectItem>
            {eligibleIPv6Sources.map((src) => (
              <SelectItem key={src.id} value={src.id}>
                {src.name} ({src.kind})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {selectedIPv6Source?.kind === "static" && (
          <p className="text-xs text-amber-700 dark:text-amber-300">
            {t("exposure.fields.ipv6StaticWarn")}
          </p>
        )}
      </div>
    </div>
  );
}

export interface WizardStepStrategyProps {
  form: WizardForm;
  setForm: React.Dispatch<React.SetStateAction<WizardForm>>;
  frpServers: FRPServerDTO[];
  selectedFRPServer?: FRPServerDTO;
  pfAvailability?: PortForwardAvailabilityDTO;
  onCloseDialog: () => void;
}

export function WizardStepStrategy({
  form,
  setForm,
  frpServers,
  selectedFRPServer,
  pfAvailability,
  onCloseDialog,
}: WizardStepStrategyProps) {
  const { t } = useTranslation();

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label>{t("exposure.fields.strategy")}</Label>
        <Select
          value={form.strategy}
          onValueChange={(v) => {
            const next = v as ExposureStrategy;
            setForm((prev) => ({
              ...prev,
              strategy: next,
              tls_mode: next === "port_forward" ? "acme" : prev.tls_mode,
              access:
                next === "port_forward" && prev.access === "lan_only"
                  ? "public"
                  : prev.access,
            }));
          }}
        >
          <SelectTrigger data-testid="wizard-strategy-select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="auto">
              {t("exposure.strategies.auto")}
            </SelectItem>
            <SelectItem value="frp">{t("exposure.strategies.frp")}</SelectItem>
            <SelectItem value="ipv6">
              {t("exposure.strategies.ipv6")}
            </SelectItem>
            <SelectItem value="hybrid">
              {t("exposure.strategies.hybrid")}
            </SelectItem>
            <SelectItem
              value="port_forward"
              disabled={
                !pfAvailability?.available && form.strategy !== "port_forward"
              }
              data-testid="wizard-strategy-port-forward-option"
            >
              {t("exposure.strategies.port_forward")}
              {pfAvailability && !pfAvailability.available
                ? ` (${t("exposure.portForwardUnavailableTag")})`
                : ""}
            </SelectItem>
          </SelectContent>
        </Select>
        <p className="text-xs text-muted-foreground">
          {t(`exposure.strategyHints.${form.strategy}`)}
        </p>

        {/* port_forward 不可用时就近展示原因与引导链接 */}
        {pfAvailability && !pfAvailability.available && (
          <div
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-900 dark:text-amber-200 space-y-1"
            data-testid="port-forward-unavailable-notice"
          >
            <div className="font-medium flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>
                {t("exposure.strategies.port_forward")}:{" "}
                {t(
                  `exposure.portForwardReasons.${pfAvailability.reason_code ?? "port_forward_nat_unknown"}`,
                  {
                    defaultValue:
                      pfAvailability.reason ||
                      t("exposure.portForwardReasons.port_forward_nat_unknown"),
                  },
                )}
              </span>
            </div>
            <div className="pl-5">
              {pfAvailability.reason_code === "port_mapping_disabled" ? (
                <Link
                  to="/settings/devices"
                  className="underline font-medium inline-flex items-center gap-1"
                  onClick={onCloseDialog}
                >
                  {t("exposure.portForwardLinks.enableSwitch")}
                  <ExternalLink className="w-3 h-3" />
                </Link>
              ) : (
                <Link
                  to="/diagnostics"
                  className="underline font-medium inline-flex items-center gap-1"
                  onClick={onCloseDialog}
                >
                  {pfAvailability.reason_code === "port_forward_double_nat"
                    ? t("exposure.portForwardLinks.bridgeGuide")
                    : t("exposure.portForwardLinks.openDiagnostics")}
                  <ExternalLink className="w-3 h-3" />
                </Link>
              )}
            </div>
          </div>
        )}
      </div>

      {form.strategy === "port_forward" && (
        <div className="space-y-2 rounded-lg border p-3">
          <Label htmlFor="exp-pf-external-port">
            {t("exposure.fields.pfExternalPort")}
          </Label>
          <Input
            id="exp-pf-external-port"
            data-testid="wizard-pf-external-port"
            type="number"
            min={1024}
            max={65535}
            value={form.pf_external_port}
            onChange={(e) =>
              setForm({ ...form, pf_external_port: e.target.value })
            }
            placeholder={t("exposure.fields.pfExternalPortPlaceholder")}
          />
          <p className="text-xs text-muted-foreground">
            {t("exposure.fields.pfExternalPortHint")}
          </p>
        </div>
      )}

      {form.strategy !== "ipv6" && form.strategy !== "port_forward" && (
        <div className="space-y-3 rounded-lg border p-3">
          <div className="space-y-1.5">
            <Label>{t("exposure.fields.frpServer")}</Label>
            <Select
              value={form.frp_server || NONE_VAL}
              onValueChange={(v) =>
                setForm({
                  ...form,
                  frp_server: v === NONE_VAL ? "" : v,
                })
              }
            >
              <SelectTrigger data-testid="wizard-frp-server-select">
                <SelectValue
                  placeholder={t("exposure.fields.frpServerPlaceholder")}
                />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NONE_VAL}>
                  {t("exposure.fields.frpServerPlaceholder")}
                </SelectItem>
                {frpServers.map((srv) => (
                  <SelectItem key={srv.id} value={srv.id}>
                    {srv.name} ({srv.server_addr}:{srv.server_port})
                    {srv.agent_id ? " [agent]" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {selectedFRPServer?.agent_id ? (
            <p className="text-xs text-muted-foreground">
              {t("exposure.fields.frpAgentDerivedHint")}
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="exp-frp-v4">
                  {t("exposure.fields.frpPublicIPv4")}
                </Label>
                <Input
                  id="exp-frp-v4"
                  value={form.frp_public_ipv4}
                  onChange={(e) =>
                    setForm({ ...form, frp_public_ipv4: e.target.value })
                  }
                  placeholder="198.51.100.10"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="exp-frp-https-port">
                  {t("exposure.fields.frpVhostHTTPSPort")}
                </Label>
                <Input
                  id="exp-frp-https-port"
                  type="number"
                  value={form.frp_vhost_https_port}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      frp_vhost_https_port: e.target.value,
                    })
                  }
                  placeholder="8443"
                />
              </div>
            </div>
          )}
        </div>
      )}

      <div className="flex items-center justify-between rounded-lg border p-3">
        <div className="space-y-0.5 pr-4">
          <Label className="text-sm">{t("exposure.fields.mihomoLink")}</Label>
          <p className="text-xs text-muted-foreground">
            {t("exposure.fields.mihomoLinkHint")}
          </p>
        </div>
        <Switch
          checked={form.mihomo_link}
          onCheckedChange={(v) => setForm({ ...form, mihomo_link: v })}
        />
      </div>
    </div>
  );
}

export interface WizardStepTLSAccessProps {
  form: WizardForm;
  setForm: React.Dispatch<React.SetStateAction<WizardForm>>;
  selectedService?: ServiceDTO;
  acmeAccounts: ACMEAccountDTO[];
  basicAuthSecrets: SecretMetadata[];
}

export function WizardStepTLSAccess({
  form,
  setForm,
  selectedService,
  acmeAccounts,
  basicAuthSecrets,
}: WizardStepTLSAccessProps) {
  const { t } = useTranslation();

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label>{t("exposure.fields.tlsMode")}</Label>
        <Select
          value={form.tls_mode}
          onValueChange={(v) => {
            const next = v as ExposureTLSMode;
            setForm((prev) => ({
              ...prev,
              tls_mode: next,
              access: next === "acme" ? prev.access : "public",
            }));
          }}
        >
          <SelectTrigger data-testid="wizard-tls-select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="acme">{t("exposure.tlsModes.acme")}</SelectItem>
            <SelectItem
              value="passthrough"
              disabled={
                form.strategy !== "frp" || selectedService?.scheme !== "https"
              }
            >
              {t("exposure.tlsModes.passthrough")}
            </SelectItem>
            <SelectItem value="none" disabled={form.strategy !== "frp"}>
              {t("exposure.tlsModes.none")}
            </SelectItem>
          </SelectContent>
        </Select>
        {form.tls_mode !== "acme" && (
          <p className="text-xs text-amber-700 dark:text-amber-300">
            {t("exposure.fields.simpleModeWarning")}
          </p>
        )}
      </div>

      {form.tls_mode === "acme" && (
        <div className="space-y-1.5">
          <Label>{t("exposure.fields.acmeAccount")}</Label>
          <Select
            value={form.acme_account || NONE_VAL}
            onValueChange={(v) =>
              setForm({ ...form, acme_account: v === NONE_VAL ? "" : v })
            }
          >
            <SelectTrigger data-testid="wizard-acme-account-select">
              <SelectValue
                placeholder={t("exposure.fields.acmeAccountPlaceholder")}
              />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE_VAL}>
                {t("exposure.fields.acmeAccountPlaceholder")}
              </SelectItem>
              {acmeAccounts.map((acc) => (
                <SelectItem key={acc.id} value={acc.id}>
                  {acc.email} ({acc.ca})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}

      <div className="space-y-1.5">
        <Label>{t("exposure.fields.access")}</Label>
        <Select
          value={form.access}
          onValueChange={(v) =>
            setForm({ ...form, access: v as ExposureAccessMode })
          }
          disabled={form.tls_mode !== "acme"}
        >
          <SelectTrigger data-testid="wizard-access-select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="public">
              {t("exposure.accessModes.public")}
            </SelectItem>
            <SelectItem value="basic_auth" disabled={form.tls_mode !== "acme"}>
              {t("exposure.accessModes.basic_auth")}
            </SelectItem>
            <SelectItem
              value="lan_only"
              disabled={
                form.tls_mode !== "acme" ||
                form.strategy === "frp" ||
                form.strategy === "hybrid" ||
                form.strategy === "port_forward"
              }
            >
              {t("exposure.accessModes.lan_only")}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>

      {form.access === "basic_auth" && (
        <div className="space-y-1.5">
          <Label>{t("exposure.fields.basicAuthSecret")}</Label>
          <Select
            value={form.basic_auth || NONE_VAL}
            onValueChange={(v) =>
              setForm({ ...form, basic_auth: v === NONE_VAL ? "" : v })
            }
          >
            <SelectTrigger>
              <SelectValue
                placeholder={t("exposure.fields.basicAuthSecretPlaceholder")}
              />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE_VAL}>
                {t("exposure.fields.basicAuthSecretPlaceholder")}
              </SelectItem>
              {basicAuthSecrets.map((sec) => (
                <SelectItem key={sec.id} value={sec.id}>
                  {sec.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}

      <div className="flex items-center justify-between rounded-lg border p-3">
        <div className="space-y-0.5 pr-4">
          <Label className="text-sm">
            {t("exposure.fields.allowAdminUI")}
          </Label>
          <p className="text-xs text-muted-foreground">
            {t("exposure.fields.allowAdminUIHint")}
          </p>
        </div>
        <Switch
          checked={form.allow_admin_ui}
          onCheckedChange={(v) => setForm({ ...form, allow_admin_ui: v })}
        />
      </div>
    </div>
  );
}
