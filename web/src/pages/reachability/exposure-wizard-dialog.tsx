import * as React from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  ExternalLink,
  Loader2,
  Plus,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import { m3aApi } from "@/lib/m3a-api";
import { tunnelApi } from "@/lib/tunnel-api";
import {
  exposureApi,
  type ConflictItem,
  type ExposureAccessMode,
  type ExposureDTO,
  type ExposureInput,
  type ExposureJobDTO,
  type ExposureStrategy,
  type ExposureTLSMode,
  type OverwriteRecordSummary,
  type PlanPreviewDTO,
  type ServiceDTO,
} from "@/lib/exposure-api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
import { ExposurePlanPanel } from "./exposure-plan-panel";

interface ExposureWizardDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: ExposureDTO | null;
  services: ServiceDTO[];
  onCompleted?: (exposureId: string) => void;
}

interface WizardForm {
  service: string;
  hostname: string;
  dns_provider: string;
  dns_ttl: string;
  dns_proxied: boolean;
  ipv6_ip_source: string;
  pf_external_port: string;
  strategy: ExposureStrategy;
  frp_server: string;
  frp_public_ipv4: string;
  frp_public_ipv6: string;
  frp_enable_ipv6: boolean;
  frp_vhost_https_port: string;
  frp_vhost_http_port: string;
  mihomo_link: boolean;
  tls_mode: ExposureTLSMode;
  access: ExposureAccessMode;
  acme_account: string;
  basic_auth: string;
  allow_admin_ui: boolean;
}

const NONE_VAL = "__none__";

function buildInitialForm(
  editing: ExposureDTO | null,
  services: ServiceDTO[],
): WizardForm {
  if (editing) {
    return {
      service: editing.service,
      hostname: editing.hostname,
      dns_provider: editing.dns_provider,
      dns_ttl: String(editing.dns_ttl || 300),
      dns_proxied: editing.dns_proxied,
      ipv6_ip_source: editing.ipv6_ip_source ?? "",
      pf_external_port: editing.pf_external_port
        ? String(editing.pf_external_port)
        : "",
      strategy: editing.strategy,
      frp_server: editing.frp_server ?? "",
      frp_public_ipv4: editing.frp_public_ipv4 ?? "",
      frp_public_ipv6: editing.frp_public_ipv6 ?? "",
      frp_enable_ipv6: editing.frp_enable_ipv6,
      frp_vhost_https_port: editing.frp_vhost_https_port
        ? String(editing.frp_vhost_https_port)
        : "",
      frp_vhost_http_port: editing.frp_vhost_http_port
        ? String(editing.frp_vhost_http_port)
        : "",
      mihomo_link: editing.mihomo_link,
      tls_mode: editing.tls_mode,
      access: editing.access,
      acme_account: editing.acme_account ?? "",
      basic_auth: editing.basic_auth ?? "",
      allow_admin_ui: editing.allow_admin_ui,
    };
  }
  return {
    service: services[0]?.id ?? "",
    hostname: "",
    dns_provider: "",
    dns_ttl: "300",
    dns_proxied: false,
    ipv6_ip_source: "",
    pf_external_port: "",
    strategy: "auto",
    frp_server: "",
    frp_public_ipv4: "",
    frp_public_ipv6: "",
    frp_enable_ipv6: false,
    frp_vhost_https_port: "",
    frp_vhost_http_port: "",
    mihomo_link: true,
    tls_mode: "acme",
    access: "public",
    acme_account: "",
    basic_auth: "",
    allow_admin_ui: false,
  };
}

export function ExposureWizardDialog({
  open,
  onOpenChange,
  editing,
  services,
  onCompleted,
}: ExposureWizardDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [step, setStep] = React.useState(0);
  const [form, setForm] = React.useState<WizardForm>(() =>
    buildInitialForm(editing, services),
  );
  const [savedExposureId, setSavedExposureId] = React.useState<string | null>(
    editing?.id ?? null,
  );

  // Inline create service state in Step 1
  const [showInlineService, setShowInlineService] = React.useState(false);
  const [inlineSvcName, setInlineSvcName] = React.useState("");
  const [inlineSvcScheme, setInlineSvcScheme] = React.useState<"http" | "https">(
    "http",
  );
  const [inlineSvcHost, setInlineSvcHost] = React.useState("");
  const [inlineSvcPort, setInlineSvcPort] = React.useState("8080");
  const [creatingSvc, setCreatingSvc] = React.useState(false);

  // Preview & Apply state in Step 5
  const [previewLoading, setPreviewLoading] = React.useState(false);
  const [preview, setPreview] = React.useState<PlanPreviewDTO | null>(null);
  const [conflicts, setConflicts] = React.useState<ConflictItem[]>([]);
  const [wizardError, setWizardError] = React.useState<string | null>(null);
  const [confirmOverwrite, setConfirmOverwrite] = React.useState(false);
  const [overwriteRequired, setOverwriteRequired] = React.useState<
    OverwriteRecordSummary[]
  >([]);
  const [applying, setApplying] = React.useState(false);
  const [activeJob, setActiveJob] = React.useState<ExposureJobDTO | null>(null);

  const pollTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  // 轮询代际计数器，关闭或重开向导时使旧轮询与在途请求失效
  const pollGenRef = React.useRef(0);

  const clearPoll = React.useCallback(() => {
    pollGenRef.current += 1;
    if (pollTimerRef.current) {
      clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  React.useEffect(() => {
    return () => clearPoll();
  }, [clearPoll]);

  React.useEffect(() => {
    clearPoll();
    if (open) {
      setStep(0);
      setForm(buildInitialForm(editing, services));
      setSavedExposureId(editing?.id ?? null);
      setShowInlineService(false);
      setPreview(null);
      setConflicts([]);
      setWizardError(null);
      setConfirmOverwrite(false);
      setOverwriteRequired([]);
      setApplying(false);
      setActiveJob(null);
    }
  }, [open, editing, services, clearPoll]);

  // Reference data for wizard selects
  const { data: providersRes } = useQuery({
    queryKey: ["ddns", "providers"],
    queryFn: () => api.ddnsListProviders(),
    enabled: open,
  });
  const providers = providersRes?.items ?? [];

  const { data: ipSourcesRes } = useQuery({
    queryKey: ["ddns", "ip-sources"],
    queryFn: () => api.ddnsListIPSources(),
    enabled: open,
  });
  const eligibleIPv6Sources = (ipSourcesRes?.items ?? []).filter(
    (s) =>
      !s.owned_by &&
      s.family === 6 &&
      (s.kind === "interface" || s.kind === "static"),
  );

  const { data: frpServersRes } = useQuery({
    queryKey: ["tunnel", "servers"],
    queryFn: () => tunnelApi.listServers(),
    enabled: open,
  });
  const frpServers = frpServersRes?.items ?? [];

  const { data: acmeAccountsRes } = useQuery({
    queryKey: ["acme", "accounts"],
    queryFn: () => m3aApi.listACMEAccounts(),
    enabled: open,
  });
  const acmeAccounts = acmeAccountsRes?.items ?? [];

  const { data: secretsRes } = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
    enabled: open,
  });
  const basicAuthSecrets = (secretsRes?.items ?? []).filter(
    (s) => s.kind === "basic_auth",
  );

  // M6b §4 / §5：只读环境画像 + 开关可用性查询（零 SOAP 请求）
  const { data: pfAvailability } = useQuery({
    queryKey: ["exposure", "port-forward-availability"],
    queryFn: () => exposureApi.getPortForwardAvailability(),
    enabled: open,
  });

  const selectedFRPServer = frpServers.find((s) => s.id === form.frp_server);
  const selectedService = services.find((s) => s.id === form.service);
  const selectedIPv6Source = eligibleIPv6Sources.find(
    (s) => s.id === form.ipv6_ip_source,
  );

  const handleCreateInlineService = async () => {
    const port = Number.parseInt(inlineSvcPort, 10);
    if (!inlineSvcName.trim() || !inlineSvcHost.trim() || !port) {
      setWizardError(t("services.errors.hostRequired"));
      return;
    }
    setCreatingSvc(true);
    setWizardError(null);
    try {
      const created = await exposureApi.createService({
        name: inlineSvcName.trim(),
        scheme: inlineSvcScheme,
        host: inlineSvcHost.trim(),
        port,
      });
      await queryClient.invalidateQueries({
        queryKey: ["exposure", "services"],
      });
      setForm((prev) => ({ ...prev, service: created.id }));
      setShowInlineService(false);
      setInlineSvcName("");
      setInlineSvcHost("");
      setInlineSvcPort("8080");
      toast.success(t("services.toasts.created"));
    } catch (err) {
      setWizardError(err instanceof Error ? err.message : String(err));
    } finally {
      setCreatingSvc(false);
    }
  };

  const buildInputPayload = (): ExposureInput => {
    const payload: ExposureInput = {
      service: form.service,
      hostname: form.hostname.trim(),
      strategy: form.strategy,
      tls_mode: form.tls_mode,
      access: form.access,
      dns_provider: form.dns_provider,
      dns_ttl: Number.parseInt(form.dns_ttl, 10) || 300,
      dns_proxied: form.dns_proxied,
      mihomo_link: form.mihomo_link,
      allow_admin_ui: form.allow_admin_ui,
    };
    if (form.tls_mode === "acme" && form.acme_account) {
      payload.acme_account = form.acme_account;
    }
    if (form.access === "basic_auth" && form.basic_auth) {
      payload.basic_auth = form.basic_auth;
    }
    if (form.ipv6_ip_source) {
      payload.ipv6_ip_source = form.ipv6_ip_source;
    }
    if (form.frp_server) {
      payload.frp_server = form.frp_server;
    }
    if (form.frp_public_ipv4.trim()) {
      payload.frp_public_ipv4 = form.frp_public_ipv4.trim();
    }
    if (form.frp_public_ipv6.trim()) {
      payload.frp_public_ipv6 = form.frp_public_ipv6.trim();
      payload.frp_enable_ipv6 = form.frp_enable_ipv6;
    }
    const httpsPort = Number.parseInt(form.frp_vhost_https_port, 10);
    if (httpsPort > 0) payload.frp_vhost_https_port = httpsPort;
    const httpPort = Number.parseInt(form.frp_vhost_http_port, 10);
    if (httpPort > 0) payload.frp_vhost_http_port = httpPort;
    if (form.strategy === "port_forward") {
      const pfExt = Number.parseInt(form.pf_external_port, 10);
      if (Number.isFinite(pfExt) && pfExt > 0) {
        payload.pf_external_port = pfExt;
      }
    }
    return payload;
  };

  const handleSaveAndPreview = async () => {
    setWizardError(null);
    setConflicts([]);
    setPreview(null);
    setConfirmOverwrite(false);
    setOverwriteRequired([]);
    setPreviewLoading(true);
    try {
      const payload = buildInputPayload();
      let exp: ExposureDTO;
      if (savedExposureId) {
        exp = await exposureApi.updateExposure(savedExposureId, payload);
      } else {
        exp = await exposureApi.createExposure(payload);
        setSavedExposureId(exp.id);
      }
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
      const planRes = await exposureApi.previewPlan(exp.id, "apply");
      setPreview(planRes);
      setStep(4);
    } catch (err) {
      if (err instanceof APIError && err.data) {
        const data = err.data as {
          conflicts?: ConflictItem[];
          reason_code?: string;
        };
        if (err.status === 409 && Array.isArray(data.conflicts) && data.conflicts.length > 0) {
          setConflicts(data.conflicts);
        }
        if (typeof data.reason_code === "string" && data.reason_code) {
          setWizardError(
            t(`exposure.portForwardReasons.${data.reason_code}`, {
              defaultValue: err.message,
            }),
          );
          return;
        }
      }
      setWizardError(err instanceof Error ? err.message : String(err));
    } finally {
      setPreviewLoading(false);
    }
  };

  const pollJob = React.useCallback(
    (jobId: string, exposureId: string, expectedGen?: number) => {
      if (expectedGen === undefined) {
        clearPoll();
      }
      const gen = expectedGen ?? pollGenRef.current;
      const tick = async () => {
        if (pollGenRef.current !== gen) return;
        try {
          const job = await exposureApi.getJob(jobId);
          if (pollGenRef.current !== gen) return;
          setActiveJob(job);
          if (job.status === "running") {
            pollTimerRef.current = setTimeout(() => {
              pollTimerRef.current = null;
              void tick();
            }, 800);
          } else {
            setApplying(false);
            void queryClient.invalidateQueries({
              queryKey: ["exposure", "list"],
            });
            void queryClient.invalidateQueries({
              queryKey: ["exposure", "detail", exposureId],
            });
            if (job.status === "succeeded") {
              toast.success(t("exposure.toasts.applySucceeded"));
              onCompleted?.(exposureId);
            } else {
              toast.error(job.error || t("exposure.toasts.applyFailed"));
            }
          }
        } catch (err) {
          if (pollGenRef.current !== gen) return;
          setApplying(false);
          setWizardError(err instanceof Error ? err.message : String(err));
        }
      };
      void tick();
    },
    [clearPoll, onCompleted, queryClient, t],
  );

  const handleApply = async () => {
    if (!preview || !savedExposureId) return;
    clearPoll();
    const gen = pollGenRef.current;
    const targetId = savedExposureId;
    setWizardError(null);
    setApplying(true);
    try {
      const accepted = await exposureApi.applyPlan(
        targetId,
        preview.plan_id,
        confirmOverwrite,
      );
      if (pollGenRef.current !== gen) return;
      setActiveJob({
        id: accepted.job_id,
        exposure_id: accepted.exposure_id,
        plan_id: accepted.plan_id,
        action: accepted.action,
        status: accepted.status,
        started_at: new Date().toISOString(),
        created: new Date().toISOString(),
        updated: new Date().toISOString(),
      });
      pollJob(accepted.job_id, targetId, gen);
    } catch (err) {
      if (pollGenRef.current !== gen) return;
      setApplying(false);
      if (err instanceof APIError && err.status === 409 && err.data) {
        const data = err.data as {
          confirm_overwrite_required?: boolean;
          overwrite_records?: OverwriteRecordSummary[];
        };
        if (data.confirm_overwrite_required) {
          setOverwriteRequired(data.overwrite_records ?? []);
        }
      }
      setWizardError(err instanceof Error ? err.message : String(err));
    }
  };

  const stepLabels = [
    t("exposure.wizard.steps.service"),
    t("exposure.wizard.steps.dns"),
    t("exposure.wizard.steps.strategy"),
    t("exposure.wizard.steps.tlsAccess"),
    t("exposure.wizard.steps.preview"),
  ];

  const canNextStep = () => {
    if (step === 0) return Boolean(form.service);
    if (step === 1) return Boolean(form.hostname.trim() && form.dns_provider);
    if (step === 2) {
      if (form.strategy === "frp" || form.strategy === "hybrid") {
        return Boolean(form.frp_server);
      }
      return true;
    }
    if (step === 3) {
      if (form.tls_mode === "acme" && !form.acme_account) return false;
      if (form.access === "basic_auth" && !form.basic_auth) return false;
      return true;
    }
    return true;
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {editing
              ? t("exposure.wizard.editTitle", { hostname: editing.hostname })
              : t("exposure.wizard.createTitle")}
          </DialogTitle>
          <DialogDescription>{t("exposure.wizard.desc")}</DialogDescription>
        </DialogHeader>

        {/* Stepper bar */}
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {stepLabels.map((label, idx) => (
            <div
              key={label}
              className="flex items-center gap-1.5 text-xs shrink-0"
            >
              <Badge
                variant={
                  idx === step
                    ? "default"
                    : idx < step
                      ? "secondary"
                      : "outline"
                }
                className="gap-1"
              >
                {idx < step ? (
                  <Check className="w-3 h-3" />
                ) : (
                  <span>{idx + 1}</span>
                )}
                <span>{label}</span>
              </Badge>
            </div>
          ))}
        </div>

        {wizardError && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive space-y-1.5">
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="break-words">{wizardError}</span>
            </div>
            {conflicts.length > 0 && (
              <ul className="list-disc pl-6 space-y-0.5 font-mono text-[11px]">
                {conflicts.map((c, idx) => (
                  <li key={idx}>
                    [{c.resource}] {c.detail}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {/* Step 0: Service selection + inline creation */}
        {step === 0 && (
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
                    onValueChange={(v) =>
                      setInlineSvcScheme(v as "http" | "https")
                    }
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
                    onClick={() => void handleCreateInlineService()}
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
        )}

        {/* Step 1: Hostname & DNS Provider */}
        {step === 1 && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="exp-hostname">
                {t("exposure.fields.hostname")}
              </Label>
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
                      {p.zones && p.zones.length > 0
                        ? ` [${p.zones.join(", ")}]`
                        : ""}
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
                  onChange={(e) =>
                    setForm({ ...form, dns_ttl: e.target.value })
                  }
                />
              </div>
              <div className="flex items-center justify-between rounded-lg border p-3">
                <Label className="text-xs">
                  {t("exposure.fields.dnsProxied")}
                </Label>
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
                  <SelectValue
                    placeholder={t("exposure.fields.ipv6IPSourceAuto")}
                  />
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
        )}

        {/* Step 2: Strategy & FRP / Port Forward / Mihomo */}
        {step === 2 && (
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
                  <SelectItem value="frp">
                    {t("exposure.strategies.frp")}
                  </SelectItem>
                  <SelectItem value="ipv6">
                    {t("exposure.strategies.ipv6")}
                  </SelectItem>
                  <SelectItem value="hybrid">
                    {t("exposure.strategies.hybrid")}
                  </SelectItem>
                  <SelectItem
                    value="port_forward"
                    disabled={
                      !pfAvailability?.available &&
                      form.strategy !== "port_forward"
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

              {/* M6b §5：port_forward 不可用时就近展示原因与引导链接 */}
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
                        onClick={() => onOpenChange(false)}
                      >
                        {t("exposure.portForwardLinks.enableSwitch")}
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    ) : (
                      <Link
                        to="/diagnostics"
                        className="underline font-medium inline-flex items-center gap-1"
                        onClick={() => onOpenChange(false)}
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
                <Label className="text-sm">
                  {t("exposure.fields.mihomoLink")}
                </Label>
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
        )}

        {/* Step 3: TLS & Access */}
        {step === 3 && (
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
                  <SelectItem value="acme">
                    {t("exposure.tlsModes.acme")}
                  </SelectItem>
                  <SelectItem
                    value="passthrough"
                    disabled={
                      form.strategy !== "frp" ||
                      selectedService?.scheme !== "https"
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
                  <SelectItem
                    value="basic_auth"
                    disabled={form.tls_mode !== "acme"}
                  >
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
                      placeholder={t(
                        "exposure.fields.basicAuthSecretPlaceholder",
                      )}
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
        )}

        {/* Step 4: Preview Plan & Async Apply */}
        {step === 4 && preview && (
          <ExposurePlanPanel
            preview={preview}
            confirmOverwrite={confirmOverwrite}
            onConfirmOverwriteChange={setConfirmOverwrite}
            overwriteRequiredRecords={overwriteRequired}
            applying={applying}
            activeJob={activeJob}
            applyError={wizardError}
            onApply={() => void handleApply()}
            onCancel={() => onOpenChange(false)}
          />
        )}

        {/* Wizard footer navigation for steps 0..3 */}
        {step < 4 && (
          <div className="flex items-center justify-between pt-3 border-t">
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setWizardError(null);
                if (step === 0) onOpenChange(false);
                else setStep((s) => s - 1);
              }}
            >
              <ArrowLeft className="w-4 h-4 mr-1.5" />
              {step === 0 ? t("common.cancel") : t("exposure.wizard.prev")}
            </Button>

            {step < 3 ? (
              <Button
                type="button"
                onClick={() => {
                  setWizardError(null);
                  setStep((s) => s + 1);
                }}
                disabled={!canNextStep()}
                data-testid="wizard-next-btn"
              >
                {t("exposure.wizard.next")}
                <ArrowRight className="w-4 h-4 ml-1.5" />
              </Button>
            ) : (
              <Button
                type="button"
                onClick={() => void handleSaveAndPreview()}
                disabled={!canNextStep() || previewLoading}
                data-testid="wizard-preview-btn"
              >
                {previewLoading && (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                )}
                {t("exposure.wizard.saveAndPreview")}
              </Button>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
