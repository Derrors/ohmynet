import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  Loader2,
} from "lucide-react";
import { toast } from "sonner";
import { ddnsApi } from "@/lib/api/ddns-api";
import { APIError } from "@/lib/http-client";
import { formatApiError } from "@/lib/format-api-error";
import { acmeApi } from "@/lib/api/acme-api";
import { secretsQueryOptions } from "@/lib/queries/secrets-queries";
import { tunnelServersQueryOptions } from "@/lib/queries/tunnel-queries";
import {
  exposureApi,
  type ConflictItem,
  type ExposureDTO,
  type ExposureInput,
  type ExposureJobDTO,
  type OverwriteRecordSummary,
  type PlanPreviewDTO,
  type ServiceDTO,
} from "@/lib/api/exposure-api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ExposurePlanPanel } from "./exposure-plan-panel";
import { buildInitialForm, type WizardForm } from "./exposure-wizard-form";
import {
  WizardStepHostname,
  WizardStepService,
  WizardStepStrategy,
  WizardStepTLSAccess,
} from "./exposure-wizard-steps";

interface ExposureWizardDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: ExposureDTO | null;
  services: ServiceDTO[];
  onCompleted?: (exposureId: string) => void;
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
    queryFn: () => ddnsApi.listProviders(),
    enabled: open,
  });
  const providers = providersRes?.items ?? [];

  const { data: ipSourcesRes } = useQuery({
    queryKey: ["ddns", "ip-sources"],
    queryFn: () => ddnsApi.listIPSources(),
    enabled: open,
  });
  const eligibleIPv6Sources = (ipSourcesRes?.items ?? []).filter(
    (s) =>
      !s.owned_by &&
      s.family === 6 &&
      (s.kind === "interface" || s.kind === "static"),
  );

  const { data: frpServersRes } = useQuery(
    tunnelServersQueryOptions({ enabled: open }),
  );
  const frpServers = frpServersRes?.items ?? [];

  const { data: acmeAccountsRes } = useQuery({
    queryKey: ["acme", "accounts"],
    queryFn: () => acmeApi.listAccounts(),
    enabled: open,
  });
  const acmeAccounts = acmeAccountsRes?.items ?? [];

  const { data: secretsRes } = useQuery(secretsQueryOptions({ enabled: open }));
  const basicAuthSecrets = (secretsRes?.items ?? []).filter(
    (s) => s.kind === "basic_auth",
  );

  // 只读环境画像 + 开关可用性查询（零 SOAP 请求）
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
      setWizardError(formatApiError(t, err));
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
              defaultValue: formatApiError(t, err),
            }),
          );
          return;
        }
      }
      setWizardError(formatApiError(t, err));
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
          setWizardError(formatApiError(t, err));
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
      setWizardError(formatApiError(t, err));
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

        {step === 0 && (
          <WizardStepService
            form={form}
            setForm={setForm}
            services={services}
            showInlineService={showInlineService}
            setShowInlineService={setShowInlineService}
            inlineSvcName={inlineSvcName}
            setInlineSvcName={setInlineSvcName}
            inlineSvcScheme={inlineSvcScheme}
            setInlineSvcScheme={setInlineSvcScheme}
            inlineSvcHost={inlineSvcHost}
            setInlineSvcHost={setInlineSvcHost}
            inlineSvcPort={inlineSvcPort}
            setInlineSvcPort={setInlineSvcPort}
            creatingSvc={creatingSvc}
            onCreateInlineService={() => void handleCreateInlineService()}
          />
        )}

        {step === 1 && (
          <WizardStepHostname
            form={form}
            setForm={setForm}
            providers={providers}
            eligibleIPv6Sources={eligibleIPv6Sources}
            selectedIPv6Source={selectedIPv6Source}
          />
        )}

        {step === 2 && (
          <WizardStepStrategy
            form={form}
            setForm={setForm}
            frpServers={frpServers}
            selectedFRPServer={selectedFRPServer}
            pfAvailability={pfAvailability}
            onCloseDialog={() => onOpenChange(false)}
          />
        )}

        {step === 3 && (
          <WizardStepTLSAccess
            form={form}
            setForm={setForm}
            selectedService={selectedService}
            acmeAccounts={acmeAccounts}
            basicAuthSecrets={basicAuthSecrets}
          />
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
