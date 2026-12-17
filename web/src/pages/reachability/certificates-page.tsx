import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  FolderOutput,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Settings,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  formatM3aWarning,
  m3aApi,
  type ACMEKeyType,
  type CertificateDTO,
  type CertificateInput,
  type CertificateIssuePreview,
  type CertificateStatus,
  type ReconcileExecutionResult,
  type WarningItem,
} from "@/lib/m3a-api";
import { formatTimestamp } from "@/lib/utils";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const KEY_TYPES: ACMEKeyType[] = ["ec256", "ec384", "rsa2048", "rsa4096"];

function parseDomainsText(raw: string): string[] {
  return raw
    .split(/[\n,;\s]+/)
    .map((s) => s.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
}

function StatusBadge({
  status,
  label,
}: {
  status: CertificateStatus;
  label: string;
}) {
  switch (status) {
    case "valid":
      return (
        <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 gap-1">
          <CheckCircle2 className="w-3 h-3" />
          {label}
        </Badge>
      );
    case "renewing":
      return (
        <Badge className="bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30 gap-1">
          <Loader2 className="w-3 h-3 animate-spin" />
          {label}
        </Badge>
      );
    case "failed":
    case "expired":
      return (
        <Badge variant="destructive" className="gap-1">
          <XCircle className="w-3 h-3" />
          {label}
        </Badge>
      );
    default:
      return (
        <Badge variant="secondary" className="gap-1">
          <Clock className="w-3 h-3" />
          {label}
        </Badge>
      );
  }
}

export function CertificatesPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const isAdmin = user?.role === "admin";

  const certsQuery = useQuery({
    queryKey: ["acme", "certificates"],
    queryFn: () => m3aApi.listCertificates(),
  });

  const accountsQuery = useQuery({
    queryKey: ["acme", "accounts"],
    queryFn: () => m3aApi.listACMEAccounts(),
  });

  const providersQuery = useQuery({
    queryKey: ["ddns", "providers"],
    queryFn: () => api.ddnsListProviders(),
  });

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<CertificateDTO | null>(null);
  const [domainsText, setDomainsText] = React.useState("");
  const [accountId, setAccountId] = React.useState("");
  const [providerId, setProviderId] = React.useState("");
  const [keyType, setKeyType] = React.useState<ACMEKeyType>("ec256");
  const [deployIngress, setDeployIngress] = React.useState(true);
  const [exportDir, setExportDir] = React.useState("");
  const [formError, setFormError] = React.useState("");

  const [preview, setPreview] = React.useState<CertificateIssuePreview | null>(
    null,
  );
  const [previewingId, setPreviewingId] = React.useState<string | null>(null);
  const [renewingId, setRenewingId] = React.useState<string | null>(null);
  const [reissueNoticeCert, setReissueNoticeCert] = React.useState<{
    id: string;
    domains: string[];
  } | null>(null);
  const [operationWarnings, setOperationWarnings] = React.useState<
    WarningItem[]
  >([]);
  const [deleting, setDeleting] = React.useState<CertificateDTO | null>(null);

  const exportEnabled = Boolean(certsQuery.data?.export_enabled);
  const certs = certsQuery.data?.items ?? [];
  const accounts = accountsQuery.data?.items ?? [];
  const providers = providersQuery.data?.items ?? [];

  const openCreate = () => {
    setEditing(null);
    setDomainsText("");
    setAccountId(accounts[0]?.id ?? "");
    setProviderId(providers[0]?.id ?? "");
    setKeyType("ec256");
    setDeployIngress(true);
    setExportDir("");
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (cert: CertificateDTO) => {
    if (cert.owned_by) return;
    setEditing(cert);
    setDomainsText((cert.domains ?? []).join("\n"));
    setAccountId(cert.account);
    setProviderId(cert.dns_provider);
    setKeyType((cert.key_type as ACMEKeyType) || "ec256");
    setDeployIngress(cert.deploy_ingress);
    setExportDir(cert.export_dir || "");
    setFormError("");
    setDialogOpen(true);
  };

  const collectStepWarningCodes = (
    res?: ReconcileExecutionResult | null,
  ): WarningItem[] => {
    const out: WarningItem[] = [];
    for (const step of res?.steps ?? []) {
      if (step.warning_codes && step.warning_codes.length > 0) {
        out.push(...step.warning_codes);
      }
    }
    return out;
  };

  const syncOperationWarnings = (warnings?: WarningItem[]) => {
    if (warnings && warnings.length > 0) {
      setOperationWarnings(warnings);
      for (const w of warnings) {
        toast.warning(formatM3aWarning(t, w));
      }
    } else {
      setOperationWarnings([]);
    }
  };

  const createMutation = useMutation({
    mutationFn: (body: CertificateInput) => m3aApi.createCertificate(body),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "certificates"] });
      setOperationWarnings([]);
      toast.success(t("certificates.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: CertificateInput }) =>
      m3aApi.updateCertificate(id, body),
    onSuccess: (updated) => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "certificates"] });
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      if (updated.effective_on_next_issue) {
        setReissueNoticeCert({ id: updated.id, domains: updated.domains });
        toast.info(t("certificates.updatedEffectiveNextIssueToast"));
      } else {
        toast.success(t("certificates.updatedToast"));
      }
      syncOperationWarnings(updated.warnings);
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => m3aApi.deleteCertificate(id),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "certificates"] });
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      if (res.used_by_ingress_routes && res.used_by_ingress_routes.length > 0) {
        toast.warning(
          t("certificates.deletedWithRoutesToast", {
            routes: res.used_by_ingress_routes.join(", "),
          }),
        );
      } else {
        toast.success(t("certificates.deletedToast"));
      }
      syncOperationWarnings(res.warnings);
      setDeleting(null);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const applyIssueMutation = useMutation({
    mutationFn: ({ id, planId }: { id: string; planId: string }) =>
      m3aApi.applyCertificateIssue(id, planId),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "certificates"] });
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("certificates.issuedToast"));
      syncOperationWarnings(collectStepWarningCodes(res));
      setPreview(null);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const handlePreview = async (certId: string) => {
    setPreviewingId(certId);
    try {
      const data = await m3aApi.previewCertificateIssue(certId);
      setPreview(data);
    } catch (err) {
      toast.error(err instanceof APIError ? err.message : String(err));
    } finally {
      setPreviewingId(null);
    }
  };

  const handleRenewNow = async (certId: string) => {
    setRenewingId(certId);
    try {
      const res = await m3aApi.renewCertificateNow(certId);
      void queryClient.invalidateQueries({ queryKey: ["acme", "certificates"] });
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("certificates.renewedToast"));
      syncOperationWarnings(collectStepWarningCodes(res));
    } catch (err) {
      toast.error(err instanceof APIError ? err.message : String(err));
    } finally {
      setRenewingId(null);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const domains = parseDomainsText(domainsText);
    if (domains.length === 0) {
      setFormError(t("certificates.domainsRequired"));
      return;
    }
    if (!accountId) {
      setFormError(t("certificates.accountRequired"));
      return;
    }
    if (!providerId) {
      setFormError(t("certificates.providerRequired"));
      return;
    }
    const payload: CertificateInput = {
      domains,
      account: accountId,
      dns_provider: providerId,
      key_type: keyType,
      deploy_ingress: deployIngress,
      ...(exportEnabled ? { export_dir: exportDir.trim() } : {}),
    };
    if (editing) {
      updateMutation.mutate({ id: editing.id, body: payload });
    } else {
      createMutation.mutate(payload);
    }
  };

  const saving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <ShieldCheck className="w-6 h-6 text-primary" />
            {t("certificates.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("certificates.description")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isAdmin && (
            <Button variant="outline" size="sm" asChild className="gap-1.5">
              <Link to="/settings/acme">
                <Settings className="w-4 h-4" />
                {t("certificates.manageAccounts")}
              </Link>
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            onClick={() => void certsQuery.refetch()}
            disabled={certsQuery.isFetching}
            className="gap-1.5"
          >
            <RefreshCw
              className={`w-4 h-4 ${certsQuery.isFetching ? "animate-spin" : ""}`}
            />
            {t("certificates.refresh")}
          </Button>
          {isAdmin && (
            <Button size="sm" onClick={openCreate} className="gap-1.5">
              <Plus className="w-4 h-4" />
              {t("certificates.create")}
            </Button>
          )}
        </div>
      </div>

      {operationWarnings.length > 0 && (
        <div
          role="alert"
          data-testid="certificate-operation-warnings"
          className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <div className="flex items-start gap-2 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="space-y-1 min-w-0">
              <div className="font-semibold">
                {t("certificates.operationWarningsTitle")}
              </div>
              {operationWarnings.map((w, idx) => (
                <div key={`${w.code}-${idx}`} className="break-words">
                  {formatM3aWarning(t, w)}
                </div>
              ))}
            </div>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 text-xs shrink-0"
            onClick={() => setOperationWarnings([])}
          >
            {t("certificates.dismiss")}
          </Button>
        </div>
      )}

      {reissueNoticeCert && isAdmin && (
        <div
          role="status"
          className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <div className="space-y-0.5">
            <div className="font-semibold">
              {t("certificates.effectiveOnNextIssueTitle")}
            </div>
            <div>
              {t("certificates.effectiveOnNextIssueBody", {
                domains: reissueNoticeCert.domains.join(", "),
              })}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button
              type="button"
              size="sm"
              className="h-7 text-xs gap-1"
              disabled={previewingId === reissueNoticeCert.id}
              onClick={() => {
                const targetId = reissueNoticeCert.id;
                setReissueNoticeCert(null);
                void handlePreview(targetId);
              }}
            >
              {previewingId === reissueNoticeCert.id ? (
                <Loader2 className="w-3 h-3 animate-spin" />
              ) : (
                <Eye className="w-3 h-3" />
              )}
              {t("certificates.reissueNow")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 text-xs"
              onClick={() => setReissueNoticeCert(null)}
            >
              {t("certificates.dismiss")}
            </Button>
          </div>
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("certificates.listTitle")}</CardTitle>
          <CardDescription>{t("certificates.listDescription")}</CardDescription>
        </CardHeader>
        <CardContent>
          {certsQuery.isLoading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{t("app.loading")}</span>
            </div>
          ) : certs.length === 0 ? (
            <div className="py-12 text-center space-y-2">
              <ShieldCheck className="w-10 h-10 mx-auto text-muted-foreground/40" />
              <p className="text-sm font-medium">{t("certificates.empty")}</p>
              <p className="text-xs text-muted-foreground max-w-md mx-auto">
                {t("certificates.emptyHint")}
              </p>
            </div>
          ) : (
            <div className="rounded-lg border border-border/60 overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("certificates.domains")}</TableHead>
                    <TableHead>{t("certificates.status")}</TableHead>
                    <TableHead>{t("certificates.notAfter")}</TableHead>
                    <TableHead>{t("certificates.dnsProvider")}</TableHead>
                    <TableHead>{t("certificates.deployTargets")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("certificates.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {certs.map((cert) => {
                    const isReadOnly = Boolean(cert.owned_by);
                    return (
                      <TableRow key={cert.id}>
                        <TableCell>
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              {(cert.domains ?? []).map((dom, idx) => (
                                <Badge
                                  key={dom}
                                  variant={idx === 0 ? "default" : "secondary"}
                                  className="font-mono text-xs"
                                >
                                  {dom}
                                </Badge>
                              ))}
                              {isReadOnly && (
                                <OwnedByBadge
                                  ownedBy={cert.owned_by}
                                  targetLabel={(cert.domains ?? [])[0]}
                                />
                              )}
                            </div>
                            {cert.last_error && (
                              <div className="flex items-start gap-1 text-xs text-destructive max-w-md">
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                                <span className="break-words">
                                  {cert.last_error}
                                </span>
                              </div>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="space-y-1">
                            <StatusBadge
                              status={cert.status}
                              label={t(`certificates.statuses.${cert.status}`)}
                            />
                            {cert.fail_count > 0 && (
                              <div className="text-[11px] text-muted-foreground">
                                {t("certificates.failCount", {
                                  count: cert.fail_count,
                                })}
                              </div>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {cert.not_after
                            ? formatTimestamp(cert.not_after, locale)
                            : "—"}
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="font-medium">
                            {cert.dns_provider_name || cert.dns_provider}
                          </div>
                          {cert.account_ca && (
                            <div className="text-muted-foreground text-[11px]">
                              {t(`settings.acme.caOptions.${cert.account_ca}`)}
                            </div>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {cert.deploy_ingress && (
                              <Badge variant="outline" className="text-[11px]">
                                Ingress
                              </Badge>
                            )}
                            {cert.export_dir && (
                              <Badge
                                variant="outline"
                                className="gap-1 font-mono text-[11px]"
                              >
                                <FolderOutput className="w-3 h-3" />
                                {cert.export_dir}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="h-7 text-xs gap-1"
                                disabled={previewingId === cert.id}
                                onClick={() => void handlePreview(cert.id)}
                              >
                                {previewingId === cert.id ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Eye className="w-3 h-3" />
                                )}
                                {t("certificates.previewIssue")}
                              </Button>
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="h-7 text-xs gap-1"
                                disabled={renewingId === cert.id}
                                onClick={() => void handleRenewNow(cert.id)}
                              >
                                <RefreshCw
                                  className={`w-3 h-3 ${renewingId === cert.id ? "animate-spin" : ""}`}
                                />
                                {t("certificates.renewNow")}
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                disabled={isReadOnly}
                                onClick={() => openEdit(cert)}
                                aria-label={t("certificates.edit")}
                              >
                                <Pencil className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-destructive hover:text-destructive"
                                disabled={isReadOnly}
                                onClick={() => setDeleting(cert)}
                                aria-label={t("certificates.delete")}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit Certificate Dialog */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleSubmit} className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {editing ? t("certificates.edit") : t("certificates.create")}
              </DialogTitle>
              <DialogDescription>
                {t("certificates.dialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="cert-domains">
                  {t("certificates.domains")}
                </Label>
                <textarea
                  id="cert-domains"
                  rows={3}
                  value={domainsText}
                  onChange={(e) => setDomainsText(e.target.value)}
                  placeholder={"example.com\n*.example.com"}
                  className="flex w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm font-mono shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  required
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("certificates.domainsHint")}
                </p>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="cert-account">
                  {t("certificates.account")}
                </Label>
                <Select value={accountId} onValueChange={setAccountId}>
                  <SelectTrigger id="cert-account">
                    <SelectValue
                      placeholder={t("certificates.selectAccount")}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {accounts.map((acc) => (
                      <SelectItem key={acc.id} value={acc.id}>
                        {t(`settings.acme.caOptions.${acc.ca}`)} —{" "}
                        {acc.email || acc.directory_url}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="cert-dns-provider">
                  {t("certificates.dnsProvider")}
                </Label>
                <Select value={providerId} onValueChange={setProviderId}>
                  <SelectTrigger id="cert-dns-provider">
                    <SelectValue
                      placeholder={t("certificates.selectProvider")}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {providers.map((p) => (
                      <SelectItem key={p.id} value={p.id}>
                        {p.name} ({p.type})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="cert-key-type">
                  {t("certificates.keyType")}
                </Label>
                <Select
                  value={keyType}
                  onValueChange={(v) => setKeyType(v as ACMEKeyType)}
                >
                  <SelectTrigger id="cert-key-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {KEY_TYPES.map((kt) => (
                      <SelectItem key={kt} value={kt}>
                        {kt.toUpperCase()}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
                <div>
                  <Label
                    htmlFor="cert-deploy-ingress"
                    className="cursor-pointer"
                  >
                    {t("certificates.deployIngress")}
                  </Label>
                  <p className="text-[11px] text-muted-foreground">
                    {t("certificates.deployIngressHint")}
                  </p>
                </div>
                <Switch
                  id="cert-deploy-ingress"
                  checked={deployIngress}
                  onCheckedChange={setDeployIngress}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="cert-export-dir">
                  {t("certificates.exportDir")}
                </Label>
                <Input
                  id="cert-export-dir"
                  value={exportDir}
                  onChange={(e) => setExportDir(e.target.value)}
                  placeholder="app-example"
                  className="font-mono text-sm"
                  disabled={!exportEnabled}
                />
                <p className="text-[11px] text-muted-foreground">
                  {exportEnabled
                    ? t("certificates.exportDirHint")
                    : t("certificates.exportDisabledHint")}
                </p>
              </div>

              {formError && (
                <p role="alert" className="text-xs text-destructive">
                  {formError}
                </p>
              )}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={saving}
              >
                {t("certificates.cancel")}
              </Button>
              <Button type="submit" disabled={saving}>
                {saving && <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />}
                {t("certificates.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Preview & Confirm Issue Dialog */}
      <Dialog
        open={Boolean(preview)}
        onOpenChange={(open) => {
          if (!open) setPreview(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("certificates.previewTitle")}</DialogTitle>
            <DialogDescription>
              {t("certificates.previewDesc")}
            </DialogDescription>
          </DialogHeader>

          {preview && (
            <div className="space-y-3 text-xs">
              <div className="rounded-lg border border-border/60 bg-muted/30 p-3 space-y-2">
                <div>
                  <span className="text-muted-foreground">
                    {t("certificates.domains")}:{" "}
                  </span>
                  <span className="font-mono font-medium">
                    {preview.domains.join(", ")}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">
                    {t("settings.acme.ca")}:{" "}
                  </span>
                  <span>
                    {t(`settings.acme.caOptions.${preview.ca}`)} (
                    <span className="font-mono">{preview.directory_url}</span>)
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">
                    {t("certificates.dnsProvider")}:{" "}
                  </span>
                  <span>
                    {preview.dns_provider_name} ({preview.dns_provider_type})
                  </span>
                </div>
              </div>

              <div className="space-y-1">
                <div className="font-medium">
                  {t("certificates.tempTxtRecords")}
                </div>
                <div className="rounded-lg border border-border/60 p-2.5 font-mono space-y-1 bg-card">
                  {preview.challenge_records.map((fqdn) => (
                    <div key={fqdn}>TXT {fqdn}</div>
                  ))}
                </div>
              </div>

              {preview.warnings && preview.warnings.length > 0 && (
                <div
                  role="alert"
                  className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-900 dark:text-amber-200 space-y-1"
                >
                  {preview.warnings.map((w, idx) => (
                    <div key={idx}>• {formatM3aWarning(t, w)}</div>
                  ))}
                </div>
              )}
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setPreview(null)}
              disabled={applyIssueMutation.isPending}
            >
              {t("certificates.cancel")}
            </Button>
            <Button
              type="button"
              disabled={!preview || applyIssueMutation.isPending}
              onClick={() => {
                if (preview) {
                  applyIssueMutation.mutate({
                    id: preview.certificate_id,
                    planId: preview.plan_id,
                  });
                }
              }}
            >
              {applyIssueMutation.isPending && (
                <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />
              )}
              {t("certificates.confirmIssue")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete Certificate Confirmation (warns if referenced by ingress routes) */}
      <AlertDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("certificates.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("certificates.deleteDesc", {
                domains: deleting?.domains?.join(", ") ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>

          {deleting?.ingress_routes && deleting.ingress_routes.length > 0 && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/50 bg-destructive/10 p-3 text-xs text-destructive space-y-1"
            >
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{t("certificates.deleteInUseWarningTitle")}</span>
              </div>
              <p>
                {t("certificates.deleteInUseWarningBody", {
                  routes: deleting.ingress_routes.join(", "),
                })}
              </p>
            </div>
          )}

          <AlertDialogFooter>
            <AlertDialogCancel>{t("certificates.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                if (deleting) {
                  deleteMutation.mutate(deleting.id);
                }
              }}
            >
              {t("certificates.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default CertificatesPage;
