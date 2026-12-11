import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Globe,
  Info,
  Loader2,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  api,
  APIError,
  type DNSProviderDTO,
  type DNSRecordDTO,
  type IPSourceDTO,
  type ManualAction,
  type PlanPreview,
  type RecordDraft,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
import { cn, formatTimestamp } from "@/lib/utils";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

type DDNSTab = "records" | "sources" | "providers";

interface RefRecordItem {
  id: string;
  zone: string;
  name: string;
  type: string;
}

function formatAPIError(
  err: unknown,
  inUseKey: string,
  t: (k: string, opts?: Record<string, unknown>) => string,
): string {
  if (err instanceof APIError && err.status === 409 && err.data) {
    const refs = err.data.referencing_records as RefRecordItem[] | undefined;
    if (Array.isArray(refs) && refs.length > 0) {
      const list = refs
        .map((r) => {
          const translatedType = t(`ddns.refTypes.${r.type}`, {
            defaultValue: r.type,
          });
          return `${r.name} (${translatedType})`;
        })
        .join(", ");
      return t(inUseKey, { records: list });
    }
  }
  return err instanceof Error ? err.message : String(err);
}

function opBadgeClass(op: string): string {
  switch (op) {
    case "create":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "update":
      return "bg-primary/15 text-primary border-primary/30";
    case "delete":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

export function DDNSPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const [tab, setTab] = useState<DDNSTab>("records");

  const metaQuery = useQuery({
    queryKey: ["ddns", "meta"],
    queryFn: () => api.ddnsMeta(),
  });
  const providersQuery = useQuery({
    queryKey: ["ddns", "providers"],
    queryFn: () => api.ddnsListProviders(),
  });
  const sourcesQuery = useQuery({
    queryKey: ["ddns", "ip-sources"],
    queryFn: () => api.ddnsListIPSources(),
  });
  const recordsQuery = useQuery({
    queryKey: ["ddns", "records"],
    queryFn: () => api.ddnsListRecords(),
  });
  const secretsQuery = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
  });

  const providers = providersQuery.data?.items ?? [];
  const sources = sourcesQuery.data?.items ?? [];
  const records = recordsQuery.data?.items ?? [];
  const secrets = secretsQuery.data?.items ?? [];
  const providerTypes = metaQuery.data?.provider_types ?? [
    "cloudflare",
    "aliyun",
  ];

  // ---------- Provider modal state ----------
  const [provDialogOpen, setProvDialogOpen] = useState(false);
  const [editingProv, setEditingProv] = useState<DNSProviderDTO | null>(null);
  const [provName, setProvName] = useState("");
  const [provType, setProvType] = useState("cloudflare");
  const [provCred, setProvCred] = useState("");
  const [provEnabled, setProvEnabled] = useState(true);
  const [deletingProv, setDeletingProv] = useState<DNSProviderDTO | null>(null);
  const [validatingProvID, setValidatingProvID] = useState<string | null>(null);

  const openCreateProv = () => {
    setEditingProv(null);
    setProvName("");
    setProvType(providerTypes[0] ?? "cloudflare");
    setProvCred(secrets[0]?.id ?? "");
    setProvEnabled(true);
    setProvDialogOpen(true);
  };

  const openEditProv = (p: DNSProviderDTO) => {
    setEditingProv(p);
    setProvName(p.name);
    setProvType(p.type);
    setProvCred(p.credential);
    setProvEnabled(p.enabled);
    setProvDialogOpen(true);
  };

  const saveProvMutation = useMutation({
    mutationFn: () => {
      const payload = {
        name: provName.trim(),
        type: provType,
        credential: provCred,
        enabled: provEnabled,
      };
      return editingProv
        ? api.ddnsUpdateProvider(editingProv.id, payload)
        : api.ddnsCreateProvider(payload);
    },
    onSuccess: () => {
      toast.success(
        editingProv
          ? t("ddns.providers.updatedToast")
          : t("ddns.providers.createdToast"),
      );
      setProvDialogOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : String(err)),
  });

  const deleteProvMutation = useMutation({
    mutationFn: (id: string) => api.ddnsDeleteProvider(id),
    onSuccess: () => {
      toast.success(t("ddns.providers.deletedToast"));
      setDeletingProv(null);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) =>
      toast.error(formatAPIError(err, "ddns.providers.inUseError", t)),
  });

  const handleValidateProv = async (id: string) => {
    setValidatingProvID(id);
    try {
      const res = await api.ddnsValidateProvider(id);
      if (res.valid) {
        toast.success(t("ddns.providers.validateOK"));
      } else {
        toast.error(
          t("ddns.providers.validateFail", { error: res.error ?? "unknown" }),
        );
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setValidatingProvID(null);
    }
  };

  // ---------- IP Source modal state ----------
  const [srcDialogOpen, setSrcDialogOpen] = useState(false);
  const [editingSrc, setEditingSrc] = useState<IPSourceDTO | null>(null);
  const [srcName, setSrcName] = useState("");
  const [srcKind, setSrcKind] = useState<IPSourceDTO["kind"]>("interface");
  const [srcFamily, setSrcFamily] = useState<4 | 6>(6);
  const [srcIface, setSrcIface] = useState("");
  const [srcSuffix, setSrcSuffix] = useState("");
  const [srcPrefixLen, setSrcPrefixLen] = useState("64");
  const [srcMatchPrefix, setSrcMatchPrefix] = useState("");
  const [srcMAC, setSrcMAC] = useState("");
  const [srcStaticIP, setSrcStaticIP] = useState("");
  const [deletingSrc, setDeletingSrc] = useState<IPSourceDTO | null>(null);

  const openCreateSrc = () => {
    setEditingSrc(null);
    setSrcName("");
    setSrcKind("interface");
    setSrcFamily(6);
    setSrcIface("");
    setSrcSuffix("");
    setSrcPrefixLen("64");
    setSrcMatchPrefix("");
    setSrcMAC("");
    setSrcStaticIP("");
    setSrcDialogOpen(true);
  };

  const openEditSrc = (s: IPSourceDTO) => {
    setEditingSrc(s);
    setSrcName(s.name);
    setSrcKind(s.kind);
    setSrcFamily(s.family);
    const p = s.params ?? {};
    setSrcIface(String(p.interface ?? ""));
    setSrcSuffix(String(p.ipv6_suffix ?? ""));
    setSrcPrefixLen(String(p.prefix_len ?? 64));
    setSrcMatchPrefix(String(p.match_prefix ?? ""));
    setSrcMAC(String(p.mac ?? ""));
    setSrcStaticIP(String(p.ip ?? ""));
    setSrcDialogOpen(true);
  };

  const handleSrcKindChange = (kind: IPSourceDTO["kind"]) => {
    setSrcKind(kind);
    if (kind === "upnp_wan") setSrcFamily(4);
    if (kind === "neighbor") setSrcFamily(6);
  };

  const saveSrcMutation = useMutation({
    mutationFn: () => {
      let params: Record<string, unknown> = {};
      if (srcKind === "interface") {
        params = {
          ...(srcIface.trim() ? { interface: srcIface.trim() } : {}),
          ...(srcFamily === 6 && srcSuffix.trim()
            ? {
                ipv6_suffix: srcSuffix.trim(),
                prefix_len: Number.parseInt(srcPrefixLen, 10) || 64,
              }
            : {}),
          ...(srcFamily === 6 && srcMatchPrefix.trim()
            ? { match_prefix: srcMatchPrefix.trim() }
            : {}),
        };
      } else if (srcKind === "neighbor") {
        params = {
          mac: srcMAC.trim(),
          ...(srcIface.trim() ? { interface: srcIface.trim() } : {}),
        };
      } else if (srcKind === "static") {
        params = { ip: srcStaticIP.trim() };
      }
      const payload = {
        name: srcName.trim(),
        kind: srcKind,
        family: srcFamily,
        params,
      };
      return editingSrc
        ? api.ddnsUpdateIPSource(editingSrc.id, payload)
        : api.ddnsCreateIPSource(payload);
    },
    onSuccess: () => {
      toast.success(
        editingSrc
          ? t("ddns.sources.updatedToast")
          : t("ddns.sources.createdToast"),
      );
      setSrcDialogOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : String(err)),
  });

  const deleteSrcMutation = useMutation({
    mutationFn: (id: string) => api.ddnsDeleteIPSource(id),
    onSuccess: () => {
      toast.success(t("ddns.sources.deletedToast"));
      setDeletingSrc(null);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) =>
      toast.error(formatAPIError(err, "ddns.sources.inUseError", t)),
  });

  // ---------- Record Create/Edit/Delete + Plan Preview / Apply state ----------
  const [recDialogOpen, setRecDialogOpen] = useState(false);
  const [editingRec, setEditingRec] = useState<DNSRecordDTO | null>(null);
  const [recProvider, setRecProvider] = useState("");
  const [recZone, setRecZone] = useState("");
  const [recName, setRecName] = useState("");
  const [recType, setRecType] = useState<"A" | "AAAA">("AAAA");
  const [recSource, setRecSource] = useState("");
  const [recTTL, setRecTTL] = useState("300");
  const [recProxied, setRecProxied] = useState(false);
  const [recVerifyNS, setRecVerifyNS] = useState(false);

  const [deletingRec, setDeletingRec] = useState<DNSRecordDTO | null>(null);
  const [deleteRemote, setDeleteRemote] = useState(false);

  const [pendingPreview, setPendingPreview] = useState<PlanPreview | null>(
    null,
  );
  const [lastPreviewTrigger, setLastPreviewTrigger] = useState<
    (() => Promise<PlanPreview>) | null
  >(null);
  const [planDrifted, setPlanDrifted] = useState(false);
  const [manualActions, setManualActions] = useState<ManualAction[]>([]);
  const [syncingRecID, setSyncingRecID] = useState<string | null>(null);

  const matchingSources = sources.filter(
    (s) => s.family === (recType === "AAAA" ? 6 : 4),
  );
  const selectedProvObj = providers.find((p) => p.id === recProvider);

  const openCreateRecord = () => {
    setEditingRec(null);
    const defaultType: "A" | "AAAA" = sources.some((s) => s.family === 6)
      ? "AAAA"
      : "A";
    const firstMatch = sources.find(
      (s) => s.family === (defaultType === "AAAA" ? 6 : 4),
    );
    setRecProvider(providers[0]?.id ?? "");
    setRecZone("");
    setRecName("");
    setRecType(defaultType);
    setRecSource(firstMatch?.id ?? "");
    setRecTTL("300");
    setRecProxied(false);
    setRecVerifyNS(false);
    setRecDialogOpen(true);
  };

  const openEditRecord = (r: DNSRecordDTO) => {
    setEditingRec(r);
    setRecProvider(r.provider);
    setRecZone(r.zone);
    setRecName(r.name);
    setRecType(r.type);
    setRecSource(r.source);
    setRecTTL(String(r.ttl || 300));
    setRecProxied(r.proxied);
    setRecVerifyNS(r.verify_ns);
    setRecDialogOpen(true);
  };

  const handleRecTypeChange = (nextType: "A" | "AAAA") => {
    setRecType(nextType);
    const wantFam = nextType === "AAAA" ? 6 : 4;
    const firstMatch = sources.find((s) => s.family === wantFam);
    setRecSource(firstMatch?.id ?? "");
  };

  const buildCurrentDraft = (): RecordDraft => ({
    provider: recProvider,
    zone: recZone.trim(),
    name: recName.trim(),
    type: recType,
    source: recSource,
    ttl: Number.parseInt(recTTL, 10) || 300,
    proxied:
      selectedProvObj?.type === "cloudflare" ? recProxied : false,
    enabled: editingRec ? editingRec.enabled : true,
    verify_ns: recVerifyNS,
  });

  const previewMutation = useMutation({
    mutationFn: (fn: () => Promise<PlanPreview>) => fn(),
    onSuccess: (preview) => {
      setPlanDrifted(false);
      setManualActions([]);
      setRecDialogOpen(false);
      setDeletingRec(null);
      setPendingPreview(preview);
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : String(err)),
  });

  const triggerCreateOrEditPlan = () => {
    const draft = buildCurrentDraft();
    const fn = editingRec
      ? () =>
          api.ddnsPlanRecord(editingRec.id, {
            action: "update",
            draft,
          })
      : () => api.ddnsPlanCreateRecord(draft);
    setLastPreviewTrigger(() => fn);
    previewMutation.mutate(fn);
  };

  const triggerDeletePlan = () => {
    if (!deletingRec) return;
    const targetID = deletingRec.id;
    const delRem = deleteRemote;
    const fn = () =>
      api.ddnsPlanRecord(targetID, {
        action: "delete",
        delete_remote: delRem,
      });
    setLastPreviewTrigger(() => fn);
    previewMutation.mutate(fn);
  };

  const applyMutation = useMutation({
    mutationFn: (planId: string) => api.ddnsApplyPlan(planId),
    onSuccess: (res) => {
      if (res.action === "delete") {
        toast.success(t("ddns.plan.appliedDelete"));
      } else if (res.action === "update") {
        toast.success(t("ddns.plan.appliedUpdate"));
      } else {
        toast.success(t("ddns.plan.appliedCreate"));
      }
      if (res.warnings && res.warnings.length > 0) {
        toast.warning(`${t("ddns.records.nsWarnPrefix")}${res.warnings.join("; ")}`);
      }
      setPendingPreview(null);
      setPlanDrifted(false);
      setManualActions([]);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) => {
      if (err instanceof APIError) {
        if (
          err.status === 409 &&
          (err.data?.reason === "remote_drifted" ||
            err.data?.reason === "local_drifted")
        ) {
          setPlanDrifted(true);
          toast.warning(t("ddns.plan.driftedTitle"));
          return;
        }
        if (
          err.data?.local_persist_failed &&
          Array.isArray(err.data.manual_actions)
        ) {
          setManualActions(err.data.manual_actions as ManualAction[]);
        }
      }
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      api.ddnsPatchRecordEnabled(id, enabled),
    onSuccess: () => {
      toast.success(t("ddns.records.toggledToast"));
      void queryClient.invalidateQueries({ queryKey: ["ddns", "records"] });
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : String(err)),
  });

  const handleSyncRecord = async (id: string) => {
    setSyncingRecID(id);
    try {
      const res = await api.ddnsSyncRecord(id);
      if (res.changed) {
        toast.success(
          t("ddns.records.syncChanged", { ip: res.record.last_ip }),
        );
      } else {
        toast.info(t("ddns.records.syncUnchanged"));
      }
      if (res.warnings && res.warnings.length > 0) {
        toast.warning(`${t("ddns.records.nsWarnPrefix")}${res.warnings.join("; ")}`);
      }
      void queryClient.invalidateQueries({ queryKey: ["ddns", "records"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      void queryClient.invalidateQueries({ queryKey: ["ddns", "records"] });
    } finally {
      setSyncingRecID(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{t("ddns.title")}</h1>
        <p className="text-sm text-muted-foreground mt-1">
          {t("ddns.description")}
        </p>
      </div>

      {/* Sub-navigation tabs */}
      <div className="overflow-x-auto pb-1">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {(
            [
              { id: "records", icon: Globe },
              { id: "sources", icon: Network },
              { id: "providers", icon: Cloud },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium whitespace-nowrap transition-all cursor-pointer",
                  active
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{t(`ddns.tabs.${item.id}`)}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab 1: Records */}
      {tab === "records" && (
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <CardTitle>{t("ddns.records.title")}</CardTitle>
              <CardDescription className="mt-1">
                {t("ddns.records.description")}
              </CardDescription>
            </div>
            {isAdmin && (
              <Button
                onClick={openCreateRecord}
                disabled={providers.length === 0 || sources.length === 0}
                className="w-full sm:w-auto"
              >
                <Plus className="w-4 h-4" />
                <span>{t("ddns.records.create")}</span>
              </Button>
            )}
          </CardHeader>
          <CardContent className="space-y-4">
            {isAdmin && (providers.length === 0 || sources.length === 0) && (
              <div className="rounded-xl border border-primary/30 bg-primary/5 p-3.5 text-xs text-muted-foreground flex items-center gap-2">
                <Info className="w-4 h-4 text-primary shrink-0" />
                <span>{t("ddns.records.noProvidersHint")}</span>
              </div>
            )}

            {recordsQuery.isPending ? (
              <div className="flex justify-center py-10">
                <Loader2 className="w-5 h-5 animate-spin text-primary" />
              </div>
            ) : records.length === 0 ? (
              <div className="text-center py-10 text-sm text-muted-foreground">
                {t("ddns.records.empty")}
              </div>
            ) : (
              <>
                {/* Desktop table */}
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("ddns.records.domain")}</TableHead>
                        <TableHead>{t("ddns.records.provider")}</TableHead>
                        <TableHead>{t("ddns.records.source")}</TableHead>
                        <TableHead>{t("ddns.records.currentIP")}</TableHead>
                        <TableHead>{t("ddns.records.lastSync")}</TableHead>
                        <TableHead>{t("ddns.records.status")}</TableHead>
                        {isAdmin && (
                          <TableHead className="text-right">
                            {t("ddns.records.actions")}
                          </TableHead>
                        )}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {records.map((r) => {
                        const isOwned = Boolean(r.owned_by);
                        return (
                        <TableRow key={r.id}>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Badge variant="outline" className="font-mono">
                                {r.type}
                              </Badge>
                              <div>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono text-sm font-medium">
                                    {r.name}
                                  </span>
                                  {isOwned && (
                                    <OwnedByBadge
                                      ownedBy={r.owned_by}
                                      targetLabel={r.name}
                                    />
                                  )}
                                </div>
                                <div className="text-xs text-muted-foreground">
                                  TTL {r.ttl}s
                                  {r.proxied ? " · Proxied" : ""}
                                </div>
                              </div>
                            </div>
                          </TableCell>
                          <TableCell className="text-sm">
                            {r.provider_name || r.provider}
                          </TableCell>
                          <TableCell className="text-sm">
                            {r.source_name || r.source}
                          </TableCell>
                          <TableCell className="font-mono text-xs break-all max-w-[180px]">
                            {r.last_ip || "-"}
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {formatTimestamp(r.last_sync, locale)}
                          </TableCell>
                          <TableCell>
                            <div className="space-y-1">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                <Badge
                                  variant={r.enabled ? "outline" : "secondary"}
                                  className={
                                    r.enabled
                                      ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                                      : ""
                                  }
                                >
                                  {r.enabled
                                    ? t("ddns.records.enabled")
                                    : t("ddns.records.disabled")}
                                </Badge>
                                {r.last_error ? (
                                  <Badge variant="destructive">
                                    {t("ddns.records.statusError")}
                                  </Badge>
                                ) : r.last_sync ? (
                                  <Badge variant="secondary">
                                    {t("ddns.records.statusOK")}
                                  </Badge>
                                ) : (
                                  <Badge variant="secondary">
                                    {t("ddns.records.statusPending")}
                                  </Badge>
                                )}
                              </div>
                              {r.last_error && (
                                <p className="text-[11px] text-rose-500 max-w-[220px] truncate">
                                  {r.last_error}
                                </p>
                              )}
                            </div>
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  disabled={isOwned}
                                  onClick={() =>
                                    toggleMutation.mutate({
                                      id: r.id,
                                      enabled: !r.enabled,
                                    })
                                  }
                                >
                                  {r.enabled
                                    ? t("ddns.records.actionDisable")
                                    : t("ddns.records.actionEnable")}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  title={t("ddns.records.syncNow")}
                                  disabled={isOwned || syncingRecID === r.id}
                                  onClick={() => void handleSyncRecord(r.id)}
                                >
                                  {syncingRecID === r.id ? (
                                    <Loader2 className="w-4 h-4 animate-spin" />
                                  ) : (
                                    <RefreshCw className="w-4 h-4" />
                                  )}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  disabled={isOwned}
                                  onClick={() => openEditRecord(r)}
                                >
                                  <Pencil className="w-4 h-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="text-rose-500 hover:text-rose-600"
                                  disabled={isOwned}
                                  onClick={() => {
                                    setDeleteRemote(false);
                                    setDeletingRec(r);
                                  }}
                                >
                                  <Trash2 className="w-4 h-4" />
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

                {/* Mobile card list (390px) */}
                <div className="md:hidden space-y-3">
                  {records.map((r) => {
                    const isOwned = Boolean(r.owned_by);
                    return (
                    <div
                      key={r.id}
                      className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2.5"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className="font-mono">
                              {r.type}
                            </Badge>
                            <span className="font-mono text-sm font-semibold truncate">
                              {r.name}
                            </span>
                            {isOwned && (
                              <OwnedByBadge
                                ownedBy={r.owned_by}
                                targetLabel={r.name}
                              />
                            )}
                          </div>
                          <div className="text-xs text-muted-foreground mt-1">
                            {r.provider_name || r.provider} ·{" "}
                            {r.source_name || r.source}
                          </div>
                        </div>
                        <Badge
                          variant={r.enabled ? "outline" : "secondary"}
                          className={
                            r.enabled
                              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30 shrink-0"
                              : "shrink-0"
                          }
                        >
                          {r.enabled
                            ? t("ddns.records.enabled")
                            : t("ddns.records.disabled")}
                        </Badge>
                      </div>
                      <div className="font-mono text-xs break-all">
                        {r.last_ip || "-"}
                      </div>
                      <div className="text-[11px] text-muted-foreground font-mono">
                        {formatTimestamp(r.last_sync, locale)}
                      </div>
                      {r.last_error && (
                        <div className="text-xs text-rose-500 break-words">
                          {r.last_error}
                        </div>
                      )}
                      {isAdmin && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={isOwned || syncingRecID === r.id}
                            onClick={() => void handleSyncRecord(r.id)}
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                            {t("ddns.records.syncNow")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={isOwned}
                            onClick={() =>
                              toggleMutation.mutate({
                                id: r.id,
                                enabled: !r.enabled,
                              })
                            }
                          >
                            {r.enabled
                              ? t("ddns.records.actionDisable")
                              : t("ddns.records.actionEnable")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={isOwned}
                            onClick={() => openEditRecord(r)}
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            className="text-rose-500"
                            disabled={isOwned}
                            onClick={() => {
                              setDeleteRemote(false);
                              setDeletingRec(r);
                            }}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      )}
                    </div>
                    );
                  })}
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* Tab 2: IP Sources */}
      {tab === "sources" && (
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <CardTitle>{t("ddns.sources.title")}</CardTitle>
              <CardDescription className="mt-1">
                {t("ddns.sources.description")}
              </CardDescription>
            </div>
            {isAdmin && (
              <Button onClick={openCreateSrc} className="w-full sm:w-auto">
                <Plus className="w-4 h-4" />
                <span>{t("ddns.sources.create")}</span>
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {sourcesQuery.isPending ? (
              <div className="flex justify-center py-10">
                <Loader2 className="w-5 h-5 animate-spin text-primary" />
              </div>
            ) : sources.length === 0 ? (
              <div className="text-center py-10 text-sm text-muted-foreground">
                {t("ddns.sources.empty")}
              </div>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("ddns.sources.name")}</TableHead>
                        <TableHead>{t("ddns.sources.kind")}</TableHead>
                        <TableHead>{t("ddns.sources.family")}</TableHead>
                        <TableHead>{t("ddns.sources.params")}</TableHead>
                        {isAdmin && (
                          <TableHead className="text-right">
                            {t("ddns.sources.actions")}
                          </TableHead>
                        )}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sources.map((s) => {
                        const isOwned = Boolean(s.owned_by);
                        return (
                        <TableRow key={s.id}>
                          <TableCell className="font-medium">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span>{s.name}</span>
                              {isOwned && <OwnedByBadge ownedBy={s.owned_by} />}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary">{s.kind}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            IPv{s.family}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground max-w-[260px] truncate">
                            {JSON.stringify(s.params ?? {})}
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  disabled={isOwned}
                                  onClick={() => openEditSrc(s)}
                                >
                                  <Pencil className="w-4 h-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="text-rose-500 hover:text-rose-600"
                                  disabled={isOwned}
                                  onClick={() => setDeletingSrc(s)}
                                >
                                  <Trash2 className="w-4 h-4" />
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

                {/* Mobile card list */}
                <div className="md:hidden space-y-3">
                  {sources.map((s) => {
                    const isOwned = Boolean(s.owned_by);
                    return (
                    <div
                      key={s.id}
                      className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-sm">{s.name}</span>
                          {isOwned && <OwnedByBadge ownedBy={s.owned_by} />}
                        </div>
                        <div className="flex items-center gap-1.5">
                          <Badge variant="secondary">{s.kind}</Badge>
                          <Badge variant="outline">IPv{s.family}</Badge>
                        </div>
                      </div>
                      <div className="font-mono text-xs text-muted-foreground break-all">
                        {JSON.stringify(s.params ?? {})}
                      </div>
                      {isAdmin && (
                        <div className="flex items-center gap-2 pt-1">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={isOwned}
                            onClick={() => openEditSrc(s)}
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            className="text-rose-500"
                            disabled={isOwned}
                            onClick={() => setDeletingSrc(s)}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      )}
                    </div>
                    );
                  })}
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* Tab 3: Providers */}
      {tab === "providers" && (
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <CardTitle>{t("ddns.providers.title")}</CardTitle>
              <CardDescription className="mt-1">
                {t("ddns.providers.description")}
              </CardDescription>
            </div>
            {isAdmin && (
              <Button onClick={openCreateProv} className="w-full sm:w-auto">
                <Plus className="w-4 h-4" />
                <span>{t("ddns.providers.create")}</span>
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {providersQuery.isPending ? (
              <div className="flex justify-center py-10">
                <Loader2 className="w-5 h-5 animate-spin text-primary" />
              </div>
            ) : providers.length === 0 ? (
              <div className="text-center py-10 text-sm text-muted-foreground">
                {t("ddns.providers.empty")}
              </div>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("ddns.providers.name")}</TableHead>
                        <TableHead>{t("ddns.providers.type")}</TableHead>
                        <TableHead>{t("ddns.providers.credential")}</TableHead>
                        <TableHead>{t("ddns.providers.enabled")}</TableHead>
                        {isAdmin && (
                          <TableHead className="text-right">
                            {t("ddns.providers.actions")}
                          </TableHead>
                        )}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {providers.map((p) => (
                        <TableRow key={p.id}>
                          <TableCell className="font-medium">{p.name}</TableCell>
                          <TableCell>
                            <Badge variant="secondary">{p.type}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {p.credential_name || p.credential || "-"}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={p.enabled ? "outline" : "secondary"}
                              className={
                                p.enabled
                                  ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                                  : ""
                              }
                            >
                              {p.enabled
                                ? t("ddns.records.enabled")
                                : t("ddns.records.disabled")}
                            </Badge>
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <div className="inline-flex items-center gap-1">
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  disabled={validatingProvID === p.id}
                                  onClick={() => void handleValidateProv(p.id)}
                                >
                                  {validatingProvID === p.id ? (
                                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                  ) : (
                                    <ShieldCheck className="w-3.5 h-3.5" />
                                  )}
                                  <span>{t("ddns.providers.validate")}</span>
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  onClick={() => openEditProv(p)}
                                >
                                  <Pencil className="w-4 h-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="text-rose-500 hover:text-rose-600"
                                  aria-label={t("ddns.providers.deleteTitle")}
                                  onClick={() => setDeletingProv(p)}
                                >
                                  <Trash2 className="w-4 h-4" />
                                </Button>
                              </div>
                            </TableCell>
                          )}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>

                {/* Mobile card list */}
                <div className="md:hidden space-y-3">
                  {providers.map((p) => (
                    <div
                      key={p.id}
                      className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sm">{p.name}</span>
                        <Badge variant="secondary">{p.type}</Badge>
                      </div>
                      <div className="text-xs font-mono text-muted-foreground">
                        {p.credential_name || p.credential || "-"}
                      </div>
                      {isAdmin && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={validatingProvID === p.id}
                            onClick={() => void handleValidateProv(p.id)}
                          >
                            <ShieldCheck className="w-3.5 h-3.5" />
                            {t("ddns.providers.validate")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => openEditProv(p)}
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            className="text-rose-500"
                            aria-label={t("ddns.providers.deleteTitle")}
                            onClick={() => setDeletingProv(p)}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* Dialog: Create / Edit Provider */}
      <Dialog open={provDialogOpen} onOpenChange={setProvDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingProv
                ? t("ddns.providers.edit")
                : t("ddns.providers.create")}
            </DialogTitle>
            <DialogDescription>
              {t("ddns.providers.credentialHint")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="prov-name">{t("ddns.providers.name")}</Label>
              <Input
                id="prov-name"
                value={provName}
                onChange={(e) => setProvName(e.target.value)}
                placeholder="cloudflare-main"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="prov-type">{t("ddns.providers.type")}</Label>
              <select
                id="prov-type"
                value={provType}
                onChange={(e) => setProvType(e.target.value)}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {providerTypes.map((pt) => (
                  <option key={pt} value={pt}>
                    {t(`ddns.providers.types.${pt}`, { defaultValue: pt })}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="prov-secret">
                {t("ddns.providers.credential")}
              </Label>
              <select
                id="prov-secret"
                value={provCred}
                onChange={(e) => setProvCred(e.target.value)}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">
                  {provType === "fake"
                    ? t("ddns.providers.noSecret")
                    : t("ddns.providers.selectSecret")}
                </option>
                {secrets.map((sec) => (
                  <option key={sec.id} value={sec.id}>
                    {sec.name} ({sec.kind})
                  </option>
                ))}
              </select>
            </div>
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={provEnabled}
                onChange={(e) => setProvEnabled(e.target.checked)}
              />
              <span>{t("ddns.records.enabled")}</span>
            </label>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setProvDialogOpen(false)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              onClick={() => saveProvMutation.mutate()}
              disabled={saveProvMutation.isPending || !provName.trim()}
            >
              {saveProvMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>{t("settings.secrets.save")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Delete Provider */}
      <Dialog
        open={deletingProv !== null}
        onOpenChange={(o) => !o && setDeletingProv(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("ddns.providers.deleteTitle")}</DialogTitle>
            <DialogDescription>
              {t("ddns.providers.deleteDesc", { name: deletingProv?.name })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeletingProv(null)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteProvMutation.isPending}
              onClick={() =>
                deletingProv && deleteProvMutation.mutate(deletingProv.id)
              }
            >
              {t("settings.secrets.deleteConfirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create / Edit IP Source */}
      <Dialog open={srcDialogOpen} onOpenChange={setSrcDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingSrc ? t("ddns.sources.edit") : t("ddns.sources.create")}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="src-name">{t("ddns.sources.name")}</Label>
              <Input
                id="src-name"
                value={srcName}
                onChange={(e) => setSrcName(e.target.value)}
                placeholder="nas-ipv6"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label htmlFor="src-kind">{t("ddns.sources.kind")}</Label>
                <select
                  id="src-kind"
                  value={srcKind}
                  onChange={(e) =>
                    handleSrcKindChange(e.target.value as IPSourceDTO["kind"])
                  }
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {(
                    [
                      "interface",
                      "upnp_wan",
                      "http_echo",
                      "neighbor",
                      "static",
                    ] as const
                  ).map((k) => (
                    <option key={k} value={k}>
                      {t(`ddns.sources.kinds.${k}`)}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="src-family">{t("ddns.sources.family")}</Label>
                <select
                  id="src-family"
                  value={srcFamily}
                  disabled={srcKind === "upnp_wan" || srcKind === "neighbor"}
                  onChange={(e) =>
                    setSrcFamily(Number(e.target.value) === 4 ? 4 : 6)
                  }
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm disabled:opacity-60"
                >
                  <option value={4}>IPv4</option>
                  <option value={6}>IPv6</option>
                </select>
              </div>
            </div>

            {srcKind === "interface" && (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <Label htmlFor="src-iface">
                    {t("ddns.sources.interfaceLabel")}
                  </Label>
                  <Input
                    id="src-iface"
                    value={srcIface}
                    onChange={(e) => setSrcIface(e.target.value)}
                    placeholder="eth0"
                  />
                </div>
                {srcFamily === 6 && (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div className="sm:col-span-2 space-y-1.5">
                        <Label htmlFor="src-suffix">
                          {t("ddns.sources.ipv6SuffixLabel")}
                        </Label>
                        <Input
                          id="src-suffix"
                          value={srcSuffix}
                          onChange={(e) => setSrcSuffix(e.target.value)}
                          placeholder={t("ddns.sources.ipv6SuffixPlaceholder")}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="src-plen">
                          {t("ddns.sources.prefixLenLabel")}
                        </Label>
                        <Input
                          id="src-plen"
                          type="number"
                          min={48}
                          max={64}
                          value={srcPrefixLen}
                          onChange={(e) => setSrcPrefixLen(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="src-match">
                        {t("ddns.sources.matchPrefixLabel")}
                      </Label>
                      <Input
                        id="src-match"
                        value={srcMatchPrefix}
                        onChange={(e) => setSrcMatchPrefix(e.target.value)}
                        placeholder={t("ddns.sources.matchPrefixPlaceholder")}
                      />
                    </div>
                    {srcSuffix.trim() !== "" && (
                      <div
                        role="note"
                        className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2"
                      >
                        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                        <span>{t("ddns.sources.suffixWarning")}</span>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {srcKind === "neighbor" && (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <Label htmlFor="src-mac">{t("ddns.sources.macLabel")}</Label>
                  <Input
                    id="src-mac"
                    value={srcMAC}
                    onChange={(e) => setSrcMAC(e.target.value)}
                    placeholder={t("ddns.sources.macPlaceholder")}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="src-n-iface">
                    {t("ddns.sources.interfaceLabel")}
                  </Label>
                  <Input
                    id="src-n-iface"
                    value={srcIface}
                    onChange={(e) => setSrcIface(e.target.value)}
                    placeholder="eth0"
                  />
                </div>
              </div>
            )}

            {srcKind === "static" && (
              <div className="space-y-1.5">
                <Label htmlFor="src-static-ip">
                  {t("ddns.sources.staticIPLabel")}
                </Label>
                <Input
                  id="src-static-ip"
                  value={srcStaticIP}
                  onChange={(e) => setSrcStaticIP(e.target.value)}
                  placeholder={t("ddns.sources.staticIPPlaceholder")}
                />
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSrcDialogOpen(false)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              onClick={() => saveSrcMutation.mutate()}
              disabled={saveSrcMutation.isPending || !srcName.trim()}
            >
              {saveSrcMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>{t("settings.secrets.save")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Delete IP Source */}
      <Dialog
        open={deletingSrc !== null}
        onOpenChange={(o) => !o && setDeletingSrc(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("ddns.sources.deleteTitle")}</DialogTitle>
            <DialogDescription>
              {t("ddns.sources.deleteDesc", { name: deletingSrc?.name })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeletingSrc(null)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={deleteSrcMutation.isPending}
              onClick={() =>
                deletingSrc && deleteSrcMutation.mutate(deletingSrc.id)
              }
            >
              {t("settings.secrets.deleteConfirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create / Edit DDNS Record -> generates Plan preview */}
      <Dialog open={recDialogOpen} onOpenChange={setRecDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingRec
                ? t("ddns.records.formEditTitle")
                : t("ddns.records.formCreateTitle")}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="rec-provider">
                  {t("ddns.records.providerLabel")}
                </Label>
                <select
                  id="rec-provider"
                  value={recProvider}
                  onChange={(e) => setRecProvider(e.target.value)}
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.type})
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rec-type">{t("ddns.records.typeLabel")}</Label>
                <select
                  id="rec-type"
                  value={recType}
                  onChange={(e) =>
                    handleRecTypeChange(e.target.value as "A" | "AAAA")
                  }
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="A">A (IPv4)</option>
                  <option value="AAAA">AAAA (IPv6)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="rec-zone">{t("ddns.records.zoneLabel")}</Label>
                <Input
                  id="rec-zone"
                  value={recZone}
                  onChange={(e) => setRecZone(e.target.value)}
                  placeholder={t("ddns.records.zonePlaceholder")}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rec-name">{t("ddns.records.nameLabel")}</Label>
                <Input
                  id="rec-name"
                  value={recName}
                  onChange={(e) => setRecName(e.target.value)}
                  placeholder={t("ddns.records.namePlaceholder")}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="rec-source">
                  {t("ddns.records.sourceLabel")}
                </Label>
                <select
                  id="rec-source"
                  value={recSource}
                  onChange={(e) => setRecSource(e.target.value)}
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {matchingSources.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({s.kind})
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rec-ttl">{t("ddns.records.ttlLabel")}</Label>
                <Input
                  id="rec-ttl"
                  type="number"
                  min={1}
                  max={86400}
                  value={recTTL}
                  onChange={(e) => setRecTTL(e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-2">
              {selectedProvObj?.type === "cloudflare" && (
                <label className="flex items-center gap-2 text-sm cursor-pointer">
                  <input
                    type="checkbox"
                    checked={recProxied}
                    onChange={(e) => setRecProxied(e.target.checked)}
                  />
                  <span>{t("ddns.records.proxiedLabel")}</span>
                </label>
              )}
              <label className="flex items-center gap-2 text-sm cursor-pointer">
                <input
                  type="checkbox"
                  checked={recVerifyNS}
                  onChange={(e) => setRecVerifyNS(e.target.checked)}
                />
                <span>{t("ddns.records.verifyNSLabel")}</span>
              </label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRecDialogOpen(false)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              onClick={triggerCreateOrEditPlan}
              disabled={
                previewMutation.isPending ||
                !recProvider ||
                !recSource ||
                !recZone.trim() ||
                !recName.trim()
              }
            >
              {previewMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>
                {previewMutation.isPending
                  ? t("ddns.records.previewing")
                  : t("ddns.records.previewBtn")}
              </span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Delete DDNS Record options -> generates Delete Plan */}
      <Dialog
        open={deletingRec !== null}
        onOpenChange={(o) => !o && setDeletingRec(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("ddns.records.deleteTitle")}</DialogTitle>
            <DialogDescription>
              {t("ddns.records.deleteDesc")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-1">
            <div className="rounded-lg border border-border/70 bg-secondary/20 p-3 font-mono text-xs">
              {deletingRec?.name} ({deletingRec?.type})
            </div>
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={deleteRemote}
                onChange={(e) => setDeleteRemote(e.target.checked)}
              />
              <span>{t("ddns.records.deleteRemoteLabel")}</span>
            </label>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeletingRec(null)}>
              {t("settings.secrets.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={previewMutation.isPending}
              onClick={triggerDeletePlan}
            >
              {previewMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>{t("ddns.records.previewDeleteBtn")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Plan Preview & Confirm Apply */}
      <Dialog
        open={pendingPreview !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingPreview(null);
            setPlanDrifted(false);
            setManualActions([]);
          }
        }}
      >
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("ddns.plan.title")}</DialogTitle>
            <DialogDescription>{t("ddns.plan.description")}</DialogDescription>
          </DialogHeader>

          {pendingPreview && (
            <div className="space-y-4">
              {pendingPreview.desired_ip && (
                <div className="flex items-center justify-between text-xs rounded-lg border border-border/70 bg-secondary/20 px-3 py-2">
                  <span className="text-muted-foreground">
                    {t("ddns.plan.desiredIP")}
                  </span>
                  <span className="font-mono font-semibold">
                    {pendingPreview.desired_ip}
                  </span>
                </div>
              )}

              {pendingPreview.overwrite_existing &&
                pendingPreview.existing_remote && (
                  <div
                    role="alert"
                    className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 flex items-start gap-2.5 text-xs text-amber-700 dark:text-amber-300"
                  >
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <div className="space-y-0.5">
                      <div className="font-semibold">
                        {t("ddns.plan.overwriteTitle")}
                      </div>
                      <div>
                        {t("ddns.plan.overwriteBody", {
                          oldIP: pendingPreview.existing_remote.value,
                          newIP: pendingPreview.desired_ip,
                        })}
                      </div>
                    </div>
                  </div>
                )}

              {(pendingPreview.plan.warns ?? []).length > 0 && (
                <div className="space-y-1.5">
                  {(pendingPreview.plan.warns ?? []).map((w, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
                    >
                      {w}
                    </div>
                  ))}
                </div>
              )}

              {planDrifted && (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-2"
                >
                  <div className="font-semibold">
                    {t("ddns.plan.driftedTitle")}
                  </div>
                  <p>{t("ddns.plan.driftedBody")}</p>
                </div>
              )}

              {manualActions.length > 0 && (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-500/50 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-1.5"
                >
                  <div className="font-semibold">
                    {t("ddns.plan.manualActionTitle")}
                  </div>
                  {manualActions.map((m, i) => (
                    <div key={i}>{m.reason}</div>
                  ))}
                </div>
              )}

              {/* Change steps */}
              <div className="space-y-2">
                {pendingPreview.plan.changes.map((ch, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-border/70 p-3 space-y-1.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold break-all">
                        {ch.target}
                      </span>
                      <Badge
                        variant="outline"
                        className={opBadgeClass(ch.op)}
                      >
                        {t(`ddns.plan.ops.${ch.op}`, { defaultValue: ch.op })}
                      </Badge>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                      <div className="rounded bg-secondary/40 px-2 py-1">
                        <span className="text-muted-foreground mr-1">
                          {t("ddns.plan.before")}:
                        </span>
                        {ch.before && typeof ch.before.value === "string"
                          ? ch.before.value
                          : "-"}
                      </div>
                      <div className="rounded bg-secondary/40 px-2 py-1">
                        <span className="text-muted-foreground mr-1">
                          {t("ddns.plan.after")}:
                        </span>
                        {ch.after && typeof ch.after.value === "string"
                          ? ch.after.value
                          : "-"}
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              <div className="text-[11px] text-muted-foreground font-mono">
                {t("ddns.plan.expiresAt")}:{" "}
                {formatTimestamp(pendingPreview.expires_at, locale)}
              </div>
            </div>
          )}

          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setPendingPreview(null);
                setPlanDrifted(false);
              }}
            >
              {t("ddns.plan.cancel")}
            </Button>
            {planDrifted && lastPreviewTrigger ? (
              <Button
                onClick={() => previewMutation.mutate(lastPreviewTrigger)}
                disabled={previewMutation.isPending}
              >
                {previewMutation.isPending && (
                  <Loader2 className="w-4 h-4 animate-spin" />
                )}
                <span>{t("ddns.plan.repreview")}</span>
              </Button>
            ) : (
              <Button
                onClick={() =>
                  pendingPreview && applyMutation.mutate(pendingPreview.plan_id)
                }
                disabled={applyMutation.isPending || !pendingPreview}
              >
                {applyMutation.isPending ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <CheckCircle2 className="w-4 h-4" />
                )}
                <span>
                  {applyMutation.isPending
                    ? t("ddns.plan.applying")
                    : t("ddns.plan.confirmApply")}
                </span>
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
