import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Cloud, Globe, Network } from "lucide-react";
import {
  ddnsApi,
  type DNSProviderDTO,
  type DNSRecordDTO,
  type IPSourceDTO,
  type ManualAction,
  type PlanPreview,
  type RecordDraft,
} from "@/lib/api/ddns-api";
import { APIError } from "@/lib/http-client";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { secretsQueryOptions } from "@/lib/queries/secrets-queries";
import { cn } from "@/lib/utils";
import type { DDNSTab } from "./ddns-helpers";
import {
  DDNSDeleteProviderDialog,
  DDNSProviderDialog,
} from "./ddns-provider-dialog";
import {
  DDNSDeleteIPSourceDialog,
  DDNSIPSourceDialog,
} from "./ddns-ip-source-dialog";
import {
  DDNSDeleteRecordDialog,
  DDNSPlanPreviewDialog,
  DDNSRecordFormDialog,
} from "./ddns-record-dialogs";
import {
  DDNSProvidersTab,
  DDNSRecordsTab,
  DDNSSourcesTab,
} from "./ddns-tables";

export function DDNSPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const [tab, setTab] = useState<DDNSTab>("records");

  const metaQuery = useQuery({
    queryKey: ["ddns", "meta"],
    queryFn: () => ddnsApi.meta(),
  });
  const providersQuery = useQuery({
    queryKey: ["ddns", "providers"],
    queryFn: () => ddnsApi.listProviders(),
  });
  const sourcesQuery = useQuery({
    queryKey: ["ddns", "ip-sources"],
    queryFn: () => ddnsApi.listIPSources(),
  });
  const recordsQuery = useQuery({
    queryKey: ["ddns", "records"],
    queryFn: () => ddnsApi.listRecords(),
  });
  const secretsQuery = useQuery(secretsQueryOptions({ enabled: isAdmin }));

  const providers = providersQuery.data?.items ?? [];
  const sources = sourcesQuery.data?.items ?? [];
  const records = recordsQuery.data?.items ?? [];
  const secrets = secretsQuery.data?.items ?? [];
  const providerTypes = metaQuery.data?.provider_types ?? [
    "cloudflare",
    "aliyun",
  ];

  // Dialog open/target states
  const [provDialogOpen, setProvDialogOpen] = useState(false);
  const [editingProv, setEditingProv] = useState<DNSProviderDTO | null>(null);
  const [deletingProv, setDeletingProv] = useState<DNSProviderDTO | null>(null);
  const [validatingProvID, setValidatingProvID] = useState<string | null>(null);

  const [srcDialogOpen, setSrcDialogOpen] = useState(false);
  const [editingSrc, setEditingSrc] = useState<IPSourceDTO | null>(null);
  const [deletingSrc, setDeletingSrc] = useState<IPSourceDTO | null>(null);

  const [recDialogOpen, setRecDialogOpen] = useState(false);
  const [editingRec, setEditingRec] = useState<DNSRecordDTO | null>(null);
  const [deletingRec, setDeletingRec] = useState<DNSRecordDTO | null>(null);

  // Plan preview & apply state
  const [pendingPreview, setPendingPreview] = useState<PlanPreview | null>(
    null,
  );
  const [lastPreviewTrigger, setLastPreviewTrigger] = useState<
    (() => Promise<PlanPreview>) | null
  >(null);
  const [planDrifted, setPlanDrifted] = useState(false);
  const [manualActions, setManualActions] = useState<ManualAction[]>([]);
  const [syncingRecID, setSyncingRecID] = useState<string | null>(null);

  const handleValidateProv = async (id: string) => {
    setValidatingProvID(id);
    try {
      const res = await ddnsApi.validateProvider(id);
      if (res.valid) {
        toast.success(t("ddns.providers.validateOK"));
      } else {
        toast.error(
          t("ddns.providers.validateFail", { error: res.error ?? "unknown" }),
        );
      }
    } catch (err) {
      toast.error(formatApiError(t, err, { domain: "ddns" }));
    } finally {
      setValidatingProvID(null);
    }
  };

  const previewMutation = useMutation({
    mutationFn: (fn: () => Promise<PlanPreview>) => fn(),
    onSuccess: (preview) => {
      setPlanDrifted(false);
      setManualActions([]);
      setRecDialogOpen(false);
      setDeletingRec(null);
      setPendingPreview(preview);
    },
    onError: (err) => toast.error(formatApiError(t, err, { domain: "ddns" })),
  });

  const handlePreviewDraft = (
    draft: RecordDraft,
    editing: DNSRecordDTO | null,
  ) => {
    const fn = editing
      ? () => ddnsApi.planRecord(editing.id, { action: "update", draft })
      : () => ddnsApi.planCreateRecord(draft);
    setLastPreviewTrigger(() => fn);
    previewMutation.mutate(fn);
  };

  const handlePreviewDelete = (record: DNSRecordDTO, deleteRemote: boolean) => {
    const fn = () =>
      ddnsApi.planRecord(record.id, {
        action: "delete",
        delete_remote: deleteRemote,
      });
    setLastPreviewTrigger(() => fn);
    previewMutation.mutate(fn);
  };

  const applyMutation = useMutation({
    mutationFn: (planId: string) => ddnsApi.applyPlan(planId),
    onSuccess: (res) => {
      if (res.action === "delete") {
        toast.success(t("ddns.plan.appliedDelete"));
      } else if (res.action === "update") {
        toast.success(t("ddns.plan.appliedUpdate"));
      } else {
        toast.success(t("ddns.plan.appliedCreate"));
      }
      if (res.warnings && res.warnings.length > 0) {
        toast.warning(
          `${t("ddns.records.nsWarnPrefix")}${res.warnings.join("; ")}`,
        );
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
      toast.error(formatApiError(t, err, { domain: "ddns" }));
    },
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      ddnsApi.patchRecordEnabled(id, enabled),
    onSuccess: () => {
      toast.success(t("ddns.records.toggledToast"));
      void queryClient.invalidateQueries({ queryKey: ["ddns", "records"] });
    },
    onError: (err) => toast.error(formatApiError(t, err, { domain: "ddns" })),
  });

  const handleSyncRecord = async (id: string) => {
    setSyncingRecID(id);
    try {
      const res = await ddnsApi.syncRecord(id);
      if (res.changed) {
        toast.success(
          t("ddns.records.syncChanged", { ip: res.record.last_ip }),
        );
      } else {
        toast.info(t("ddns.records.syncUnchanged"));
      }
      if (res.warnings && res.warnings.length > 0) {
        toast.warning(
          `${t("ddns.records.nsWarnPrefix")}${res.warnings.join("; ")}`,
        );
      }
      void queryClient.invalidateQueries({ queryKey: ["ddns", "records"] });
    } catch (err) {
      toast.error(formatApiError(t, err, { domain: "ddns" }));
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

      {tab === "records" && (
        <DDNSRecordsTab
          records={records}
          isPending={recordsQuery.isPending}
          isAdmin={isAdmin}
          hasProvidersAndSources={providers.length > 0 && sources.length > 0}
          locale={locale}
          syncingRecID={syncingRecID}
          onCreate={() => {
            setEditingRec(null);
            setRecDialogOpen(true);
          }}
          onEdit={(r) => {
            setEditingRec(r);
            setRecDialogOpen(true);
          }}
          onDelete={(r) => setDeletingRec(r)}
          onToggle={(id, enabled) => toggleMutation.mutate({ id, enabled })}
          onSync={(id) => void handleSyncRecord(id)}
        />
      )}

      {tab === "sources" && (
        <DDNSSourcesTab
          sources={sources}
          isPending={sourcesQuery.isPending}
          isAdmin={isAdmin}
          onCreate={() => {
            setEditingSrc(null);
            setSrcDialogOpen(true);
          }}
          onEdit={(s) => {
            setEditingSrc(s);
            setSrcDialogOpen(true);
          }}
          onDelete={(s) => setDeletingSrc(s)}
        />
      )}

      {tab === "providers" && (
        <DDNSProvidersTab
          providers={providers}
          isPending={providersQuery.isPending}
          isAdmin={isAdmin}
          validatingProvID={validatingProvID}
          onCreate={() => {
            setEditingProv(null);
            setProvDialogOpen(true);
          }}
          onEdit={(p) => {
            setEditingProv(p);
            setProvDialogOpen(true);
          }}
          onDelete={(p) => setDeletingProv(p)}
          onValidate={(id) => void handleValidateProv(id)}
        />
      )}

      <DDNSProviderDialog
        open={provDialogOpen}
        onOpenChange={setProvDialogOpen}
        editing={editingProv}
        providerTypes={providerTypes}
        secrets={secrets}
      />

      <DDNSDeleteProviderDialog
        provider={deletingProv}
        onClose={() => setDeletingProv(null)}
      />

      <DDNSIPSourceDialog
        open={srcDialogOpen}
        onOpenChange={setSrcDialogOpen}
        editing={editingSrc}
      />

      <DDNSDeleteIPSourceDialog
        source={deletingSrc}
        onClose={() => setDeletingSrc(null)}
      />

      <DDNSRecordFormDialog
        open={recDialogOpen}
        onOpenChange={setRecDialogOpen}
        editing={editingRec}
        providers={providers}
        sources={sources}
        previewPending={previewMutation.isPending}
        onPreviewDraft={handlePreviewDraft}
      />

      <DDNSDeleteRecordDialog
        record={deletingRec}
        onClose={() => setDeletingRec(null)}
        previewPending={previewMutation.isPending}
        onPreviewDelete={handlePreviewDelete}
      />

      <DDNSPlanPreviewDialog
        preview={pendingPreview}
        planDrifted={planDrifted}
        manualActions={manualActions}
        canRepreview={Boolean(lastPreviewTrigger)}
        previewPending={previewMutation.isPending}
        applyPending={applyMutation.isPending}
        locale={locale}
        onClose={() => {
          setPendingPreview(null);
          setPlanDrifted(false);
          setManualActions([]);
        }}
        onRepreview={() => {
          if (lastPreviewTrigger) previewMutation.mutate(lastPreviewTrigger);
        }}
        onApply={(planId) => applyMutation.mutate(planId)}
      />
    </div>
  );
}
