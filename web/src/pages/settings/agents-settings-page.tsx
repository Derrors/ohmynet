import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  WifiOff,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import {
  agentApi,
  type AgentDTO,
  type AgentSnapshotMetadata,
  type FRPSPlanPreview,
} from "@/lib/agent-api";
import { useAuth } from "@/lib/auth";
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
import { shortenSPKI } from "./agents-helpers";
import { AgentsFRPSConfigPanel } from "./agents-frps-config-panel";
import { AgentsLiveStatusPanel } from "./agents-live-status-panel";
import {
  AgentPairDialog,
  AgentPreviewDiffDialog,
  AgentRotateTokenDialog,
  AgentUnpairDialog,
} from "./agents-dialogs";

export function AgentsSettingsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";

  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [pairOpen, setPairOpen] = React.useState(false);
  const [rotateTarget, setRotateTarget] = React.useState<AgentDTO | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<AgentDTO | null>(null);
  const [activePreview, setActivePreview] =
    React.useState<FRPSPlanPreview | null>(null);
  const [configResetSignal, setConfigResetSignal] = React.useState(0);

  const agentsQuery = useQuery({
    queryKey: ["agents"],
    queryFn: () => agentApi.list(),
    refetchInterval: 30_000,
  });

  const secretsQuery = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
  });

  const agents = React.useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data],
  );
  const frpSecrets = React.useMemo(
    () => (secretsQuery.data?.items ?? []).filter((s) => s.kind === "frp"),
    [secretsQuery.data],
  );

  React.useEffect(() => {
    if (agents.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !agents.some((a) => a.id === selectedId)) {
      setSelectedId(agents[0].id);
    }
  }, [agents, selectedId]);

  const selectedAgent = React.useMemo(
    () => agents.find((a) => a.id === selectedId) ?? null,
    [agents, selectedId],
  );

  const snapshotsQuery = useQuery({
    queryKey: ["agent-snapshots", selectedId],
    queryFn: () => agentApi.listSnapshots(selectedId!),
    enabled: Boolean(selectedId),
  });

  const invalidateAgents = () => {
    void queryClient.invalidateQueries({ queryKey: ["agents"] });
    if (selectedId) {
      void queryClient.invalidateQueries({
        queryKey: ["agent-snapshots", selectedId],
      });
    }
    void queryClient.invalidateQueries({ queryKey: ["tunnel", "servers"] });
  };

  const pollMutation = useMutation({
    mutationFn: (id: string) => agentApi.poll(id),
    onSuccess: () => {
      toast.success(t("agents.pollSuccess"));
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const ackCAMutation = useMutation({
    mutationFn: (id: string) =>
      agentApi.update(id, { ack_frps_ca_changed: true }),
    onSuccess: () => {
      toast.success(t("agents.caChangedAcked"));
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const rotateMutation = useMutation({
    mutationFn: (id: string) => agentApi.rotateToken(id),
    onSuccess: () => {
      toast.success(t("agents.rotateSuccess"));
      setRotateTarget(null);
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const previewMutation = useMutation({
    mutationFn: (id: string) => agentApi.previewFRPS(id),
    onSuccess: (preview) => {
      setActivePreview(preview);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const previewRevertMutation = useMutation({
    mutationFn: ({ id, snapId }: { id: string; snapId: string }) =>
      agentApi.previewRevert(id, snapId),
    onSuccess: (preview) => {
      setActivePreview(preview);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const applyMutation = useMutation({
    mutationFn: ({ id, planId }: { id: string; planId: string }) =>
      agentApi.applyFRPS(id, planId),
    onSuccess: () => {
      setConfigResetSignal((n) => n + 1);
      toast.success(
        activePreview?.mode === "revert"
          ? t("agents.revertApplied")
          : t("agents.applySuccess"),
      );
      setActivePreview(null);
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const renderStatusBadge = (ag: AgentDTO) => {
    switch (ag.status) {
      case "online":
        return (
          <Badge
            variant="outline"
            className="gap-1 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
          >
            <CheckCircle2 className="w-3 h-3" />
            {t("agents.status.online")}
          </Badge>
        );
      case "offline":
        return (
          <Badge
            variant="outline"
            className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30"
          >
            <WifiOff className="w-3 h-3" />
            {t("agents.status.offline")}
          </Badge>
        );
      case "fingerprint_mismatch":
        return (
          <Badge variant="destructive" className="gap-1">
            <ShieldAlert className="w-3 h-3" />
            {t("agents.status.fingerprint_mismatch")}
          </Badge>
        );
      case "auth_failed":
        return (
          <Badge variant="destructive" className="gap-1">
            <KeyRound className="w-3 h-3" />
            {t("agents.status.auth_failed")}
          </Badge>
        );
      default:
        return (
          <Badge variant="secondary">{t("agents.status.unknown")}</Badge>
        );
    }
  };

  const snapshots: AgentSnapshotMetadata[] = snapshotsQuery.data?.items ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Cloud className="w-5 h-5 text-primary" />
            {t("agents.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("agents.description")}
          </p>
        </div>
        {isAdmin && (
          <Button
            type="button"
            size="sm"
            onClick={() => setPairOpen(true)}
            className="gap-1.5 self-start sm:self-auto"
          >
            <Plus className="w-4 h-4" />
            {t("agents.pairButton")}
          </Button>
        )}
      </div>

      {/* Agent 卡片列表 */}
      {agentsQuery.isLoading ? (
        <div className="py-12 flex justify-center">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : agents.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center space-y-2">
            <p className="text-sm text-muted-foreground">{t("agents.empty")}</p>
            <p className="text-xs text-muted-foreground">
              {t("agents.emptyHint")}
            </p>
            {isAdmin && (
              <div className="pt-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => setPairOpen(true)}
                >
                  <Plus className="w-4 h-4 mr-1" />
                  {t("agents.pairButton")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {agents.map((ag) => {
            const active = ag.id === selectedId;
            return (
              <Card
                key={ag.id}
                className={`cursor-pointer transition-all ${
                  active
                    ? "ring-2 ring-primary/60 border-primary/40"
                    : "hover:border-border"
                }`}
                onClick={() => setSelectedId(ag.id)}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle className="text-base truncate">
                          {ag.name}
                        </CardTitle>
                        {renderStatusBadge(ag)}
                        {ag.allow_private_probe_targets && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                          >
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("agents.privateProbeWarningBadge")}
                          </Badge>
                        )}
                        {ag.in_container && !ag.self_addr_configured && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                          >
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("agents.missingSelfAddrBadge")}
                          </Badge>
                        )}
                      </div>
                      <CardDescription className="font-mono text-xs truncate">
                        {ag.url}
                      </CardDescription>
                    </div>
                    {isAdmin && (
                      <div
                        className="flex items-center gap-1 shrink-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => pollMutation.mutate(ag.id)}
                          disabled={pollMutation.isPending}
                          title={t("agents.pollNow")}
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setRotateTarget(ag)}
                          title={t("agents.rotateToken")}
                        >
                          <KeyRound className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => setDeleteTarget(ag)}
                          title={t("agents.unpair")}
                        >
                          <Trash2 className="w-3.5 h-3.5 text-destructive" />
                        </Button>
                      </div>
                    )}
                  </div>
                </CardHeader>
                <CardContent className="space-y-2 text-xs">
                  {ag.in_container && !ag.self_addr_configured && (
                    <div
                      role="alert"
                      className="flex items-start gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-900 dark:text-amber-200"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>{t("agents.missingSelfAddrNotice")}</span>
                    </div>
                  )}

                  {ag.frps_ca_changed_at && (
                    <div
                      role="alert"
                      className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-900 dark:text-amber-200"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        <span>{t("agents.caChangedNotice")}</span>
                      </div>
                      {isAdmin && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-6 px-2 text-[11px]"
                          onClick={() => ackCAMutation.mutate(ag.id)}
                          disabled={ackCAMutation.isPending}
                        >
                          {t("agents.acknowledge")}
                        </Button>
                      )}
                    </div>
                  )}

                  {ag.last_error && (
                    <div className="rounded-md bg-destructive/10 px-2.5 py-1.5 text-destructive font-mono break-all">
                      {ag.last_error}
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-muted-foreground">
                    <div>
                      <span>{t("agents.fingerprint")}: </span>
                      <span className="font-mono text-foreground">
                        {shortenSPKI(ag.spki_sha256)}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.version")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.version || "-"}
                        {ag.frp_version ? ` (frp ${ag.frp_version})` : ""}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.lastSeen")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.last_seen
                          ? formatTimestamp(ag.last_seen, locale)
                          : "-"}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.frpsStatusShort")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.last_frps_status?.running
                          ? `${t("agents.running")} :${ag.last_frps_status.bind_port}`
                          : t("agents.notRunning")}
                      </span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* 选中 Agent 详情区 */}
      {selectedAgent && (
        <div className="space-y-4">
          <AgentsFRPSConfigPanel
            agent={selectedAgent}
            frpSecrets={frpSecrets}
            isAdmin={isAdmin}
            locale={locale}
            resetSignal={configResetSignal}
            isPreviewPending={previewMutation.isPending}
            onPreview={(id) => previewMutation.mutate(id)}
            onChanged={invalidateAgents}
          />
          <AgentsLiveStatusPanel
            agent={selectedAgent}
            snapshots={snapshots}
            isAdmin={isAdmin}
            locale={locale}
            isPreviewRevertPending={previewRevertMutation.isPending}
            onPreviewRevert={(id, snapId) =>
              previewRevertMutation.mutate({ id, snapId })
            }
          />
        </div>
      )}

      <AgentPairDialog
        open={pairOpen}
        onOpenChange={setPairOpen}
        onPaired={(created) => {
          setSelectedId(created.id);
          invalidateAgents();
        }}
      />

      <AgentPreviewDiffDialog
        preview={activePreview}
        isApplying={applyMutation.isPending}
        onClose={() => setActivePreview(null)}
        onApply={(preview) =>
          applyMutation.mutate({
            id: preview.agent_id,
            planId: preview.plan_id,
          })
        }
      />

      <AgentRotateTokenDialog
        target={rotateTarget}
        isPending={rotateMutation.isPending}
        onClose={() => setRotateTarget(null)}
        onConfirm={(id) => rotateMutation.mutate(id)}
      />

      <AgentUnpairDialog
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onUnpaired={invalidateAgents}
      />
    </div>
  );
}

export default AgentsSettingsPage;
