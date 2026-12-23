import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  KeyRound,
  Layers,
  Loader2,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Server,
  Trash2,
  WifiOff,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { secretsQueryOptions } from "@/lib/queries/secrets-queries";
import { trafficApi } from "@/lib/api/traffic-api";
import {
  MIHOMO_INSTANCES_QUERY_KEY,
  mihomoInstancesQueryOptions,
} from "@/lib/queries/mihomo-queries";
import { tunnelApi, type ManagedStatusInstance } from "@/lib/api/tunnel-api";
import { formatTimestamp } from "@/lib/utils";
import type {
  InstanceStatusView,
  MihomoInstanceDTO,
  MihomoInstanceInput,
  MihomoTestResult,
} from "@/lib/api/traffic-types";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
import { MihomoManagedPanel } from "./mihomo-managed-panel";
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

const SECRET_KEEP = "__keep__";
const SECRET_CLEAR = "__clear__";

function MihomoSettingsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const isAdmin = user?.role === "admin";

  const instancesQuery = useQuery(
    mihomoInstancesQueryOptions({ enabled: isAdmin }),
  );

  const statusQuery = useQuery({
    queryKey: ["traffic", "status"],
    queryFn: () => trafficApi.getTrafficStatus(),
    enabled: isAdmin,
    refetchInterval: 10_000,
  });

  const secretsQuery = useQuery(secretsQueryOptions({ enabled: isAdmin }));

  const managedStatusQuery = useQuery({
    queryKey: ["mihomo", "managed", "status"],
    queryFn: () => tunnelApi.getManagedStatus(),
    enabled: isAdmin,
    refetchInterval: 15_000,
  });

  const managedStatusById = React.useMemo(() => {
    const map = new Map<string, ManagedStatusInstance>();
    for (const item of managedStatusQuery.data?.instances ?? []) {
      map.set(item.instance_id, item);
    }
    return map;
  }, [managedStatusQuery.data?.instances]);

  const mihomoSecrets = React.useMemo(
    () =>
      (secretsQuery.data?.items ?? []).filter(
        (s) => s.kind.toLowerCase() === "mihomo",
      ),
    [secretsQuery.data?.items],
  );

  const statusById = React.useMemo(() => {
    const map = new Map<string, InstanceStatusView>();
    for (const st of statusQuery.data?.instances ?? []) {
      map.set(st.instance_id, st);
    }
    return map;
  }, [statusQuery.data?.instances]);

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MihomoInstanceDTO | null>(null);
  const [name, setName] = React.useState("");
  const [controllerUrl, setControllerUrl] = React.useState("");
  const [secretChoice, setSecretChoice] = React.useState<string>(SECRET_CLEAR);
  const [configPath, setConfigPath] = React.useState("");
  const [reloadPath, setReloadPath] = React.useState("");
  const [manageConfig, setManageConfig] = React.useState(false);
  const [autoApplyOwned, setAutoApplyOwned] = React.useState(false);
  const [enabled, setEnabled] = React.useState(true);
  const [collectTraffic, setCollectTraffic] = React.useState(true);
  const [sampleIntervalMs, setSampleIntervalMs] = React.useState<1000 | 500>(
    1000,
  );
  const [formError, setFormError] = React.useState("");
  const [expandedManagedId, setExpandedManagedId] = React.useState<
    string | null
  >(null);

  // 逐实例测试状态与结果
  const [testingId, setTestingId] = React.useState<string | null>(null);
  const [testResults, setTestResults] = React.useState<
    Record<string, MihomoTestResult>
  >({});

  // 删除二次确认状态（先选是否同时删流量，再二次确认）
  const [deleting, setDeleting] = React.useState<MihomoInstanceDTO | null>(null);
  const [deleteTraffic, setDeleteTraffic] = React.useState(false);
  const [deleteStep, setDeleteStep] = React.useState<1 | 2>(1);

  const openCreate = () => {
    setEditing(null);
    setName("");
    setControllerUrl("");
    setSecretChoice(SECRET_CLEAR);
    setConfigPath("");
    setReloadPath("");
    setManageConfig(false);
    setAutoApplyOwned(false);
    setEnabled(true);
    setCollectTraffic(true);
    setSampleIntervalMs(1000);
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (inst: MihomoInstanceDTO) => {
    setEditing(inst);
    setName(inst.name);
    setControllerUrl(inst.controller_url);
    // 绝不回显明文；默认保持当前密钥不变
    setSecretChoice(SECRET_KEEP);
    setConfigPath(inst.config_path || "");
    setReloadPath(inst.reload_path || "");
    setManageConfig(Boolean(inst.manage_config));
    setAutoApplyOwned(Boolean(inst.auto_apply_owned));
    setEnabled(inst.enabled);
    setCollectTraffic(inst.collect_traffic);
    setSampleIntervalMs(inst.sample_interval_ms === 500 ? 500 : 1000);
    setFormError("");
    setDialogOpen(true);
  };

  const openDelete = (inst: MihomoInstanceDTO) => {
    setDeleting(inst);
    setDeleteTraffic(false);
    setDeleteStep(1);
  };

  const createMutation = useMutation({
    mutationFn: (body: MihomoInstanceInput) =>
      trafficApi.createMihomoInstance(body),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MIHOMO_INSTANCES_QUERY_KEY,
      });
      void queryClient.invalidateQueries({ queryKey: ["traffic", "status"] });
      toast.success(t("settings.mihomo.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: MihomoInstanceInput }) =>
      trafficApi.updateMihomoInstance(id, body),
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({
        queryKey: MIHOMO_INSTANCES_QUERY_KEY,
      });
      void queryClient.invalidateQueries({ queryKey: ["traffic", "status"] });
      void queryClient.invalidateQueries({
        queryKey: ["proxy", "status", variables.id],
      });
      void queryClient.invalidateQueries({
        queryKey: ["proxy", "imports", variables.id],
      });
      toast.success(t("settings.mihomo.updatedToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: ({ id, withTraffic }: { id: string; withTraffic: boolean }) =>
      trafficApi.deleteMihomoInstance(id, withTraffic),
    onSuccess: (_data, variables) => {
      void queryClient.invalidateQueries({
        queryKey: MIHOMO_INSTANCES_QUERY_KEY,
      });
      void queryClient.invalidateQueries({ queryKey: ["traffic", "status"] });
      void queryClient.invalidateQueries({
        queryKey: ["proxy", "status", variables.id],
      });
      void queryClient.invalidateQueries({
        queryKey: ["proxy", "imports", variables.id],
      });
      toast.success(t("settings.mihomo.deletedToast"));
      setDeleting(null);
      setDeleteStep(1);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const handleTest = async (inst: MihomoInstanceDTO) => {
    setTestingId(inst.id);
    try {
      const res = await trafficApi.testMihomoInstance(inst.id);
      setTestResults((prev) => ({ ...prev, [inst.id]: res }));
      if (res.ok) {
        toast.success(
          t("settings.mihomo.testOk", {
            latency: res.latency_ms,
            version: res.version?.version || t("settings.mihomo.unknownVersion"),
          }),
        );
      } else {
        toast.error(
          t("settings.mihomo.testFail", {
            error: res.error || t("settings.mihomo.unknownError"),
          }),
        );
      }
    } catch (err) {
      const msg = formatApiError(t, err);
      setTestResults((prev) => ({
        ...prev,
        [inst.id]: { ok: false, latency_ms: 0, error: msg },
      }));
      toast.error(t("settings.mihomo.testFail", { error: msg }));
    } finally {
      setTestingId(null);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    const trimmedUrl = controllerUrl.trim();
    if (!trimmedName || !trimmedUrl) {
      setFormError(t("settings.mihomo.requiredFields"));
      return;
    }
    if (trimmedUrl.includes("?") || trimmedUrl.includes("#")) {
      setFormError(t("settings.mihomo.controllerUrlNoQueryOrFragment"));
      return;
    }

    const payload: MihomoInstanceInput = {
      name: trimmedName,
      controller_url: trimmedUrl,
      config_path: configPath.trim(),
      reload_path: reloadPath.trim(),
      manage_config: manageConfig,
      auto_apply_owned: manageConfig ? autoApplyOwned : false,
      enabled,
      collect_traffic: collectTraffic,
      sample_interval_ms: sampleIntervalMs,
    };

    if (editing) {
      if (secretChoice === SECRET_CLEAR) {
        payload.secret = "";
      } else if (secretChoice !== SECRET_KEEP) {
        payload.secret = secretChoice;
      }
      updateMutation.mutate({ id: editing.id, body: payload });
    } else {
      payload.secret = secretChoice === SECRET_CLEAR ? "" : secretChoice;
      createMutation.mutate(payload);
    }
  };

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const instances = instancesQuery.data?.items ?? [];
  const isSaving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Server className="w-5 h-5 text-primary" />
            {t("settings.mihomo.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("settings.mihomo.description")}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void instancesQuery.refetch();
              void statusQuery.refetch();
            }}
            disabled={statusQuery.isFetching}
            className="gap-1.5"
          >
            <RefreshCw
              className={`w-4 h-4 ${statusQuery.isFetching ? "animate-spin" : ""}`}
            />
            {t("settings.mihomo.refreshStatus")}
          </Button>
          <Button size="sm" onClick={openCreate} className="gap-1.5">
            <Plus className="w-4 h-4" />
            {t("settings.mihomo.create")}
          </Button>
        </div>
      </div>

      {instancesQuery.isLoading ? (
        <Card>
          <CardContent className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span className="text-sm">{t("app.loading")}</span>
          </CardContent>
        </Card>
      ) : instances.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center space-y-2">
            <Server className="w-10 h-10 mx-auto text-muted-foreground/40" />
            <p className="text-sm font-medium">{t("settings.mihomo.empty")}</p>
            <p className="text-xs text-muted-foreground max-w-md mx-auto">
              {t("settings.mihomo.emptyHint")}
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {instances.map((inst) => {
            const st = statusById.get(inst.id);
            const testRes = testResults[inst.id];
            const isTesting = testingId === inst.id;
            return (
              <Card key={inst.id}>
                <CardHeader className="pb-3">
                  <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle className="text-base">{inst.name}</CardTitle>
                        {!inst.enabled ? (
                          <Badge variant="secondary">
                            {t("settings.mihomo.disabled")}
                          </Badge>
                        ) : st?.connected ? (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/20">
                            <CheckCircle2 className="w-3 h-3 mr-1" />
                            {t("settings.mihomo.connected")}
                          </Badge>
                        ) : (
                          <Badge variant="destructive" className="gap-1">
                            <WifiOff className="w-3 h-3" />
                            {t("settings.mihomo.disconnected")}
                          </Badge>
                        )}
                        {inst.enabled && inst.collect_traffic && (
                          <Badge variant="outline" className="gap-1 text-xs">
                            <Activity className="w-3 h-3 text-primary" />
                            {t("settings.mihomo.collecting")}
                          </Badge>
                        )}
                        {inst.enabled && inst.collect_traffic && (
                          <Badge variant="outline" className="text-xs font-mono">
                            {t("settings.mihomo.sampleIntervalBadge", {
                              ms: inst.sample_interval_ms === 500 ? 500 : 1000,
                            })}
                          </Badge>
                        )}
                        {inst.manage_config && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-xs border-amber-500/40 text-amber-700 dark:text-amber-300"
                          >
                            <Layers className="w-3 h-3" />
                            {t("settings.mihomo.manageConfigBadge")}
                          </Badge>
                        )}
                        {inst.manage_config && inst.auto_apply_owned && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-xs border-sky-500/40 text-sky-700 dark:text-sky-300"
                          >
                            {t("settings.mihomo.autoApplyOwnedBadge")}
                          </Badge>
                        )}
                        {managedStatusById.get(inst.id)?.has_pending_changes && (
                          <Badge className="gap-1 text-xs bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 hover:bg-amber-500/20">
                            <AlertTriangle className="w-3 h-3" />
                            {t("settings.mihomo.pendingChangesBadge", {
                              count:
                                managedStatusById.get(inst.id)
                                  ?.pending_change_count ?? 1,
                            })}
                          </Badge>
                        )}
                        {inst.controller_url_needs_resave && (
                          <Badge variant="destructive" className="gap-1 text-xs">
                            <AlertTriangle className="w-3 h-3" />
                            {t("settings.mihomo.controllerUrlNeedsResaveBadge")}
                          </Badge>
                        )}
                      </div>
                      <CardDescription className="font-mono text-xs break-all">
                        {inst.controller_url}
                      </CardDescription>
                      {inst.controller_url_needs_resave && (
                        <div
                          role="alert"
                          className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/50 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                        >
                          <span className="flex items-center gap-1.5">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            {t("settings.mihomo.controllerUrlNeedsResaveBanner")}
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-xs border-destructive/40 text-destructive hover:bg-destructive/10"
                            onClick={() => openEdit(inst)}
                          >
                            {t("settings.mihomo.resaveNow")}
                          </Button>
                        </div>
                      )}
                      <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground pt-1">
                        <span className="inline-flex items-center gap-1">
                          <KeyRound className="w-3.5 h-3.5" />
                          {inst.secret
                            ? t("settings.mihomo.secretConfigured", {
                                name: inst.secret_name || inst.secret,
                              })
                            : t("settings.mihomo.secretUnset")}
                        </span>
                        {inst.config_path && (
                          <span className="font-mono">
                            {inst.config_path}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() =>
                          setExpandedManagedId((cur) =>
                            cur === inst.id ? null : inst.id,
                          )
                        }
                        className="gap-1.5"
                      >
                        <Layers className="w-3.5 h-3.5" />
                        {t("settings.mihomo.managed.toggleButton")}
                        {expandedManagedId === inst.id ? (
                          <ChevronUp className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronDown className="w-3.5 h-3.5" />
                        )}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => void handleTest(inst)}
                        disabled={isTesting}
                        className="gap-1.5"
                      >
                        {isTesting ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <PlugZap className="w-3.5 h-3.5" />
                        )}
                        {isTesting
                          ? t("settings.mihomo.testing")
                          : t("settings.mihomo.test")}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => openEdit(inst)}
                        className="gap-1"
                      >
                        <Pencil className="w-3.5 h-3.5" />
                        {t("settings.mihomo.edit")}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        onClick={() => openDelete(inst)}
                        aria-label={t("settings.mihomo.deleteTitle")}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3 pt-0">
                  {/* Hub Runtime Status */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 rounded-xl bg-muted/40 border border-border/50 p-3 text-xs">
                    <div>
                      <div className="text-muted-foreground">
                        {t("settings.mihomo.hubStatus")}
                      </div>
                      <div className="font-medium mt-0.5">
                        {st?.connected
                          ? t("settings.mihomo.connected")
                          : t("settings.mihomo.disconnected")}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("settings.mihomo.lastMessage")}
                      </div>
                      <div className="font-mono mt-0.5">
                        {st?.last_message_at
                          ? formatTimestamp(st.last_message_at, locale)
                          : "—"}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("settings.mihomo.reconnects")}
                      </div>
                      <div className="font-mono font-medium mt-0.5">
                        {st?.reconnect_count ?? 0}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground">
                        {t("settings.mihomo.droppedFrames")}
                      </div>
                      <div className="font-mono font-medium mt-0.5">
                        {st?.dropped_snapshots ?? 0}
                      </div>
                    </div>
                  </div>

                  {/* Sanitized Hub Error */}
                  {st?.last_error && (
                    <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <span className="font-medium">
                          {t("settings.mihomo.lastError")}:{" "}
                        </span>
                        <span className="break-words">{st.last_error}</span>
                      </div>
                    </div>
                  )}

                  {/* Latest Test Result */}
                  {testRes && (
                    <div
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        testRes.ok
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-destructive/40 bg-destructive/10 text-destructive"
                      }`}
                    >
                      {testRes.ok
                        ? t("settings.mihomo.testOk", {
                            latency: testRes.latency_ms,
                            version:
                              testRes.version?.version ||
                              t("settings.mihomo.unknownVersion"),
                          })
                        : t("settings.mihomo.testFail", {
                            error:
                              testRes.error || t("settings.mihomo.unknownError"),
                          })}
                    </div>
                  )}

                  {expandedManagedId === inst.id && (
                    <MihomoManagedPanel instance={inst} />
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Create / Edit Instance Dialog */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl">
          <form onSubmit={handleSubmit} className="flex min-h-0 flex-1 flex-col">
            <DialogHeader className="shrink-0 border-b px-6 pb-4 pt-6 pr-12">
              <DialogTitle>
                {editing
                  ? t("settings.mihomo.edit")
                  : t("settings.mihomo.create")}
              </DialogTitle>
              <DialogDescription>
                {t("settings.mihomo.description")}
              </DialogDescription>
            </DialogHeader>

            <div className="mihomo-form-scroll min-h-0 flex-1 space-y-6 overflow-y-auto overscroll-contain px-6 py-5">
              {formError && (
                <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive">
                  {formError}
                </div>
              )}

              <section className="space-y-3">
                <h4 className="border-b border-border/70 pb-1.5 text-[11px] font-bold uppercase tracking-[0.16em] text-muted-foreground">
                  {t("settings.mihomo.groupConnection")}
                </h4>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="mihomo-name">{t("settings.mihomo.name")}</Label>
                    <Input
                      id="mihomo-name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={t("settings.mihomo.namePlaceholder")}
                      required
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label>{t("settings.mihomo.secret")}</Label>
                    <Select value={secretChoice} onValueChange={setSecretChoice}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {editing && (
                          <SelectItem value={SECRET_KEEP}>
                            {t("settings.mihomo.secretKeep")}
                          </SelectItem>
                        )}
                        <SelectItem value={SECRET_CLEAR}>
                          {editing
                            ? t("settings.mihomo.secretClear")
                            : t("settings.mihomo.secretNone")}
                        </SelectItem>
                        {mihomoSecrets.map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name} ({s.kind})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-[11px] text-muted-foreground">
                      {t("settings.mihomo.secretHint")}
                    </p>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="mihomo-url">
                    {t("settings.mihomo.controllerUrl")}
                  </Label>
                  <Input
                    id="mihomo-url"
                    value={controllerUrl}
                    onChange={(e) => setControllerUrl(e.target.value)}
                    placeholder={t("settings.mihomo.controllerUrlPlaceholder")}
                    className="font-mono text-sm"
                    required
                  />
                  <p className="text-[11px] text-muted-foreground">
                    {t("settings.mihomo.controllerUrlHint")}
                  </p>
                </div>
              </section>

              <section className="space-y-3">
                <h4 className="border-b border-border/70 pb-1.5 text-[11px] font-bold uppercase tracking-[0.16em] text-muted-foreground">
                  {t("settings.mihomo.groupFiles")}
                </h4>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="mihomo-config-path">
                      {t("settings.mihomo.configPath")}
                    </Label>
                    <Input
                      id="mihomo-config-path"
                      value={configPath}
                      onChange={(e) => setConfigPath(e.target.value)}
                      placeholder={t("settings.mihomo.configPathPlaceholder")}
                      className="font-mono text-sm"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="mihomo-reload-path">
                      {t("settings.mihomo.reloadPath")}
                    </Label>
                    <Input
                      id="mihomo-reload-path"
                      value={reloadPath}
                      onChange={(e) => setReloadPath(e.target.value)}
                      placeholder={t("settings.mihomo.reloadPathPlaceholder")}
                      className="font-mono text-sm"
                    />
                    <p className="text-[11px] text-muted-foreground">
                      {t("settings.mihomo.reloadPathHint")}
                    </p>
                  </div>
                </div>
              </section>

              <section className="space-y-3">
                <h4 className="border-b border-border/70 pb-1.5 text-[11px] font-bold uppercase tracking-[0.16em] text-muted-foreground">
                  {t("settings.mihomo.groupManaged")}
                </h4>
                <div className="space-y-1.5 rounded-lg border border-amber-500/40 bg-amber-500/5 px-3 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label
                      htmlFor="mihomo-manage-config"
                      className="cursor-pointer font-medium"
                    >
                      {t("settings.mihomo.manageConfig")}
                    </Label>
                    <Switch
                      id="mihomo-manage-config"
                      checked={manageConfig}
                      onCheckedChange={(checked) => {
                        setManageConfig(checked);
                        if (!checked) setAutoApplyOwned(false);
                      }}
                    />
                  </div>
                  <p className="text-[11px] leading-relaxed text-amber-800 dark:text-amber-300">
                    {t("settings.mihomo.manageConfigRisk")}
                  </p>
                </div>

                <div className="space-y-1.5 rounded-lg border border-border/60 px-3 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label
                      htmlFor="mihomo-auto-apply-owned"
                      className="cursor-pointer font-medium"
                    >
                      {t("settings.mihomo.autoApplyOwned")}
                    </Label>
                    <Switch
                      id="mihomo-auto-apply-owned"
                      checked={manageConfig && autoApplyOwned}
                      disabled={!manageConfig}
                      onCheckedChange={setAutoApplyOwned}
                    />
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {t("settings.mihomo.autoApplyOwnedHint")}
                  </p>
                </div>
              </section>

              <section className="space-y-3">
                <h4 className="border-b border-border/70 pb-1.5 text-[11px] font-bold uppercase tracking-[0.16em] text-muted-foreground">
                  {t("settings.mihomo.groupRuntime")}
                </h4>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 px-3 py-2.5">
                    <Label htmlFor="mihomo-enabled" className="cursor-pointer">
                      {t("settings.mihomo.enabled")}
                    </Label>
                    <Switch
                      id="mihomo-enabled"
                      checked={enabled}
                      onCheckedChange={setEnabled}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-lg border border-border/60 px-3 py-2.5">
                    <Label
                      htmlFor="mihomo-collect-traffic"
                      className="cursor-pointer"
                    >
                      {t("settings.mihomo.collectTraffic")}
                    </Label>
                    <Switch
                      id="mihomo-collect-traffic"
                      checked={collectTraffic}
                      onCheckedChange={setCollectTraffic}
                    />
                  </div>
                </div>

                <div className="space-y-1.5 rounded-lg border border-border/60 px-3 py-2.5">
                  <Label htmlFor="mihomo-sample-interval">
                    {t("settings.mihomo.sampleInterval")}
                  </Label>
                  <Select
                    value={String(sampleIntervalMs)}
                    onValueChange={(v) =>
                      setSampleIntervalMs(v === "500" ? 500 : 1000)
                    }
                  >
                    <SelectTrigger id="mihomo-sample-interval">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1000">
                        {t("settings.mihomo.sampleInterval1000")}
                      </SelectItem>
                      <SelectItem value="500">
                        {t("settings.mihomo.sampleInterval500")}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                  <ul className="list-disc space-y-0.5 pl-4 text-[11px] leading-relaxed text-muted-foreground">
                    <li>{t("settings.mihomo.sampleIntervalHintReduceMiss")}</li>
                    <li>{t("settings.mihomo.sampleIntervalHintInternalConn")}</li>
                    <li>{t("settings.mihomo.sampleIntervalHintCompare")}</li>
                  </ul>
                </div>
              </section>
            </div>

            <DialogFooter className="shrink-0 border-t bg-background px-6 py-4">
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={isSaving}
              >
                {t("settings.mihomo.cancel")}
              </Button>
              <Button type="submit" disabled={isSaving}>
                {isSaving
                  ? t("settings.mihomo.saving")
                  : t("settings.mihomo.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Two-step Delete Confirmation with delete_traffic option */}
      <AlertDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
            setDeleteStep(1);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("settings.mihomo.deleteTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteStep === 1
                ? t("settings.mihomo.deleteDesc", {
                    name: deleting?.name ?? "",
                  })
                : t("settings.mihomo.deleteConfirmPrompt", {
                    name: deleting?.name ?? "",
                  })}
            </AlertDialogDescription>
          </AlertDialogHeader>

          {deleteStep === 1 ? (
            <label className="flex items-start gap-2.5 rounded-lg border border-border/60 bg-muted/40 p-3 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={deleteTraffic}
                onChange={(e) => setDeleteTraffic(e.target.checked)}
                className="mt-1 h-4 w-4 accent-destructive"
              />
              <span>{t("settings.mihomo.deleteTrafficLabel")}</span>
            </label>
          ) : (
            <div
              className={`rounded-lg border p-3 text-xs ${
                deleteTraffic
                  ? "border-destructive/50 bg-destructive/10 text-destructive"
                  : "border-border/60 bg-muted/40 text-muted-foreground"
              }`}
            >
              {deleteTraffic
                ? t("settings.mihomo.deleteConfirmWithData")
                : t("settings.mihomo.deleteConfirmKeepData")}
            </div>
          )}

          <AlertDialogFooter>
            <AlertDialogCancel>{t("settings.mihomo.cancel")}</AlertDialogCancel>
            {deleteStep === 1 ? (
              <Button
                variant="destructive"
                onClick={() => setDeleteStep(2)}
              >
                {deleteTraffic
                  ? t("settings.mihomo.deleteConfirmWithData")
                  : t("settings.mihomo.deleteConfirmKeepData")}
              </Button>
            ) : (
              <AlertDialogAction
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                onClick={() => {
                  if (deleting) {
                    deleteMutation.mutate({
                      id: deleting.id,
                      withTraffic: deleteTraffic,
                    });
                  }
                }}
              >
                {deleteTraffic
                  ? t("settings.mihomo.deleteConfirmWithData")
                  : t("settings.mihomo.deleteConfirmKeepData")}
              </AlertDialogAction>
            )}
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default MihomoSettingsPage;
