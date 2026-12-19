import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  History,
  Loader2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { formatApiError } from "@/lib/format-api-error";
import {
  mihomoManagedApi,
  type ManagedEntryDTO,
  type ManagedEntryInput,
  type ManagedEntryKind,
  type ManagedPlanPreview,
} from "@/lib/api/mihomo-managed-api";
import {
  formatManagedDrift,
  formatReconcileError,
  formatReconcileWarning,
  type WarningItem,
} from "@/lib/reconcile-warnings";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import { formatTimestamp } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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

const ENTRY_KINDS: ManagedEntryKind[] = [
  "rule_direct",
  "fake_ip_filter",
  "route_exclude",
];

function shortHash(hash?: string): string {
  if (!hash) return "—";
  return hash.length > 12 ? `${hash.slice(0, 12)}…` : hash;
}

interface MihomoManagedPanelProps {
  instance: MihomoInstanceDTO;
}

export function MihomoManagedPanel({ instance }: MihomoManagedPanelProps) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const canApply = Boolean(instance.manage_config && instance.enabled);

  const entriesQuery = useQuery({
    queryKey: ["mihomo", "managed", instance.id, "entries"],
    queryFn: () => mihomoManagedApi.listManagedEntries(instance.id),
  });

  const driftQuery = useQuery({
    queryKey: ["mihomo", "managed", instance.id, "drift"],
    queryFn: () => mihomoManagedApi.observeManagedDrift(instance.id),
    retry: false,
  });

  const snapshotsQuery = useQuery({
    queryKey: ["mihomo", "managed", instance.id, "snapshots"],
    queryFn: () => mihomoManagedApi.listManagedSnapshots(instance.id),
  });

  const [entryDialogOpen, setEntryDialogOpen] = React.useState(false);
  const [editingEntry, setEditingEntry] =
    React.useState<ManagedEntryDTO | null>(null);
  const [entryKind, setEntryKind] =
    React.useState<ManagedEntryKind>("rule_direct");
  const [entryValue, setEntryValue] = React.useState("");
  const [entryNote, setEntryNote] = React.useState("");
  const [entryEnabled, setEntryEnabled] = React.useState(true);
  const [entryFormError, setEntryFormError] = React.useState("");

  const [deletingEntry, setDeletingEntry] =
    React.useState<ManagedEntryDTO | null>(null);

  const [preview, setPreview] = React.useState<ManagedPlanPreview | null>(null);
  const [previewError, setPreviewError] = React.useState("");
  const [lastApplyWarnings, setLastApplyWarnings] = React.useState<
    Array<WarningItem | string>
  >([]);
  const [lastApplyError, setLastApplyError] = React.useState<{
    summary: string;
    manualActions: string[];
  } | null>(null);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({
      queryKey: ["mihomo", "managed", instance.id],
    });
    void queryClient.invalidateQueries({
      queryKey: ["mihomo", "managed", "status"],
    });
    void queryClient.invalidateQueries({
      queryKey: ["proxy", "status", instance.id],
    });
  };

  const openCreateEntry = () => {
    setEditingEntry(null);
    setEntryKind("rule_direct");
    setEntryValue("");
    setEntryNote("");
    setEntryEnabled(true);
    setEntryFormError("");
    setEntryDialogOpen(true);
  };

  const openEditEntry = (entry: ManagedEntryDTO) => {
    if (entry.owned_by) return;
    setEditingEntry(entry);
    setEntryKind(entry.kind);
    setEntryValue(entry.value);
    setEntryNote(entry.note || "");
    setEntryEnabled(entry.enabled);
    setEntryFormError("");
    setEntryDialogOpen(true);
  };

  const createEntryMutation = useMutation({
    mutationFn: (body: ManagedEntryInput) =>
      mihomoManagedApi.createManagedEntry(instance.id, body),
    onSuccess: () => {
      invalidateAll();
      toast.success(t("settings.mihomo.managed.entryCreated"));
      setEntryDialogOpen(false);
    },
    onError: (err) => {
      setEntryFormError(formatApiError(t, err));
    },
  });

  const updateEntryMutation = useMutation({
    mutationFn: ({
      entryId,
      body,
    }: {
      entryId: string;
      body: ManagedEntryInput;
    }) => mihomoManagedApi.updateManagedEntry(instance.id, entryId, body),
    onSuccess: () => {
      invalidateAll();
      toast.success(t("settings.mihomo.managed.entryUpdated"));
      setEntryDialogOpen(false);
    },
    onError: (err) => {
      setEntryFormError(formatApiError(t, err));
    },
  });

  const deleteEntryMutation = useMutation({
    mutationFn: (entryId: string) =>
      mihomoManagedApi.deleteManagedEntry(instance.id, entryId),
    onSuccess: () => {
      invalidateAll();
      toast.success(t("settings.mihomo.managed.entryDeleted"));
      setDeletingEntry(null);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const previewApplyMutation = useMutation({
    mutationFn: () => mihomoManagedApi.previewManagedApply(instance.id),
    onSuccess: (data) => {
      setPreviewError("");
      setPreview(data);
    },
    onError: (err) => {
      const msg = formatApiError(t, err, { domain: "reconcile" });
      setPreviewError(msg);
      toast.error(msg);
    },
  });

  const previewRollbackMutation = useMutation({
    mutationFn: (snapId: string) =>
      mihomoManagedApi.previewManagedRollback(instance.id, snapId),
    onSuccess: (data) => {
      setPreviewError("");
      setPreview(data);
    },
    onError: (err) => {
      const msg = formatApiError(t, err, { domain: "reconcile" });
      toast.error(msg);
    },
  });

  const applyPlanMutation = useMutation({
    mutationFn: (planId: string) =>
      mihomoManagedApi.applyManagedPlan(instance.id, planId),
    onSuccess: (res) => {
      const stepWarnings: Array<WarningItem | string> = (res.steps ?? []).flatMap(
        (s) => [...(s.warning_codes ?? []), ...(s.warnings ?? [])],
      );
      setLastApplyWarnings(stepWarnings);
      setLastApplyError(null);
      setPreview(null);
      invalidateAll();
      toast.success(
        preview?.mode === "rollback"
          ? t("settings.mihomo.managed.rollbackApplied")
          : t("settings.mihomo.managed.planApplied"),
      );
    },
    onError: (err) => {
      const parsed = formatReconcileError(t, err);
      setLastApplyError(parsed);
      setPreview(null);
      toast.error(parsed.summary);
    },
  });

  const handleEntrySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setEntryFormError("");
    const trimmed = entryValue.trim();
    if (!trimmed) {
      setEntryFormError(t("settings.mihomo.managed.valueRequired"));
      return;
    }
    const payload: ManagedEntryInput = {
      kind: entryKind,
      value: trimmed,
      note: entryNote.trim(),
      enabled: entryEnabled,
    };
    if (editingEntry) {
      updateEntryMutation.mutate({ entryId: editingEntry.id, body: payload });
    } else {
      createEntryMutation.mutate(payload);
    }
  };

  const entries = entriesQuery.data?.items ?? [];
  const drift = driftQuery.data;
  const snapshots = snapshotsQuery.data?.items ?? [];
  const savingEntry =
    createEntryMutation.isPending || updateEntryMutation.isPending;

  return (
    <div className="mt-3 pt-4 border-t border-border/60 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold">
            {t("settings.mihomo.managed.title")}
          </h3>
          <p className="text-xs text-muted-foreground">
            {t("settings.mihomo.managed.subtitle")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              void entriesQuery.refetch();
              void driftQuery.refetch();
              void snapshotsQuery.refetch();
            }}
            disabled={driftQuery.isFetching}
            className="gap-1.5"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${driftQuery.isFetching ? "animate-spin" : ""}`}
            />
            {t("settings.mihomo.managed.refreshDrift")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={openCreateEntry}
            className="gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            {t("settings.mihomo.managed.addEntry")}
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => previewApplyMutation.mutate()}
            disabled={!canApply || previewApplyMutation.isPending}
            className="gap-1.5"
          >
            {previewApplyMutation.isPending ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Eye className="w-3.5 h-3.5" />
            )}
            {t("settings.mihomo.managed.preview")}
          </Button>
        </div>
      </div>

      {/* Disabled manage_config warning */}
      {!instance.manage_config && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{t("settings.mihomo.managed.manageDisabledHint")}</span>
        </div>
      )}

      {/* Preview error */}
      {previewError && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
        >
          {previewError}
        </div>
      )}

      {/* Post-apply error & manual actions */}
      {lastApplyError && (
        <div
          role="alert"
          className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive space-y-1"
        >
          <div className="font-medium">{lastApplyError.summary}</div>
          {lastApplyError.manualActions.length > 0 && (
            <ul className="list-disc pl-4 space-y-0.5">
              {lastApplyError.manualActions.map((msg, idx) => (
                <li key={idx}>{msg}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Post-apply warnings */}
      {lastApplyWarnings.length > 0 && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300 space-y-1">
          <div className="font-medium">
            {t("settings.mihomo.managed.applyWarningsTitle")}
          </div>
          <ul className="list-disc pl-4 space-y-0.5">
            {lastApplyWarnings.map((w, idx) => (
              <li key={idx}>{formatReconcileWarning(t, w)}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Drift Observation Status */}
      {drift && (
        <div className="space-y-2">
          {drift.error ? (
            <div className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                {t("settings.mihomo.managed.observeError", {
                  error: drift.error,
                })}
              </span>
            </div>
          ) : drift.in_sync ? (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{t("settings.mihomo.managed.inSync")}</span>
              {drift.file_sha256 && (
                <span className="ml-auto font-mono opacity-80">
                  {t("settings.mihomo.managed.sha256Label", {
                    hash: shortHash(drift.file_sha256),
                  })}
                </span>
              )}
            </div>
          ) : (
            <div
              role="alert"
              className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-900 dark:text-amber-200 space-y-1.5"
            >
              <div className="flex items-center gap-1.5 font-medium">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  {t("settings.mihomo.managed.driftDetected", {
                    count: drift.drifts.length,
                  })}
                </span>
              </div>
              <ul className="space-y-1 pl-5 list-disc">
                {drift.drifts.map((d, idx) => {
                  const detail = formatManagedDrift(t, d);
                  return (
                    <li key={`${d.type}-${d.section}-${d.value}-${idx}`}>
                      <Badge
                        variant="outline"
                        className="mr-1.5 text-[10px] py-0"
                      >
                        {t(`settings.mihomo.managed.driftTypes.${d.type}`)}
                      </Badge>
                      <span className="font-mono">{d.section}</span>:{" "}
                      <span className="font-mono">{d.rendered || d.value}</span>
                      {detail ? ` — ${detail}` : ""}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {drift.warnings && drift.warnings.length > 0 && (
            <div className="rounded-lg border border-border/60 bg-muted/40 px-3 py-2 text-xs text-muted-foreground space-y-0.5">
              {drift.warnings.map((w, idx) => (
                <div key={idx}>• {formatReconcileWarning(t, w)}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Entries Table */}
      <div className="rounded-lg border border-border/60 overflow-x-auto">
        {entriesQuery.isLoading ? (
          <div className="py-8 flex items-center justify-center gap-2 text-xs text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>{t("app.loading")}</span>
          </div>
        ) : entries.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted-foreground">
            {t("settings.mihomo.managed.emptyEntries")}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("settings.mihomo.managed.kind")}</TableHead>
                <TableHead>{t("settings.mihomo.managed.value")}</TableHead>
                <TableHead>{t("settings.mihomo.managed.note")}</TableHead>
                <TableHead>{t("settings.mihomo.managed.status")}</TableHead>
                <TableHead className="text-right">
                  {t("settings.mihomo.managed.actions")}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {entries.map((entry) => {
                const isReadOnly = Boolean(entry.owned_by);
                return (
                  <TableRow key={entry.id}>
                    <TableCell>
                      <Badge variant="secondary" className="font-mono text-xs">
                        {t(`settings.mihomo.managed.kinds.${entry.kind}`)}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {entry.value}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {entry.note && <span>{entry.note}</span>}
                        {isReadOnly && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px]"
                          >
                            <Lock className="w-2.5 h-2.5" />
                            {t("settings.mihomo.managed.ownedBy", {
                              owner: entry.owned_by,
                            })}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={entry.enabled ? "default" : "secondary"}
                        className="text-xs"
                      >
                        {entry.enabled
                          ? t("settings.mihomo.managed.enabled")
                          : t("settings.mihomo.managed.disabled")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7"
                          disabled={isReadOnly}
                          onClick={() => openEditEntry(entry)}
                          aria-label={t("settings.mihomo.managed.editEntry")}
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-destructive hover:text-destructive"
                          disabled={isReadOnly}
                          onClick={() => setDeletingEntry(entry)}
                          aria-label={t("settings.mihomo.managed.deleteEntry")}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </div>

      {/* Encrypted Snapshot History */}
      <div className="space-y-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
          <History className="w-3.5 h-3.5" />
          <span>{t("settings.mihomo.managed.snapshotsTitle")}</span>
        </div>
        {snapshots.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            {t("settings.mihomo.managed.noSnapshots")}
          </p>
        ) : (
          <div className="space-y-1.5">
            {snapshots.slice(0, 8).map((snap) => (
              <div
                key={snap.id}
                className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 rounded-lg border border-border/50 bg-muted/25 px-3 py-2 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">
                      {formatTimestamp(snap.created, locale)}
                    </span>
                    <Badge variant="outline" className="text-[10px]">
                      {snap.created_by || "system"}
                    </Badge>
                    <span className="font-mono text-muted-foreground">
                      {shortHash(snap.content_hash)}
                    </span>
                  </div>
                  {snap.note && (
                    <div className="text-muted-foreground truncate">
                      {snap.note}
                    </div>
                  )}
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="gap-1.5 shrink-0 h-7 text-xs"
                  disabled={!canApply || previewRollbackMutation.isPending}
                  onClick={() => previewRollbackMutation.mutate(snap.id)}
                >
                  <RotateCcw className="w-3 h-3" />
                  {t("settings.mihomo.managed.rollbackToVersion")}
                </Button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Add / Edit Entry Dialog */}
      <Dialog open={entryDialogOpen} onOpenChange={setEntryDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={handleEntrySubmit} className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {editingEntry
                  ? t("settings.mihomo.managed.editEntry")
                  : t("settings.mihomo.managed.addEntry")}
              </DialogTitle>
              <DialogDescription>
                {t("settings.mihomo.managed.entryDialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="managed-entry-kind">
                  {t("settings.mihomo.managed.kind")}
                </Label>
                <Select
                  value={entryKind}
                  onValueChange={(v) => setEntryKind(v as ManagedEntryKind)}
                >
                  <SelectTrigger id="managed-entry-kind">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ENTRY_KINDS.map((k) => (
                      <SelectItem key={k} value={k}>
                        {t(`settings.mihomo.managed.kinds.${k}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-[11px] text-muted-foreground">
                  {t(`settings.mihomo.managed.kindHints.${entryKind}`)}
                </p>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="managed-entry-value">
                  {t("settings.mihomo.managed.value")}
                </Label>
                <Input
                  id="managed-entry-value"
                  value={entryValue}
                  onChange={(e) => setEntryValue(e.target.value)}
                  placeholder={t(
                    `settings.mihomo.managed.valuePlaceholders.${entryKind}`,
                  )}
                  className="font-mono text-sm"
                  required
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="managed-entry-note">
                  {t("settings.mihomo.managed.note")}
                </Label>
                <Input
                  id="managed-entry-note"
                  value={entryNote}
                  onChange={(e) => setEntryNote(e.target.value)}
                  placeholder={t("settings.mihomo.managed.notePlaceholder")}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2">
                <Label htmlFor="managed-entry-enabled" className="cursor-pointer">
                  {t("settings.mihomo.managed.enabled")}
                </Label>
                <Switch
                  id="managed-entry-enabled"
                  checked={entryEnabled}
                  onCheckedChange={setEntryEnabled}
                />
              </div>

              {entryFormError && (
                <p role="alert" className="text-xs text-destructive">
                  {entryFormError}
                </p>
              )}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setEntryDialogOpen(false)}
                disabled={savingEntry}
              >
                {t("settings.mihomo.cancel")}
              </Button>
              <Button type="submit" disabled={savingEntry}>
                {savingEntry && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />
                )}
                {t("settings.mihomo.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Entry Confirmation */}
      <AlertDialog
        open={Boolean(deletingEntry)}
        onOpenChange={(open) => {
          if (!open) setDeletingEntry(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("settings.mihomo.managed.deleteEntryTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("settings.mihomo.managed.deleteEntryDesc", {
                value: deletingEntry?.value ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("settings.mihomo.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                if (deletingEntry) {
                  deleteEntryMutation.mutate(deletingEntry.id);
                }
              }}
            >
              {t("settings.mihomo.managed.deleteEntry")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Plan Preview & Confirm Apply / Rollback Dialog */}
      <Dialog
        open={Boolean(preview)}
        onOpenChange={(open) => {
          if (!open) setPreview(null);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>
              {preview?.mode === "rollback"
                ? t("settings.mihomo.managed.previewRollbackTitle")
                : t("settings.mihomo.managed.previewTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("settings.mihomo.managed.previewDesc", {
                target: preview?.target ?? "",
              })}
            </DialogDescription>
          </DialogHeader>

          {preview && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap gap-3 rounded-lg bg-muted/40 border border-border/50 px-3 py-2 font-mono">
                <span>
                  {t("settings.mihomo.managed.beforeHash", {
                    hash: shortHash(preview.before_sha256),
                  })}
                </span>
                <span>→</span>
                <span>
                  {t("settings.mihomo.managed.afterHash", {
                    hash: shortHash(preview.after_sha256),
                  })}
                </span>
              </div>

              {preview.warnings && preview.warnings.length > 0 && (
                <div
                  role="alert"
                  className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-900 dark:text-amber-200 space-y-1"
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>{t("settings.mihomo.managed.planWarnings")}</span>
                  </div>
                  <ul className="list-disc pl-5 space-y-0.5">
                    {preview.warnings.map((w, idx) => (
                      <li key={idx}>{formatReconcileWarning(t, w)}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="font-medium">
                  {t("settings.mihomo.managed.entryChanges")}
                </div>
                {preview.noop ? (
                  <p className="text-muted-foreground py-2">
                    {t("settings.mihomo.managed.noChanges")}
                  </p>
                ) : preview.changes.length === 0 ? (
                  <div
                    role="status"
                    className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-900 dark:text-amber-200"
                  >
                    {preview.unmanaged_changed_lines &&
                    preview.unmanaged_changed_lines > 0
                      ? t(
                          "settings.mihomo.managed.fullFileReplaceNoManagedDiff",
                          { lines: preview.unmanaged_changed_lines },
                        )
                      : t("settings.mihomo.managed.fullFileReplaceGeneric")}
                  </div>
                ) : (
                  <div className="max-h-60 overflow-y-auto rounded-lg border border-border/60 divide-y divide-border/50">
                    {preview.changes.map((ch, idx) => (
                      <div
                        key={`${ch.section}-${ch.action}-${ch.value}-${idx}`}
                        className="flex items-center gap-2 px-3 py-2 font-mono"
                      >
                        <Badge
                          variant={
                            ch.action === "add" ? "default" : "destructive"
                          }
                          className="text-[10px] shrink-0"
                        >
                          {ch.action === "add" ? "+" : "-"}
                        </Badge>
                        <span className="text-muted-foreground shrink-0">
                          {ch.section}
                        </span>
                        <span className="truncate">{ch.rendered || ch.value}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setPreview(null)}
              disabled={applyPlanMutation.isPending}
            >
              {t("settings.mihomo.cancel")}
            </Button>
            <Button
              type="button"
              onClick={() => {
                if (preview) {
                  applyPlanMutation.mutate(preview.plan_id);
                }
              }}
              disabled={!preview || applyPlanMutation.isPending}
            >
              {applyPlanMutation.isPending && (
                <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />
              )}
              {preview?.mode === "rollback"
                ? t("settings.mihomo.managed.confirmRollback")
                : t("settings.mihomo.managed.confirmApply")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
