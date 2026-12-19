import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  History,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  deleteProxySource,
  listProxySources,
  refreshProxySource,
  type RefreshResult,
  type SourceDTO,
} from "@/lib/api/proxy-api";
import { formatApiError } from "@/lib/format-api-error";
import { formatReconcileWarning, type WarningItem } from "@/lib/reconcile-warnings";
import { formatBytes } from "@/lib/utils";
import { useProxyContext } from "./proxy-context";
import {
  ProxySourceFormDialog,
  ProxySourceSnapshotsDialog,
} from "./proxy-source-dialogs";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

function formatQuotaBytes(bytes?: number): string {
  return formatBytes(bytes ?? 0, 2, {
    padDecimals: true,
    integerBytes: true,
    clampNegativeToZero: true,
  });
}

function formatExpire(unixSec?: number): string {
  if (!unixSec || unixSec <= 0) return "—";
  return new Date(unixSec * 1000).toLocaleDateString();
}

function ProxySourcesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, refetchStatus, isAdmin } = useProxyContext();

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<SourceDTO | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SourceDTO | null>(null);
  const [snapshotsTarget, setSnapshotsTarget] = useState<SourceDTO | null>(
    null,
  );
  const [lastRefresh, setLastRefresh] = useState<RefreshResult | null>(null);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);

  const sourcesQuery = useQuery({
    queryKey: ["proxy", "sources", instanceId],
    queryFn: () => listProxySources(instanceId),
    enabled: Boolean(instanceId),
  });

  const sources = sourcesQuery.data ?? [];

  const invalidate = () => {
    refetchStatus();
    void qc.invalidateQueries({ queryKey: ["proxy", "sources", instanceId] });
  };

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteProxySource(id),
    onSuccess: () => {
      setDeleteTarget(null);
      invalidate();
      toast.success(t("proxy.sources.deleted"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const refreshMut = useMutation({
    mutationFn: (id: string) => {
      setRefreshingId(id);
      return refreshProxySource(id);
    },
    onSuccess: (res) => {
      setLastRefresh(res);
      setRefreshingId(null);
      invalidate();
      void qc.invalidateQueries({
        queryKey: ["proxy", "source-snapshots", res.source_id],
      });
      if (res.status === "ok") {
        toast.success(
          t("proxy.sources.refreshSuccess", {
            name: res.source_name,
            count: res.node_count,
          }),
        );
      } else {
        toast.error(
          res.error ||
            t("proxy.sources.refreshFailed", { name: res.source_name }),
        );
      }
    },
    onError: (err: unknown) => {
      setRefreshingId(null);
      toast.error(formatApiError(t, err));
    },
  });

  const openCreate = () => {
    setEditing(null);
    setDialogOpen(true);
  };

  const openEdit = (s: SourceDTO) => {
    setEditing(s);
    setDialogOpen(true);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">{t("proxy.sources.title")}</h2>
          <p className="text-xs text-muted-foreground">
            {t("proxy.sources.subtitle")}
          </p>
        </div>
        {isAdmin && (
          <Button size="sm" onClick={openCreate}>
            <Plus className="w-4 h-4 mr-1.5" />
            {t("proxy.sources.add")}
          </Button>
        )}
      </div>

      {lastRefresh && (
        <Card
          className={
            lastRefresh.status === "ok"
              ? "border-emerald-500/40 bg-emerald-500/5"
              : "border-destructive/40 bg-destructive/5"
          }
        >
          <CardContent className="py-3 text-xs space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold flex items-center gap-1.5">
                {lastRefresh.status === "ok" ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                ) : (
                  <XCircle className="w-4 h-4 text-destructive" />
                )}
                {lastRefresh.source_name}: {lastRefresh.prev_node_count} →{" "}
                {lastRefresh.node_count} {t("proxy.sources.nodesUnit")}
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-xs"
                onClick={() => setLastRefresh(null)}
              >
                {t("common.close")}
              </Button>
            </div>
            {lastRefresh.error && (
              <p className="text-destructive">{lastRefresh.error}</p>
            )}
            {lastRefresh.auto_apply && (
              <p className="text-muted-foreground">
                {t("proxy.sources.autoApplyOutcome")}:{" "}
                {lastRefresh.auto_apply.applied
                  ? t("proxy.sources.autoApplied")
                  : t("proxy.sources.autoApplySkipped")}
                {lastRefresh.auto_apply.reason
                  ? ` (${lastRefresh.auto_apply.reason})`
                  : ""}
              </p>
            )}
            {(() => {
              const allWarnings: Array<WarningItem | string> = [
                ...(lastRefresh.warnings ?? []),
                ...(lastRefresh.auto_apply?.warning_codes ?? []),
                ...(lastRefresh.auto_apply?.warnings ?? []),
              ];
              return allWarnings.length > 0 ? (
                <ul className="list-disc pl-4 text-amber-700 dark:text-amber-300 space-y-0.5">
                  {allWarnings.map((w, i) => (
                    <li key={i}>{formatReconcileWarning(t, w)}</li>
                  ))}
                </ul>
              ) : null;
            })()}
          </CardContent>
        </Card>
      )}

      {sourcesQuery.isLoading ? (
        <div className="flex justify-center py-10">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : sources.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("proxy.sources.empty")}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {sources.map((src) => {
            const total = src.userinfo?.total ?? 0;
            const used =
              (src.userinfo?.upload ?? 0) + (src.userinfo?.download ?? 0);
            const pct =
              total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;

            return (
              <Card key={src.id} className={!src.enabled ? "opacity-65" : ""}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <CardTitle className="text-base truncate">
                        {src.name}
                      </CardTitle>
                      <CardDescription className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="secondary" className="text-[11px]">
                          {t(`proxy.sources.kinds.${src.kind}`)}
                        </Badge>
                        {!src.enabled && (
                          <Badge variant="outline" className="text-[11px]">
                            {t("proxy.sources.disabled")}
                          </Badge>
                        )}
                        {src.kind === "subscription" && (
                          <span className="text-xs font-mono">
                            {src.node_count} {t("proxy.sources.nodesUnit")}
                          </span>
                        )}
                      </CardDescription>
                    </div>

                    <div className="flex items-center gap-1 shrink-0">
                      {src.kind === "subscription" && (
                        <>
                          {isAdmin && (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="h-8 w-8"
                              aria-label={t("proxy.sources.refresh")}
                              disabled={refreshingId === src.id}
                              onClick={() => refreshMut.mutate(src.id)}
                            >
                              <RefreshCw
                                className={`w-4 h-4 ${
                                  refreshingId === src.id ? "animate-spin" : ""
                                }`}
                              />
                            </Button>
                          )}
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-8 w-8"
                            aria-label={t("proxy.sources.snapshots")}
                            onClick={() => setSnapshotsTarget(src)}
                          >
                            <History className="w-4 h-4" />
                          </Button>
                        </>
                      )}
                      {isAdmin && (
                        <>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-8 w-8"
                            aria-label={t("common.edit")}
                            onClick={() => openEdit(src)}
                          >
                            <Pencil className="w-4 h-4" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-8 w-8 text-destructive"
                            aria-label={t("common.delete")}
                            onClick={() => setDeleteTarget(src)}
                          >
                            <Trash2 className="w-4 h-4" />
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3 text-xs">
                  {src.kind === "subscription" && total > 0 && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-muted-foreground">
                        <span>
                          {t("proxy.sources.traffic")}: {formatQuotaBytes(used)} /{" "}
                          {formatQuotaBytes(total)} ({pct}%)
                        </span>
                        <span>
                          {t("proxy.sources.expire")}:{" "}
                          {formatExpire(src.userinfo?.expire)}
                        </span>
                      </div>
                      <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all ${
                            pct >= 90
                              ? "bg-destructive"
                              : pct >= 70
                                ? "bg-amber-500"
                                : "bg-primary"
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  )}

                  {src.kind === "local_file" && src.local_path && (
                    <p className="text-muted-foreground font-mono truncate">
                      {t("proxy.sources.localPath")}: {src.local_path}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                    <span>
                      {t("proxy.sources.lastFetch")}:{" "}
                      {src.last_fetch_at
                        ? new Date(src.last_fetch_at).toLocaleString()
                        : "—"}
                    </span>
                    {src.refresh_interval_sec > 0 &&
                      src.kind === "subscription" && (
                        <span>
                          {t("proxy.sources.interval")}:{" "}
                          {Math.round(src.refresh_interval_sec / 60)}m
                        </span>
                      )}
                  </div>

                  {src.consecutive_failures > 0 && (
                    <div className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-destructive flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <p className="font-medium">
                          {t("proxy.sources.consecutiveFailures", {
                            count: src.consecutive_failures,
                          })}
                        </p>
                        {src.last_error && (
                          <p className="break-all opacity-90">
                            {src.last_error}
                          </p>
                        )}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      <ProxySourceFormDialog
        open={dialogOpen}
        onOpenChange={(open) => {
          setDialogOpen(open);
          if (!open) setEditing(null);
        }}
        instanceId={instanceId}
        editing={editing}
        onSaved={invalidate}
      />

      <ProxySourceSnapshotsDialog
        target={snapshotsTarget}
        onClose={() => setSnapshotsTarget(null)}
      />

      {/* 删除确认 */}
      <AlertDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.sources.deleteConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.sources.deleteConfirmDesc", {
                name: deleteTarget?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => deleteTarget && deleteMut.mutate(deleteTarget.id)}
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ProxySourcesPage;
