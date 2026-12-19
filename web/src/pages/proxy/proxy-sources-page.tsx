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
  createProxySource,
  deleteProxySource,
  listProxySources,
  listProxySourceSnapshots,
  refreshProxySource,
  updateProxySource,
  type ProxySourceKind,
  type RefreshResult,
  type RenameRule,
  type SourceDTO,
  type SourceInput,
} from "@/lib/proxy-api";
import { formatApiError, LocalizedClientError } from "@/lib/format-api-error";
import { formatM3aWarning, type WarningItem } from "@/lib/m3a-api";
import { useProxyContext } from "./proxy-context";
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

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

function formatExpire(unixSec?: number): string {
  if (!unixSec || unixSec <= 0) return "—";
  return new Date(unixSec * 1000).toLocaleDateString();
}

interface SourceFormState {
  name: string;
  kind: ProxySourceKind;
  url: string;
  headersText: string;
  clearHeaders: boolean;
  userAgent: string;
  allowPrivate: boolean;
  refreshIntervalSec: string;
  filter: string;
  excludeFilter: string;
  namePrefix: string;
  renameRules: RenameRule[];
  overrideText: string;
  rawOptionsText: string;
  localPath: string;
  enabled: boolean;
  order: string;
}

function emptySourceForm(): SourceFormState {
  return {
    name: "",
    kind: "subscription",
    url: "",
    headersText: "",
    clearHeaders: false,
    userAgent: "",
    allowPrivate: false,
    refreshIntervalSec: "86400",
    filter: "",
    excludeFilter: "",
    namePrefix: "",
    renameRules: [],
    overrideText: "",
    rawOptionsText: "",
    localPath: "",
    enabled: true,
    order: "0",
  };
}

function sourceToForm(s: SourceDTO): SourceFormState {
  return {
    name: s.name,
    kind: s.kind,
    url: "",
    headersText: "",
    clearHeaders: false,
    userAgent: s.user_agent ?? "",
    allowPrivate: Boolean(s.allow_private),
    refreshIntervalSec: String(s.refresh_interval_sec || 0),
    filter: s.filter ?? "",
    excludeFilter: s.exclude_filter ?? "",
    namePrefix: s.name_prefix ?? "",
    renameRules: Array.isArray(s.rename_rules) ? [...s.rename_rules] : [],
    overrideText:
      s.override && Object.keys(s.override).length > 0
        ? JSON.stringify(s.override, null, 2)
        : "",
    rawOptionsText:
      s.raw_options && Object.keys(s.raw_options).length > 0
        ? JSON.stringify(s.raw_options, null, 2)
        : "",
    localPath: s.local_path ?? "",
    enabled: s.enabled,
    order: String(s.order ?? 0),
  };
}

export function ProxySourcesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, refetchStatus, isAdmin } = useProxyContext();

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<SourceDTO | null>(null);
  const [form, setForm] = useState<SourceFormState>(emptySourceForm());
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

  const snapshotsQuery = useQuery({
    queryKey: ["proxy", "source-snapshots", snapshotsTarget?.id],
    queryFn: () => listProxySourceSnapshots(snapshotsTarget!.id),
    enabled: Boolean(snapshotsTarget?.id),
  });

  const sources = sourcesQuery.data ?? [];

  const invalidate = () => {
    refetchStatus();
    void qc.invalidateQueries({ queryKey: ["proxy", "sources", instanceId] });
  };

  const saveMut = useMutation({
    mutationFn: async () => {
      const payload: SourceInput = {
        name: form.name.trim(),
        kind: form.kind,
        enabled: form.enabled,
        order: Number(form.order) || 0,
      };

      if (form.kind === "subscription" || form.kind === "passthrough_http") {
        if (form.url.trim()) {
          payload.url = form.url.trim();
        }
        if (form.clearHeaders) {
          payload.clear_headers = true;
        } else if (form.headersText.trim()) {
          try {
            payload.headers = JSON.parse(form.headersText) as Record<
              string,
              unknown
            >;
          } catch {
            throw new LocalizedClientError(t("proxy.sources.invalidHeadersJson"));
          }
        }
      }

      if (form.kind === "subscription") {
        payload.user_agent = form.userAgent.trim();
        payload.allow_private = form.allowPrivate;
        payload.refresh_interval_sec = Number(form.refreshIntervalSec) || 0;
        payload.filter = form.filter;
        payload.exclude_filter = form.excludeFilter;
        payload.name_prefix = form.namePrefix;
        payload.rename_rules = form.renameRules.filter(
          (r) => r.pattern.trim() !== "",
        );
        if (form.overrideText.trim()) {
          try {
            payload.override = JSON.parse(form.overrideText) as Record<
              string,
              unknown
            >;
          } catch {
            throw new LocalizedClientError(t("proxy.sources.invalidOverrideJson"));
          }
        } else {
          payload.override = {};
        }
      }

      if (form.kind === "passthrough_http") {
        if (form.rawOptionsText.trim()) {
          try {
            payload.raw_options = JSON.parse(form.rawOptionsText) as Record<
              string,
              unknown
            >;
          } catch {
            throw new LocalizedClientError(t("proxy.sources.invalidRawOptionsJson"));
          }
        } else {
          payload.raw_options = {};
        }
      }

      if (form.kind === "local_file") {
        payload.local_path = form.localPath.trim();
      }

      if (editing) {
        return updateProxySource(editing.id, payload);
      }
      return createProxySource(instanceId, payload);
    },
    onSuccess: () => {
      setDialogOpen(false);
      setEditing(null);
      invalidate();
      toast.success(
        editing ? t("proxy.sources.updated") : t("proxy.sources.created"),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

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
    setForm(emptySourceForm());
    setDialogOpen(true);
  };

  const openEdit = (s: SourceDTO) => {
    setEditing(s);
    setForm(sourceToForm(s));
    setDialogOpen(true);
  };

  const addRenameRule = () => {
    setForm((prev) => ({
      ...prev,
      renameRules: [...prev.renameRules, { pattern: "", replacement: "" }],
    }));
  };

  const updateRenameRule = (
    index: number,
    key: "pattern" | "replacement",
    value: string,
  ) => {
    setForm((prev) => ({
      ...prev,
      renameRules: prev.renameRules.map((item, idx) =>
        idx === index ? { ...item, [key]: value } : item,
      ),
    }));
  };

  const removeRenameRule = (index: number) => {
    setForm((prev) => ({
      ...prev,
      renameRules: prev.renameRules.filter((_, idx) => idx !== index),
    }));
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
                    <li key={i}>{formatM3aWarning(t, w)}</li>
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
                          {t("proxy.sources.traffic")}: {formatBytes(used)} /{" "}
                          {formatBytes(total)} ({pct}%)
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

      {/* 新增 / 编辑来源对话框 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("proxy.sources.editTitle")
                : t("proxy.sources.createTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.sources.dialogDesc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="source-name">{t("proxy.sources.name")}</Label>
                <Input
                  id="source-name"
                  value={form.name}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, name: e.target.value }))
                  }
                  placeholder="provider-a"
                />
              </div>
              <div className="space-y-1.5">
                <Label>{t("proxy.sources.kind")}</Label>
                <Select
                  value={form.kind}
                  onValueChange={(val) =>
                    setForm((f) => ({ ...f, kind: val as ProxySourceKind }))
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="subscription">
                      {t("proxy.sources.kinds.subscription")}
                    </SelectItem>
                    <SelectItem value="passthrough_http">
                      {t("proxy.sources.kinds.passthrough_http")}
                    </SelectItem>
                    <SelectItem value="local_file">
                      {t("proxy.sources.kinds.local_file")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-6">
              <div className="flex items-center gap-2">
                <Switch
                  id="source-enabled"
                  checked={form.enabled}
                  onCheckedChange={(checked) =>
                    setForm((f) => ({ ...f, enabled: checked }))
                  }
                />
                <Label htmlFor="source-enabled">
                  {t("proxy.sources.enabled")}
                </Label>
              </div>
              <div className="flex items-center gap-2">
                <Label htmlFor="source-order" className="text-xs">
                  {t("proxy.sources.order")}
                </Label>
                <Input
                  id="source-order"
                  type="number"
                  className="w-24 h-8"
                  value={form.order}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, order: e.target.value }))
                  }
                />
              </div>
            </div>

            {(form.kind === "subscription" ||
              form.kind === "passthrough_http") && (
              <>
                <div className="space-y-1.5">
                  <Label htmlFor="source-url">
                    {t("proxy.sources.url")}
                    {editing?.has_url && (
                      <Badge variant="outline" className="ml-2 text-[10px]">
                        {t("proxy.sources.secretStored")}
                      </Badge>
                    )}
                  </Label>
                  <Input
                    id="source-url"
                    type="url"
                    value={form.url}
                    onChange={(e) =>
                      setForm((f) => ({ ...f, url: e.target.value }))
                    }
                    placeholder={
                      editing?.has_url
                        ? t("proxy.sources.keepExistingUrlPlaceholder")
                        : "https://sub.example.com/profile"
                    }
                  />
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="source-headers">
                      {t("proxy.sources.headersJson")}
                    </Label>
                    {editing?.has_headers && (
                      <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
                        <input
                          type="checkbox"
                          checked={form.clearHeaders}
                          onChange={(e) =>
                            setForm((f) => ({
                              ...f,
                              clearHeaders: e.target.checked,
                            }))
                          }
                        />
                        {t("proxy.sources.clearHeaders")}
                      </label>
                    )}
                  </div>
                  <textarea
                    id="source-headers"
                    rows={2}
                    disabled={form.clearHeaders}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                    value={form.headersText}
                    onChange={(e) =>
                      setForm((f) => ({ ...f, headersText: e.target.value }))
                    }
                    placeholder='{"User-Agent": "clash.meta"}'
                  />
                </div>
              </>
            )}

            {form.kind === "subscription" && (
              <div className="space-y-3 rounded-lg border p-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="source-ua">
                      {t("proxy.sources.userAgent")}
                    </Label>
                    <Input
                      id="source-ua"
                      value={form.userAgent}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, userAgent: e.target.value }))
                      }
                      placeholder="clash.meta"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="source-interval">
                      {t("proxy.sources.refreshIntervalSec")}
                    </Label>
                    <Input
                      id="source-interval"
                      type="number"
                      value={form.refreshIntervalSec}
                      onChange={(e) =>
                        setForm((f) => ({
                          ...f,
                          refreshIntervalSec: e.target.value,
                        }))
                      }
                    />
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Switch
                    id="source-allow-private"
                    checked={form.allowPrivate}
                    onCheckedChange={(checked) =>
                      setForm((f) => ({ ...f, allowPrivate: checked }))
                    }
                  />
                  <Label htmlFor="source-allow-private" className="text-xs">
                    {t("proxy.sources.allowPrivate")}
                  </Label>
                </div>

                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="source-filter">
                      {t("proxy.sources.filter")}
                    </Label>
                    <Input
                      id="source-filter"
                      value={form.filter}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, filter: e.target.value }))
                      }
                      placeholder="HK|JP|SG"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="source-exclude">
                      {t("proxy.sources.excludeFilter")}
                    </Label>
                    <Input
                      id="source-exclude"
                      value={form.excludeFilter}
                      onChange={(e) =>
                        setForm((f) => ({
                          ...f,
                          excludeFilter: e.target.value,
                        }))
                      }
                      placeholder={t("proxy.sources.excludeFilterPlaceholder")}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="source-prefix">
                      {t("proxy.sources.namePrefix")}
                    </Label>
                    <Input
                      id="source-prefix"
                      value={form.namePrefix}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, namePrefix: e.target.value }))
                      }
                      placeholder="[A] "
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">
                      {t("proxy.sources.renameRules")}
                    </Label>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={addRenameRule}
                    >
                      <Plus className="w-3.5 h-3.5 mr-1" />
                      {t("proxy.sources.addRenameRule")}
                    </Button>
                  </div>
                  {form.renameRules.map((rule, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <Input
                        value={rule.pattern}
                        onChange={(e) =>
                          updateRenameRule(idx, "pattern", e.target.value)
                        }
                        placeholder={t("proxy.sources.regexPattern")}
                        className="h-8 text-xs font-mono"
                      />
                      <Input
                        value={rule.replacement}
                        onChange={(e) =>
                          updateRenameRule(idx, "replacement", e.target.value)
                        }
                        placeholder={t("proxy.sources.replacement")}
                        className="h-8 text-xs font-mono"
                      />
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        className="h-8 w-8 shrink-0"
                        onClick={() => removeRenameRule(idx)}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="source-override" className="text-xs">
                    {t("proxy.sources.overrideJson")}
                  </Label>
                  <textarea
                    id="source-override"
                    rows={3}
                    className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                    value={form.overrideText}
                    onChange={(e) =>
                      setForm((f) => ({ ...f, overrideText: e.target.value }))
                    }
                    placeholder='{"udp": true, "tfo": false}'
                  />
                </div>
              </div>
            )}

            {form.kind === "passthrough_http" && (
              <div className="space-y-1.5">
                <Label htmlFor="source-raw-options">
                  {t("proxy.sources.rawOptionsJson")}
                </Label>
                <p className="text-xs text-muted-foreground">
                  {t("proxy.sources.rawOptionsHint")}
                </p>
                <textarea
                  id="source-raw-options"
                  rows={4}
                  className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                  value={form.rawOptionsText}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, rawOptionsText: e.target.value }))
                  }
                  placeholder='{"interval": 3600, "path": "./providers/a.yaml"}'
                />
              </div>
            )}

            {form.kind === "local_file" && (
              <div className="space-y-1.5">
                <Label htmlFor="source-local-path">
                  {t("proxy.sources.localPath")}
                </Label>
                <Input
                  id="source-local-path"
                  value={form.localPath}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, localPath: e.target.value }))
                  }
                  placeholder="./providers/local.yaml"
                />
              </div>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={!form.name.trim() || saveMut.isPending}
              onClick={() => saveMut.mutate()}
            >
              {saveMut.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 快照历史对话框 */}
      <Dialog
        open={Boolean(snapshotsTarget)}
        onOpenChange={(open) => {
          if (!open) setSnapshotsTarget(null);
        }}
      >
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {t("proxy.sources.snapshotsTitle", {
                name: snapshotsTarget?.name ?? "",
              })}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.sources.snapshotsDesc")}
            </DialogDescription>
          </DialogHeader>

          {snapshotsQuery.isLoading ? (
            <div className="flex justify-center py-8">
              <Loader2 className="w-5 h-5 animate-spin text-primary" />
            </div>
          ) : (snapshotsQuery.data?.length ?? 0) === 0 ? (
            <p className="text-sm text-muted-foreground py-6 text-center">
              {t("proxy.sources.noSnapshots")}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("proxy.sources.fetchedAt")}</TableHead>
                  <TableHead>{t("proxy.sources.status")}</TableHead>
                  <TableHead>{t("proxy.sources.nodeCount")}</TableHead>
                  <TableHead>{t("proxy.sources.detail")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {snapshotsQuery.data!.map((snap) => (
                  <TableRow key={snap.id}>
                    <TableCell className="text-xs whitespace-nowrap">
                      {snap.fetched_at
                        ? new Date(snap.fetched_at).toLocaleString()
                        : "—"}
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          snap.status === "ok" ? "secondary" : "destructive"
                        }
                        className="text-[11px]"
                      >
                        {snap.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs font-mono">
                      {snap.node_count}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground max-w-xs break-all">
                      {snap.error ? (
                        <span className="text-destructive">{snap.error}</span>
                      ) : (snap.parse_warnings?.length ?? 0) > 0 ? (
                        <span>{snap.parse_warnings!.join("; ")}</span>
                      ) : (
                        <span className="font-mono">
                          {snap.sha256 ? snap.sha256.slice(0, 12) : "—"}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </DialogContent>
      </Dialog>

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
