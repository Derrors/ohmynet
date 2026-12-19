import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  ArrowDown,
  ArrowUp,
  Eye,
  GripVertical,
  Loader2,
  Pencil,
  Plus,
  Sparkles,
  Trash2,
} from "lucide-react";
import {
  createProxyGroup,
  deleteProxyGroup,
  listProxyGroups,
  listProxyRegionPresets,
  listProxySources,
  previewProxyGroupMembers,
  reorderProxyGroups,
  updateProxyGroup,
  type GroupDTO,
  type GroupInput,
  type ProxyGroupType,
} from "@/lib/api/proxy-api";
import { formatApiError } from "@/lib/format-api-error";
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

interface GroupFormState {
  name: string;
  type: ProxyGroupType;
  membersText: string;
  use: string[];
  filter: string;
  excludeFilter: string;
  optUrl: string;
  optInterval: string;
  optTolerance: string;
  optStrategy: string;
  optLazy: boolean;
  optHidden: boolean;
}

function emptyGroupForm(): GroupFormState {
  return {
    name: "",
    type: "select",
    membersText: "",
    use: [],
    filter: "",
    excludeFilter: "",
    optUrl: "",
    optInterval: "",
    optTolerance: "",
    optStrategy: "",
    optLazy: false,
    optHidden: false,
  };
}

function groupToForm(g: GroupDTO): GroupFormState {
  const opts = g.options ?? {};
  return {
    name: g.name,
    type: g.type,
    membersText: (g.members ?? []).join("\n"),
    use: [...(g.use ?? [])],
    filter: g.filter ?? "",
    excludeFilter: g.exclude_filter ?? "",
    optUrl: typeof opts.url === "string" ? opts.url : "",
    optInterval:
      typeof opts.interval === "number" ? String(opts.interval) : "",
    optTolerance:
      typeof opts.tolerance === "number" ? String(opts.tolerance) : "",
    optStrategy: typeof opts.strategy === "string" ? opts.strategy : "",
    optLazy: Boolean(opts.lazy),
    optHidden: Boolean(opts.hidden),
  };
}

function ProxyGroupsPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, refetchStatus, isAdmin } = useProxyContext();

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<GroupDTO | null>(null);
  const [form, setForm] = useState<GroupFormState>(emptyGroupForm());
  const [deleteTarget, setDeleteTarget] = useState<GroupDTO | null>(null);
  const [dragId, setDragId] = useState<string | null>(null);
  const [previewedMembers, setPreviewedMembers] = useState<{
    members: string[];
    count: number;
  } | null>(null);

  const groupsQuery = useQuery({
    queryKey: ["proxy", "groups", instanceId],
    queryFn: () => listProxyGroups(instanceId),
    enabled: Boolean(instanceId),
  });

  const sourcesQuery = useQuery({
    queryKey: ["proxy", "sources", instanceId],
    queryFn: () => listProxySources(instanceId),
    enabled: Boolean(instanceId),
  });

  const presetsQuery = useQuery({
    queryKey: ["proxy", "region-presets"],
    queryFn: listProxyRegionPresets,
  });

  const groups = groupsQuery.data ?? [];
  const sources = sourcesQuery.data ?? [];
  const presets = presetsQuery.data ?? [];

  const invalidate = () => {
    refetchStatus();
    void qc.invalidateQueries({ queryKey: ["proxy", "groups", instanceId] });
  };

  const saveMut = useMutation({
    mutationFn: async () => {
      const members = form.membersText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);

      // 仅发送允许的白名单选项字段
      const options: Record<string, unknown> = {};
      if (form.optUrl.trim()) options.url = form.optUrl.trim();
      if (form.optInterval.trim()) {
        const iv = Number(form.optInterval);
        if (iv > 0) options.interval = iv;
      }
      if (form.type === "url-test" && form.optTolerance.trim()) {
        const tol = Number(form.optTolerance);
        if (tol >= 0) options.tolerance = tol;
      }
      if (form.type === "load-balance" && form.optStrategy.trim()) {
        options.strategy = form.optStrategy.trim();
      }
      if (form.optLazy) options.lazy = true;
      if (form.optHidden) options.hidden = true;

      const payload: GroupInput = {
        name: form.name.trim(),
        type: form.type,
        members,
        use: form.use,
        filter: form.filter,
        exclude_filter: form.excludeFilter,
        options,
      };
      if (editing) {
        return updateProxyGroup(editing.id, payload);
      }
      return createProxyGroup(instanceId, payload);
    },
    onSuccess: () => {
      setDialogOpen(false);
      setEditing(null);
      setPreviewedMembers(null);
      invalidate();
      toast.success(
        editing ? t("proxy.groups.updated") : t("proxy.groups.created"),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteProxyGroup(id),
    onSuccess: () => {
      setDeleteTarget(null);
      invalidate();
      toast.success(t("proxy.groups.deleted"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const reorderMut = useMutation({
    mutationFn: (ids: string[]) => reorderProxyGroups(instanceId, ids),
    onSuccess: () => {
      invalidate();
      toast.success(t("proxy.groups.reordered"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const previewMembersMut = useMutation({
    mutationFn: () =>
      previewProxyGroupMembers(instanceId, {
        use: form.use,
        filter: form.filter,
        exclude_filter: form.excludeFilter,
      }),
    onSuccess: (res) => {
      setPreviewedMembers(res);
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const moveIndex = (fromIdx: number, toIdx: number) => {
    if (toIdx < 0 || toIdx >= groups.length || fromIdx === toIdx) return;
    const next = [...groups];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    reorderMut.mutate(next.map((g) => g.id));
  };

  const handleDropOn = (targetId: string) => {
    if (!dragId || dragId === targetId) {
      setDragId(null);
      return;
    }
    const fromIdx = groups.findIndex((g) => g.id === dragId);
    const toIdx = groups.findIndex((g) => g.id === targetId);
    setDragId(null);
    if (fromIdx !== -1 && toIdx !== -1) {
      moveIndex(fromIdx, toIdx);
    }
  };

  const openCreate = () => {
    setEditing(null);
    setForm(emptyGroupForm());
    setPreviewedMembers(null);
    setDialogOpen(true);
  };

  const openEdit = (g: GroupDTO) => {
    setEditing(g);
    setForm(groupToForm(g));
    setPreviewedMembers(null);
    setDialogOpen(true);
  };

  const toggleUseSource = (name: string) => {
    setForm((prev) => {
      const exists = prev.use.includes(name);
      return {
        ...prev,
        use: exists
          ? prev.use.filter((n) => n !== name)
          : [...prev.use, name],
      };
    });
  };

  const applyRegionPreset = (displayName: string, regex: string) => {
    setForm((prev) => ({
      ...prev,
      name: prev.name.trim() ? prev.name : displayName,
      filter: regex,
    }));
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">{t("proxy.groups.title")}</h2>
          <p className="text-xs text-muted-foreground">
            {t("proxy.groups.subtitle")}
          </p>
        </div>
        {isAdmin && (
          <Button size="sm" onClick={openCreate}>
            <Plus className="w-4 h-4 mr-1.5" />
            {t("proxy.groups.add")}
          </Button>
        )}
      </div>

      {groupsQuery.isLoading ? (
        <div className="flex justify-center py-10">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : groups.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("proxy.groups.empty")}
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-2">
          {groups.map((grp, idx) => (
            <Card
              key={grp.id}
              draggable={isAdmin}
              onDragStart={() => setDragId(grp.id)}
              onDragOver={(e) => {
                if (isAdmin) e.preventDefault();
              }}
              onDrop={() => handleDropOn(grp.id)}
              className={dragId === grp.id ? "opacity-50 border-primary" : ""}
            >
              <CardContent className="py-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-2.5 min-w-0">
                  {isAdmin && (
                    <GripVertical className="w-4 h-4 mt-1 text-muted-foreground cursor-grab shrink-0" />
                  )}
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-sm">{grp.name}</span>
                      <Badge variant="secondary" className="text-[11px]">
                        {grp.type}
                      </Badge>
                      {grp.filter && (
                        <Badge
                          variant="outline"
                          className="text-[11px] font-mono max-w-[200px] truncate"
                        >
                          filter: {grp.filter}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      {(grp.use?.length ?? 0) > 0 && (
                        <span>
                          use: <span className="font-mono">{grp.use.join(", ")}</span>
                        </span>
                      )}
                      {(grp.members?.length ?? 0) > 0 && (
                        <span>
                          {t("proxy.groups.membersLabel")}:{" "}
                          <span className="font-mono">
                            {grp.members.slice(0, 6).join(", ")}
                            {grp.members.length > 6
                              ? ` (+${grp.members.length - 6})`
                              : ""}
                          </span>
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                {isAdmin && (
                  <div className="flex items-center gap-1 shrink-0">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7"
                      aria-label={t("proxy.groups.moveUp")}
                      disabled={idx === 0 || reorderMut.isPending}
                      onClick={() => moveIndex(idx, idx - 1)}
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7"
                      aria-label={t("proxy.groups.moveDown")}
                      disabled={
                        idx === groups.length - 1 || reorderMut.isPending
                      }
                      onClick={() => moveIndex(idx, idx + 1)}
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7"
                      aria-label={t("common.edit")}
                      onClick={() => openEdit(grp)}
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7 text-destructive"
                      aria-label={t("common.delete")}
                      onClick={() => setDeleteTarget(grp)}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* 新增 / 编辑代理组 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("proxy.groups.editTitle")
                : t("proxy.groups.createTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.groups.dialogDesc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="group-name">{t("proxy.groups.name")}</Label>
                <Input
                  id="group-name"
                  value={form.name}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, name: e.target.value }))
                  }
                  placeholder="Proxy"
                />
              </div>
              <div className="space-y-1.5">
                <Label>{t("proxy.groups.type")}</Label>
                <Select
                  value={form.type}
                  onValueChange={(val) =>
                    setForm((f) => ({ ...f, type: val as ProxyGroupType }))
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="select">select</SelectItem>
                    <SelectItem value="url-test">url-test</SelectItem>
                    <SelectItem value="fallback">fallback</SelectItem>
                    <SelectItem value="load-balance">load-balance</SelectItem>
                    <SelectItem value="relay">relay</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {/* 地区筛选一键预设 */}
            {presets.length > 0 && (
              <div className="space-y-1.5">
                <Label className="text-xs flex items-center gap-1.5">
                  <Sparkles className="w-3.5 h-3.5" />
                  {t("proxy.groups.regionPresets")}
                </Label>
                <div className="flex flex-wrap gap-1.5">
                  {presets.map((p) => (
                    <Button
                      key={p.code}
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={() => applyRegionPreset(p.display_name, p.regex)}
                    >
                      {p.display_name}
                    </Button>
                  ))}
                </div>
              </div>
            )}

            {/* 引用订阅来源 (use) */}
            {sources.length > 0 && (
              <div className="space-y-1.5">
                <Label className="text-xs">{t("proxy.groups.useSources")}</Label>
                <div className="flex flex-wrap gap-2">
                  {sources.map((src) => {
                    const checked = form.use.includes(src.name);
                    return (
                      <label
                        key={src.id}
                        className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs cursor-pointer select-none"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleUseSource(src.name)}
                        />
                        <span>{src.name}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            {/* 筛选正则 + 成员预览 */}
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="group-filter">{t("proxy.groups.filter")}</Label>
                <Input
                  id="group-filter"
                  value={form.filter}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, filter: e.target.value }))
                  }
                  placeholder="(?i)HK|Hong Kong|香港"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("proxy.groups.filterHint")}
                </p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="group-exclude">
                  {t("proxy.groups.excludeFilter")}
                </Label>
                <Input
                  id="group-exclude"
                  value={form.excludeFilter}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, excludeFilter: e.target.value }))
                  }
                  placeholder="倍|过期"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("proxy.groups.excludeFilterHint")}
                </p>
              </div>
            </div>

            {form.use.length > 0 && (
              <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium">
                    {t("proxy.groups.previewMembersTitle")}
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    disabled={previewMembersMut.isPending}
                    onClick={() => previewMembersMut.mutate()}
                  >
                    {previewMembersMut.isPending ? (
                      <Loader2 className="w-3.5 h-3.5 mr-1 animate-spin" />
                    ) : (
                      <Eye className="w-3.5 h-3.5 mr-1" />
                    )}
                    {t("proxy.groups.previewMembers")}
                  </Button>
                </div>
                {previewedMembers && (
                  <div className="space-y-1.5 text-xs">
                    <p className="text-muted-foreground">
                      {t("proxy.groups.matchedCount", {
                        count: previewedMembers.count,
                      })}
                    </p>
                    <div className="flex flex-wrap gap-1 max-h-28 overflow-auto">
                      {previewedMembers.members.map((m) => (
                        <Badge
                          key={m}
                          variant="secondary"
                          className="text-[11px] font-mono"
                        >
                          {m}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* 静态成员列表 */}
            <div className="space-y-1.5">
              <Label htmlFor="group-members">
                {t("proxy.groups.staticMembers")}
              </Label>
              <textarea
                id="group-members"
                rows={3}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                value={form.membersText}
                onChange={(e) =>
                  setForm((f) => ({ ...f, membersText: e.target.value }))
                }
                placeholder={"DIRECT\nAuto\nHK-Nodes"}
              />
            </div>

            {/* 白名单选项 */}
            <Card className="bg-muted/20">
              <CardHeader className="py-2.5 px-3">
                <CardTitle className="text-xs">
                  {t("proxy.groups.optionsTitle")}
                </CardTitle>
                <CardDescription className="text-[11px]">
                  {t("proxy.groups.optionsHint")}
                </CardDescription>
              </CardHeader>
              <CardContent className="px-3 pb-3 space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="opt-url" className="text-xs">
                      url
                    </Label>
                    <Input
                      id="opt-url"
                      className="h-8 text-xs"
                      value={form.optUrl}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, optUrl: e.target.value }))
                      }
                      placeholder="https://www.gstatic.com/generate_204"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="opt-interval" className="text-xs">
                      interval (s)
                    </Label>
                    <Input
                      id="opt-interval"
                      type="number"
                      className="h-8 text-xs"
                      value={form.optInterval}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, optInterval: e.target.value }))
                      }
                      placeholder="300"
                    />
                  </div>
                </div>

                {form.type === "url-test" && (
                  <div className="space-y-1">
                    <Label htmlFor="opt-tolerance" className="text-xs">
                      tolerance (ms)
                    </Label>
                    <Input
                      id="opt-tolerance"
                      type="number"
                      className="h-8 text-xs w-40"
                      value={form.optTolerance}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, optTolerance: e.target.value }))
                      }
                      placeholder="50"
                    />
                  </div>
                )}

                {form.type === "load-balance" && (
                  <div className="space-y-1">
                    <Label className="text-xs">strategy</Label>
                    <Select
                      value={form.optStrategy || "consistent-hashing"}
                      onValueChange={(v) =>
                        setForm((f) => ({ ...f, optStrategy: v }))
                      }
                    >
                      <SelectTrigger className="h-8 text-xs w-56">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="consistent-hashing">
                          consistent-hashing
                        </SelectItem>
                        <SelectItem value="round-robin">round-robin</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-4 text-xs">
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={form.optLazy}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, optLazy: e.target.checked }))
                      }
                    />
                    <span>lazy</span>
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={form.optHidden}
                      onChange={(e) =>
                        setForm((f) => ({ ...f, optHidden: e.target.checked }))
                      }
                    />
                    <span>hidden</span>
                  </label>
                </div>
              </CardContent>
            </Card>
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

      <AlertDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.groups.deleteConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.groups.deleteConfirmDesc", {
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

export default ProxyGroupsPage;
