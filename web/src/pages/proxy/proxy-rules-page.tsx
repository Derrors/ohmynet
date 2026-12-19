import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  GripVertical,
  Loader2,
  Lock,
  Pencil,
  Plus,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  createProxyRule,
  createProxyRuleProvider,
  deleteProxyRule,
  deleteProxyRuleProvider,
  listProxyManagedRules,
  listProxyRuleProviders,
  listProxyRules,
  reorderProxyRules,
  updateProxyRule,
  updateProxyRuleProvider,
  validateProxyRule,
  type RuleDTO,
  type RuleProviderDTO,
  type RuleValidationResult,
} from "@/lib/proxy-api";
import { formatApiError, LocalizedClientError } from "@/lib/format-api-error";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const DEFAULT_RP_DEF = JSON.stringify(
  {
    type: "http",
    behavior: "domain",
    format: "yaml",
    interval: 86400,
    path: "./ruleset/example.yaml",
  },
  null,
  2,
);

export function ProxyRulesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, refetchStatus, isAdmin } = useProxyContext();

  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<RuleDTO | null>(null);
  const [ruleRaw, setRuleRaw] = useState("");
  const [ruleNote, setRuleNote] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [validation, setValidation] = useState<RuleValidationResult | null>(
    null,
  );
  const [deleteRuleTarget, setDeleteRuleTarget] = useState<RuleDTO | null>(
    null,
  );
  const [dragRuleId, setDragRuleId] = useState<string | null>(null);

  const [rpDialogOpen, setRpDialogOpen] = useState(false);
  const [editingRP, setEditingRP] = useState<RuleProviderDTO | null>(null);
  const [rpName, setRpName] = useState("");
  const [rpUrl, setRpUrl] = useState("");
  const [rpDefText, setRpDefText] = useState(DEFAULT_RP_DEF);
  const [deleteRPTarget, setDeleteRPTarget] = useState<RuleProviderDTO | null>(
    null,
  );

  const managedRulesQuery = useQuery({
    queryKey: ["proxy", "managed-rules", instanceId],
    queryFn: () => listProxyManagedRules(instanceId),
    enabled: Boolean(instanceId),
  });

  const rulesQuery = useQuery({
    queryKey: ["proxy", "rules", instanceId],
    queryFn: () => listProxyRules(instanceId),
    enabled: Boolean(instanceId),
  });

  const rpQuery = useQuery({
    queryKey: ["proxy", "rule-providers", instanceId],
    queryFn: () => listProxyRuleProviders(instanceId),
    enabled: Boolean(instanceId),
  });

  const managedRules = managedRulesQuery.data ?? [];
  const rules = rulesQuery.data ?? [];
  const ruleProviders = rpQuery.data ?? [];

  const invalidate = () => {
    refetchStatus();
    void qc.invalidateQueries({ queryKey: ["proxy", "rules", instanceId] });
    void qc.invalidateQueries({
      queryKey: ["proxy", "rule-providers", instanceId],
    });
  };

  const validateMut = useMutation({
    mutationFn: (raw: string) => validateProxyRule(raw),
    onSuccess: (res) => setValidation(res),
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const saveRuleMut = useMutation({
    mutationFn: () => {
      const payload = {
        raw: ruleRaw.trim(),
        note: ruleNote.trim(),
        enabled: ruleEnabled,
      };
      if (editingRule) {
        return updateProxyRule(editingRule.id, payload);
      }
      return createProxyRule(instanceId, payload);
    },
    onSuccess: () => {
      setRuleDialogOpen(false);
      setEditingRule(null);
      setValidation(null);
      invalidate();
      toast.success(
        editingRule ? t("proxy.rules.updated") : t("proxy.rules.created"),
      );
    },
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const toggleRuleMut = useMutation({
    mutationFn: (rule: RuleDTO) =>
      updateProxyRule(rule.id, {
        raw: rule.raw,
        note: rule.note,
        enabled: !rule.enabled,
        order: rule.order,
      }),
    onSuccess: () => invalidate(),
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const deleteRuleMut = useMutation({
    mutationFn: (id: string) => deleteProxyRule(id),
    onSuccess: () => {
      setDeleteRuleTarget(null);
      invalidate();
      toast.success(t("proxy.rules.deleted"));
    },
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const reorderMut = useMutation({
    mutationFn: (ids: string[]) => reorderProxyRules(instanceId, ids),
    onSuccess: () => {
      invalidate();
      toast.success(t("proxy.rules.reordered"));
    },
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const saveRPMut = useMutation({
    mutationFn: async () => {
      let def: Record<string, unknown> = {};
      if (rpDefText.trim()) {
        try {
          def = JSON.parse(rpDefText) as Record<string, unknown>;
        } catch {
          throw new LocalizedClientError(t("proxy.rules.invalidProviderJson"));
        }
      }
      const payload = {
        name: rpName.trim(),
        url: rpUrl.trim() || undefined,
        definition: def,
      };
      if (editingRP) {
        return updateProxyRuleProvider(editingRP.id, payload);
      }
      return createProxyRuleProvider(instanceId, payload);
    },
    onSuccess: () => {
      setRpDialogOpen(false);
      setEditingRP(null);
      invalidate();
      toast.success(
        editingRP
          ? t("proxy.rules.providerUpdated")
          : t("proxy.rules.providerCreated"),
      );
    },
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const deleteRPMut = useMutation({
    mutationFn: (id: string) => deleteProxyRuleProvider(id),
    onSuccess: () => {
      setDeleteRPTarget(null);
      invalidate();
      toast.success(t("proxy.rules.providerDeleted"));
    },
    onError: (err: unknown) => toast.error(formatApiError(t, err)),
  });

  const moveRule = (fromIdx: number, toIdx: number) => {
    if (toIdx < 0 || toIdx >= rules.length || fromIdx === toIdx) return;
    const next = [...rules];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    reorderMut.mutate(next.map((r) => r.id));
  };

  const handleDropRule = (targetId: string) => {
    if (!dragRuleId || dragRuleId === targetId) {
      setDragRuleId(null);
      return;
    }
    const fromIdx = rules.findIndex((r) => r.id === dragRuleId);
    const toIdx = rules.findIndex((r) => r.id === targetId);
    setDragRuleId(null);
    if (fromIdx !== -1 && toIdx !== -1) {
      moveRule(fromIdx, toIdx);
    }
  };

  const openCreateRule = () => {
    setEditingRule(null);
    setRuleRaw("");
    setRuleNote("");
    setRuleEnabled(true);
    setValidation(null);
    setRuleDialogOpen(true);
  };

  const openEditRule = (r: RuleDTO) => {
    setEditingRule(r);
    setRuleRaw(r.raw);
    setRuleNote(r.note ?? "");
    setRuleEnabled(r.enabled);
    setValidation(null);
    setRuleDialogOpen(true);
  };

  const openCreateRP = () => {
    setEditingRP(null);
    setRpName("");
    setRpUrl("");
    setRpDefText(DEFAULT_RP_DEF);
    setRpDialogOpen(true);
  };

  const openEditRP = (rp: RuleProviderDTO) => {
    setEditingRP(rp);
    setRpName(rp.name);
    setRpUrl("");
    setRpDefText(JSON.stringify(rp.definition ?? {}, null, 2));
    setRpDialogOpen(true);
  };

  return (
    <div className="space-y-6">
      {/* 1. 只读托管直连规则（由暴露编排、隧道等模块管理） */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Lock className="w-4 h-4 text-muted-foreground" />
            {t("proxy.rules.managedSectionTitle")}
          </CardTitle>
          <CardDescription>
            {t("proxy.rules.managedSectionDesc")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {managedRules.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              {t("proxy.rules.noManagedRules")}
            </p>
          ) : (
            <div className="space-y-1.5">
              {managedRules.map((mr, i) => {
                const ownerLabel = mr.owned_by || "ohmynet";
                const ownerLink = ownerLabel.startsWith("exposure:")
                  ? "/reachability/exposures"
                  : "/settings/mihomo";
                return (
                  <div
                    key={`${mr.value}-${i}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs"
                  >
                    <code className="font-mono">
                      DOMAIN-SUFFIX,{mr.value},DIRECT
                    </code>
                    <div className="flex items-center gap-2">
                      <Badge variant="secondary" className="text-[11px]">
                        {t("proxy.rules.managedBy", { owner: ownerLabel })}
                      </Badge>
                      <Link
                        to={ownerLink}
                        className="text-primary hover:underline text-[11px]"
                      >
                        {t("proxy.rules.viewOwner")}
                      </Link>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. 用户规则列表（拖拽/上下移动排序 + 开关 + 语法校验） */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">
              {t("proxy.rules.userRulesTitle")} ({rules.length})
            </CardTitle>
            <CardDescription>{t("proxy.rules.userRulesDesc")}</CardDescription>
          </div>
          {isAdmin && (
            <Button size="sm" onClick={openCreateRule}>
              <Plus className="w-4 h-4 mr-1.5" />
              {t("proxy.rules.addRule")}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {rulesQuery.isLoading ? (
            <div className="flex justify-center py-8">
              <Loader2 className="w-5 h-5 animate-spin text-primary" />
            </div>
          ) : rules.length === 0 ? (
            <p className="text-sm text-muted-foreground text-center py-6">
              {t("proxy.rules.emptyRules")}
            </p>
          ) : (
            <div className="space-y-1.5">
              {rules.map((r, idx) => (
                <div
                  key={r.id}
                  draggable={isAdmin}
                  onDragStart={() => setDragRuleId(r.id)}
                  onDragOver={(e) => {
                    if (isAdmin) e.preventDefault();
                  }}
                  onDrop={() => handleDropRule(r.id)}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
                    !r.enabled ? "opacity-55 bg-muted/20" : ""
                  } ${dragRuleId === r.id ? "border-primary opacity-40" : ""}`}
                >
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    {isAdmin && (
                      <GripVertical className="w-3.5 h-3.5 text-muted-foreground cursor-grab shrink-0" />
                    )}
                    <span className="font-mono text-muted-foreground w-6 shrink-0">
                      #{idx + 1}
                    </span>
                    <code className="font-mono truncate">{r.raw}</code>
                    {r.note && (
                      <span className="text-muted-foreground truncate">
                        ({r.note})
                      </span>
                    )}
                  </div>

                  {isAdmin && (
                    <div className="flex items-center gap-1 shrink-0">
                      <Switch
                        checked={r.enabled}
                        aria-label={t("proxy.rules.toggleRule")}
                        onCheckedChange={() => toggleRuleMut.mutate(r)}
                      />
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7"
                        aria-label={t("proxy.groups.moveUp")}
                        disabled={idx === 0 || reorderMut.isPending}
                        onClick={() => moveRule(idx, idx - 1)}
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7"
                        aria-label={t("proxy.groups.moveDown")}
                        disabled={
                          idx === rules.length - 1 || reorderMut.isPending
                        }
                        onClick={() => moveRule(idx, idx + 1)}
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7"
                        aria-label={t("common.edit")}
                        onClick={() => openEditRule(r)}
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 text-destructive"
                        aria-label={t("common.delete")}
                        onClick={() => setDeleteRuleTarget(r)}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 3. 规则集 (rule-providers) */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">
              {t("proxy.rules.ruleProvidersTitle")} ({ruleProviders.length})
            </CardTitle>
            <CardDescription>
              {t("proxy.rules.ruleProvidersDesc")}
            </CardDescription>
          </div>
          {isAdmin && (
            <Button size="sm" variant="outline" onClick={openCreateRP}>
              <Plus className="w-4 h-4 mr-1.5" />
              {t("proxy.rules.addRuleProvider")}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {ruleProviders.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              {t("proxy.rules.emptyRuleProviders")}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("proxy.sources.name")}</TableHead>
                  <TableHead>{t("proxy.nodes.colType")}</TableHead>
                  <TableHead>{t("proxy.rules.behavior")}</TableHead>
                  <TableHead>{t("proxy.rules.urlStatus")}</TableHead>
                  {isAdmin && (
                    <TableHead className="text-right">
                      {t("proxy.takeover.colAction")}
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {ruleProviders.map((rp) => (
                  <TableRow key={rp.id}>
                    <TableCell className="text-xs font-medium">
                      {rp.name}
                    </TableCell>
                    <TableCell className="text-xs font-mono">
                      {String(rp.definition?.type ?? "http")}
                    </TableCell>
                    <TableCell className="text-xs font-mono">
                      {String(rp.definition?.behavior ?? "—")}
                    </TableCell>
                    <TableCell>
                      {rp.has_url ? (
                        <Badge variant="secondary" className="text-[10px]">
                          {t("proxy.sources.secretStored")}
                        </Badge>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right space-x-1">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          aria-label={t("common.edit")}
                          onClick={() => openEditRP(rp)}
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7 text-destructive"
                          aria-label={t("common.delete")}
                          onClick={() => setDeleteRPTarget(rp)}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* 新增 / 编辑规则对话框 + 语法校验 */}
      <Dialog open={ruleDialogOpen} onOpenChange={setRuleDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingRule
                ? t("proxy.rules.editRuleTitle")
                : t("proxy.rules.createRuleTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.rules.ruleDialogDesc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            {!editingRule && (
              <p className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                {t("proxy.rules.defaultInsertBeforeMatchHint")}
              </p>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="rule-raw">{t("proxy.rules.ruleText")}</Label>
              <div className="flex gap-2">
                <Input
                  id="rule-raw"
                  className="font-mono text-xs"
                  value={ruleRaw}
                  onChange={(e) => {
                    setRuleRaw(e.target.value);
                    setValidation(null);
                  }}
                  placeholder="DOMAIN-SUFFIX,example.com,Proxy"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!ruleRaw.trim() || validateMut.isPending}
                  onClick={() => validateMut.mutate(ruleRaw.trim())}
                >
                  {validateMut.isPending ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    t("proxy.rules.validateBtn")
                  )}
                </Button>
              </div>
              {validation && (
                <div
                  className={`rounded-md border px-2.5 py-2 text-xs flex items-start gap-2 ${
                    validation.valid
                      ? "border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300"
                      : "border-destructive/40 bg-destructive/5 text-destructive"
                  }`}
                >
                  {validation.valid ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  )}
                  <div>
                    {validation.valid && validation.parsed ? (
                      <span>
                        {t("proxy.rules.validSyntax")} — type:{" "}
                        <code className="font-mono">
                          {validation.parsed.type}
                        </code>
                        , policy:{" "}
                        <code className="font-mono">
                          {validation.parsed.policy}
                        </code>
                      </span>
                    ) : (
                      <span>{validation.error}</span>
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="rule-note">{t("proxy.rules.note")}</Label>
              <Input
                id="rule-note"
                value={ruleNote}
                onChange={(e) => setRuleNote(e.target.value)}
                placeholder={t("proxy.rules.notePlaceholder")}
              />
            </div>

            <div className="flex items-center gap-2">
              <Switch
                id="rule-enabled"
                checked={ruleEnabled}
                onCheckedChange={setRuleEnabled}
              />
              <Label htmlFor="rule-enabled" className="text-xs">
                {t("proxy.sources.enabled")}
              </Label>
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setRuleDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={!ruleRaw.trim() || saveRuleMut.isPending}
              onClick={() => saveRuleMut.mutate()}
            >
              {saveRuleMut.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 新增 / 编辑规则集对话框 */}
      <Dialog open={rpDialogOpen} onOpenChange={setRpDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingRP
                ? t("proxy.rules.editProviderTitle")
                : t("proxy.rules.createProviderTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.rules.providerDialogDesc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <Label htmlFor="rp-name">{t("proxy.sources.name")}</Label>
              <Input
                id="rp-name"
                value={rpName}
                onChange={(e) => setRpName(e.target.value)}
                placeholder="cn-domains"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rp-url">
                {t("proxy.sources.url")}
                {editingRP?.has_url && (
                  <Badge variant="outline" className="ml-2 text-[10px]">
                    {t("proxy.sources.secretStored")}
                  </Badge>
                )}
              </Label>
              <Input
                id="rp-url"
                value={rpUrl}
                onChange={(e) => setRpUrl(e.target.value)}
                placeholder={
                  editingRP?.has_url
                    ? t("proxy.sources.keepExistingUrlPlaceholder")
                    : "https://rules.example.com/cn.yaml"
                }
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rp-def">{t("proxy.rules.providerDefJson")}</Label>
              <textarea
                id="rp-def"
                rows={7}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                value={rpDefText}
                onChange={(e) => setRpDefText(e.target.value)}
              />
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setRpDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={!rpName.trim() || saveRPMut.isPending}
              onClick={() => saveRPMut.mutate()}
            >
              {saveRPMut.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除规则确认 */}
      <AlertDialog
        open={Boolean(deleteRuleTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteRuleTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.rules.deleteRuleConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteRuleTarget?.raw}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deleteRuleTarget && deleteRuleMut.mutate(deleteRuleTarget.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 删除规则集确认 */}
      <AlertDialog
        open={Boolean(deleteRPTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteRPTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("proxy.rules.deleteProviderConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteRPTarget?.name}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deleteRPTarget && deleteRPMut.mutate(deleteRPTarget.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ProxyRulesPage;
