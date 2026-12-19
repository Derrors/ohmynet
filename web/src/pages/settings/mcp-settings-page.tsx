import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ScrollText,
  Terminal,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import { useAuth } from "@/lib/auth";
import {
  ALL_MCP_CATEGORIES,
  isPlaintextHttpDisallowedByCLI,
  mcpApi,
  type CreateMCPTokenResult,
  type MCPCategory,
  type MCPTokenDTO,
} from "@/lib/mcp-api";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

function formatShortTime(raw?: string): string {
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString();
}

function toDatetimeLocalValue(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fromDatetimeLocalValue(localVal: string): string | undefined {
  const trimmed = localVal.trim();
  if (!trimmed) return undefined;
  const d = new Date(trimmed);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

function isTokenExpired(tok: MCPTokenDTO): boolean {
  if (!tok.expires_at) return false;
  const ts = Date.parse(tok.expires_at);
  return Number.isFinite(ts) && ts <= Date.now();
}

export function MCPSettingsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const tokensQuery = useQuery({
    queryKey: ["mcp", "tokens"],
    queryFn: () => mcpApi.listTokens(),
    enabled: isAdmin,
  });

  const callsQuery = useQuery({
    queryKey: ["mcp", "audit-calls"],
    queryFn: () =>
      api.queryAudit({
        action: "mcp.tool_call",
        page: 1,
        perPage: 50,
      }),
    enabled: isAdmin,
  });

  // Create dialog state
  const [createOpen, setCreateOpen] = React.useState(false);
  const [createName, setCreateName] = React.useState("");
  const [createCategories, setCreateCategories] = React.useState<MCPCategory[]>(
    [...ALL_MCP_CATEGORIES],
  );
  const [createExpiresLocal, setCreateExpiresLocal] = React.useState("");
  const [ackDataSharing, setAckDataSharing] = React.useState(false);
  const [createError, setCreateError] = React.useState("");
  const [createdResult, setCreatedResult] =
    React.useState<CreateMCPTokenResult | null>(null);
  const [copiedKey, setCopiedKey] = React.useState("");

  // Edit dialog state
  const [editingToken, setEditingToken] = React.useState<MCPTokenDTO | null>(
    null,
  );
  const [editName, setEditName] = React.useState("");
  const [editCategories, setEditCategories] = React.useState<MCPCategory[]>([]);
  const [editExpiresLocal, setEditExpiresLocal] = React.useState("");
  const [editError, setEditError] = React.useState("");

  // Revoke confirm dialog state
  const [revokingToken, setRevokingToken] = React.useState<MCPTokenDTO | null>(
    null,
  );

  const createMutation = useMutation({
    mutationFn: () =>
      mcpApi.createToken({
        name: createName.trim(),
        categories: createCategories,
        expires_at: fromDatetimeLocalValue(createExpiresLocal),
        acknowledge_data_sharing: ackDataSharing,
      }),
    onSuccess: (res) => {
      setCreatedResult(res);
      setCreateError("");
      void queryClient.invalidateQueries({ queryKey: ["mcp", "tokens"] });
      toast.success(t("mcpSettings.createSuccess"));
    },
    onError: (err) => {
      setCreateError(err instanceof APIError ? err.message : String(err));
    },
  });

  const updateMutation = useMutation({
    mutationFn: (payload: {
      id: string;
      input: Parameters<typeof mcpApi.updateToken>[1];
    }) => mcpApi.updateToken(payload.id, payload.input),
    onSuccess: () => {
      setEditingToken(null);
      setEditError("");
      void queryClient.invalidateQueries({ queryKey: ["mcp", "tokens"] });
      toast.success(t("mcpSettings.updateSuccess"));
    },
    onError: (err) => {
      const msg = err instanceof APIError ? err.message : String(err);
      setEditError(msg);
      toast.error(msg);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => mcpApi.deleteToken(id),
    onSuccess: () => {
      setRevokingToken(null);
      void queryClient.invalidateQueries({ queryKey: ["mcp", "tokens"] });
      toast.success(t("mcpSettings.revokeSuccess"));
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const serverOrigin =
    typeof window !== "undefined" && window.location?.origin
      ? window.location.origin
      : "http://127.0.0.1:8787";

  const httpOriginDisallowed = isPlaintextHttpDisallowedByCLI(serverOrigin);

  const claudeCodeSnippet = `claude mcp add --transport stdio ohmynet -- ohmynet mcp --server ${serverOrigin} --token-file ~/.config/ohmynet/mcp-token`;
  const genericJsonSnippet = JSON.stringify(
    {
      mcpServers: {
        ohmynet: {
          command: "ohmynet",
          args: [
            "mcp",
            "--server",
            serverOrigin,
            "--token-file",
            "/path/to/mcp-token",
          ],
        },
      },
    },
    null,
    2,
  );
  const claudeCodeEnvSnippet = `claude mcp add --transport stdio -e OHMYNET_MCP_TOKEN="<your-mcp-token>" ohmynet -- ohmynet mcp --server ${serverOrigin}`;

  const openCreateDialog = () => {
    setCreateName("");
    setCreateCategories([...ALL_MCP_CATEGORIES]);
    setCreateExpiresLocal("");
    setAckDataSharing(false);
    setCreateError("");
    setCreatedResult(null);
    setCreateOpen(true);
  };

  const closeCreateDialog = () => {
    setCreateOpen(false);
    setCreatedResult(null);
    setAckDataSharing(false);
  };

  const openEditDialog = (tok: MCPTokenDTO) => {
    setEditingToken(tok);
    setEditName(tok.name);
    setEditCategories([...tok.categories]);
    setEditExpiresLocal(toDatetimeLocalValue(tok.expires_at));
    setEditError("");
  };

  const toggleCategory = (
    list: MCPCategory[],
    cat: MCPCategory,
    setter: React.Dispatch<React.SetStateAction<MCPCategory[]>>,
  ) => {
    if (list.includes(cat)) {
      setter(list.filter((c) => c !== cat));
    } else {
      setter([...list, cat]);
    }
  };

  const copyText = async (key: string, text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      toast.success(t("mcpSettings.copied"));
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? "" : prev));
      }, 2000);
    } else {
      toast.error(t("mcpSettings.copyFailed"));
    }
  };

  const tokens = tokensQuery.data?.items ?? [];
  const auditCalls = callsQuery.data?.items ?? [];

  return (
    <div className="space-y-6">
      {/* 1. Token 列表卡片 */}
      <Card>
        <CardHeader>
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-primary" />
                {t("mcpSettings.title")}
              </CardTitle>
              <CardDescription className="mt-0.5">
                {t("mcpSettings.description")}
              </CardDescription>
            </div>
            <Button
              type="button"
              size="sm"
              data-testid="mcp-create-token-btn"
              onClick={openCreateDialog}
              className="gap-1.5"
            >
              <Plus className="w-4 h-4" />
              {t("mcpSettings.createToken")}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {tokensQuery.isLoading ? (
            <div className="flex items-center justify-center py-8 text-sm text-muted-foreground gap-2">
              <Loader2 className="w-4 h-4 animate-spin" />
              {t("mcpSettings.loading")}
            </div>
          ) : tokens.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border p-8 text-center text-sm text-muted-foreground">
              {t("mcpSettings.emptyTokens")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("mcpSettings.columns.name")}</TableHead>
                    <TableHead>{t("mcpSettings.columns.prefix")}</TableHead>
                    <TableHead>{t("mcpSettings.columns.categories")}</TableHead>
                    <TableHead>{t("mcpSettings.columns.status")}</TableHead>
                    <TableHead>{t("mcpSettings.columns.expiresAt")}</TableHead>
                    <TableHead>{t("mcpSettings.columns.lastUsedAt")}</TableHead>
                    <TableHead className="text-right">
                      {t("mcpSettings.columns.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tokens.map((tok) => {
                    const expired = isTokenExpired(tok);
                    return (
                      <TableRow
                        key={tok.id}
                        data-testid={`mcp-token-row-${tok.id}`}
                      >
                        <TableCell className="font-medium">
                          {tok.name}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {tok.token_prefix}…
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {tok.categories.map((cat) => (
                              <Badge
                                key={cat}
                                variant="secondary"
                                className="text-[11px]"
                              >
                                {t(`mcpSettings.categories.${cat}`)}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Switch
                              aria-label={t("mcpSettings.toggleEnabled", {
                                name: tok.name,
                              })}
                              checked={tok.enabled}
                              disabled={updateMutation.isPending}
                              onCheckedChange={(checked) =>
                                updateMutation.mutate({
                                  id: tok.id,
                                  input: { enabled: checked },
                                })
                              }
                            />
                            {expired ? (
                              <Badge variant="destructive" className="text-xs">
                                {t("mcpSettings.statusExpired")}
                              </Badge>
                            ) : tok.enabled ? (
                              <Badge variant="default" className="text-xs">
                                {t("mcpSettings.statusActive")}
                              </Badge>
                            ) : (
                              <Badge variant="outline" className="text-xs">
                                {t("mcpSettings.statusDisabled")}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                          {tok.expires_at
                            ? formatShortTime(tok.expires_at)
                            : t("mcpSettings.neverExpires")}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                          {tok.last_used_at
                            ? formatShortTime(tok.last_used_at)
                            : t("mcpSettings.neverUsed")}
                        </TableCell>
                        <TableCell className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              aria-label={t("mcpSettings.editToken")}
                              onClick={() => openEditDialog(tok)}
                            >
                              <Pencil className="w-4 h-4" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              aria-label={t("mcpSettings.revokeToken")}
                              data-testid={`mcp-revoke-btn-${tok.id}`}
                              onClick={() => setRevokingToken(tok)}
                              className="text-destructive hover:text-destructive"
                            >
                              <Trash2 className="w-4 h-4" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. 客户端配置示例卡片（使用当前访问地址与环境变量 OHMYNET_MCP_TOKEN） */}
      <Card data-testid="mcp-client-examples-card">
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Terminal className="w-4 h-4 text-primary" />
            {t("mcpSettings.examples.title")}
          </CardTitle>
          <CardDescription>
            {t("mcpSettings.examples.description")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {httpOriginDisallowed && (
            <div
              data-testid="mcp-http-origin-warning"
              className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                {t("mcpSettings.examples.httpOriginWarning", {
                  origin: serverOrigin,
                })}
              </span>
            </div>
          )}

          <p className="text-xs text-muted-foreground">
            {t("mcpSettings.examples.tokenFilePrep")}
          </p>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <Label className="text-xs font-medium">
                {t("mcpSettings.examples.claudeCode")}
              </Label>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void copyText("claude", claudeCodeSnippet)}
                className="h-7 gap-1 text-xs"
              >
                {copiedKey === "claude" ? (
                  <Check className="w-3.5 h-3.5" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {t("mcpSettings.copy")}
              </Button>
            </div>
            <pre
              data-testid="mcp-claude-snippet"
              className="rounded-lg bg-muted/70 border border-border/60 p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all"
            >
              {claudeCodeSnippet}
            </pre>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <Label className="text-xs font-medium">
                {t("mcpSettings.examples.genericJson")}
              </Label>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void copyText("json", genericJsonSnippet)}
                className="h-7 gap-1 text-xs"
              >
                {copiedKey === "json" ? (
                  <Check className="w-3.5 h-3.5" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {t("mcpSettings.copy")}
              </Button>
            </div>
            <pre
              data-testid="mcp-json-snippet"
              className="rounded-lg bg-muted/70 border border-border/60 p-3 text-xs font-mono overflow-x-auto"
            >
              {genericJsonSnippet}
            </pre>
          </div>

          <div className="space-y-2 pt-2 border-t border-border/60">
            <div className="flex items-center justify-between gap-2">
              <Label className="text-xs font-medium text-muted-foreground">
                {t("mcpSettings.examples.envAlternative")}
              </Label>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void copyText("claude-env", claudeCodeEnvSnippet)}
                className="h-7 gap-1 text-xs"
              >
                {copiedKey === "claude-env" ? (
                  <Check className="w-3.5 h-3.5" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {t("mcpSettings.copy")}
              </Button>
            </div>
            <pre
              data-testid="mcp-env-snippet"
              className="rounded-lg bg-muted/40 border border-border/50 p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all"
            >
              {claudeCodeEnvSnippet}
            </pre>
            <p
              data-testid="mcp-env-risk-warning"
              className="text-xs text-muted-foreground"
            >
              {t("mcpSettings.examples.envRiskWarning")}
            </p>
          </div>
        </CardContent>
      </Card>

      {/* 3. 最近调用记录（取自审计日志 mcp.tool_call 最近 50 条） */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <ScrollText className="w-4 h-4 text-primary" />
                {t("mcpSettings.recentCalls.title")}
              </CardTitle>
              <CardDescription>
                {t("mcpSettings.recentCalls.description")}
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void callsQuery.refetch()}
              disabled={callsQuery.isFetching}
              className="gap-1.5"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${callsQuery.isFetching ? "animate-spin" : ""}`}
              />
              {t("common.refresh")}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {callsQuery.isLoading ? (
            <div className="flex items-center justify-center py-6 text-sm text-muted-foreground gap-2">
              <Loader2 className="w-4 h-4 animate-spin" />
              {t("mcpSettings.loading")}
            </div>
          ) : auditCalls.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border p-6 text-center text-sm text-muted-foreground">
              {t("mcpSettings.recentCalls.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("mcpSettings.recentCalls.time")}</TableHead>
                    <TableHead>{t("mcpSettings.recentCalls.actor")}</TableHead>
                    <TableHead>{t("mcpSettings.recentCalls.tool")}</TableHead>
                    <TableHead>{t("mcpSettings.recentCalls.result")}</TableHead>
                    <TableHead>{t("mcpSettings.recentCalls.summary")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {auditCalls.map((entry) => {
                    const detail = entry.detail ?? {};
                    const count =
                      typeof detail.item_count === "number"
                        ? detail.item_count
                        : undefined;
                    const truncated = detail.truncated === true;
                    const errCode =
                      typeof detail.error_code === "string"
                        ? detail.error_code
                        : "";
                    return (
                      <TableRow key={entry.id}>
                        <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                          {formatShortTime(entry.time)}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {entry.actor}
                        </TableCell>
                        <TableCell className="font-mono text-xs font-medium">
                          {entry.target}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              entry.result === "ok" ? "secondary" : "destructive"
                            }
                            className="text-xs"
                          >
                            {entry.result}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {count !== undefined && (
                              <span>
                                {t("mcpSettings.recentCalls.itemsCount", {
                                  count,
                                })}
                              </span>
                            )}
                            {truncated && (
                              <Badge variant="outline" className="text-[11px]">
                                {t("mcpSettings.recentCalls.truncated")}
                              </Badge>
                            )}
                            {errCode && (
                              <span className="font-mono text-destructive">
                                {errCode}
                              </span>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 创建 Token 对话框（含强制数据外发提示与一次性明文展示） */}
      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          if (!open) closeCreateDialog();
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {createdResult ? (
            <>
              <DialogHeader>
                <DialogTitle>{t("mcpSettings.createdTitle")}</DialogTitle>
                <DialogDescription>
                  {t("mcpSettings.createdOnceNotice")}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 py-2">
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{t("mcpSettings.createdOnceWarning")}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Input
                    readOnly
                    data-testid="mcp-plaintext-token-input"
                    value={createdResult.plaintext_token}
                    className="font-mono text-xs"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    data-testid="mcp-copy-token-btn"
                    onClick={() =>
                      void copyText("created", createdResult.plaintext_token)
                    }
                    className="gap-1.5 shrink-0"
                  >
                    {copiedKey === "created" ? (
                      <Check className="w-4 h-4" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                    {t("mcpSettings.copy")}
                  </Button>
                </div>
              </div>
              <DialogFooter>
                <Button type="button" onClick={closeCreateDialog}>
                  {t("mcpSettings.done")}
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <DialogHeader>
                <DialogTitle>{t("mcpSettings.createDialogTitle")}</DialogTitle>
                <DialogDescription>
                  {t("mcpSettings.createDialogDesc")}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-2">
                <div className="space-y-1.5">
                  <Label htmlFor="mcp-token-name">
                    {t("mcpSettings.fields.name")}
                  </Label>
                  <Input
                    id="mcp-token-name"
                    data-testid="mcp-token-name-input"
                    value={createName}
                    onChange={(e) => setCreateName(e.target.value)}
                    placeholder={t("mcpSettings.fields.namePlaceholder")}
                    maxLength={64}
                  />
                </div>

                <div className="space-y-2">
                  <Label>{t("mcpSettings.fields.categories")}</Label>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {ALL_MCP_CATEGORIES.map((cat) => (
                      <label
                        key={cat}
                        className="flex items-center gap-2 rounded-md border border-border/70 px-2.5 py-2 text-xs cursor-pointer hover:bg-muted/40"
                      >
                        <input
                          type="checkbox"
                          checked={createCategories.includes(cat)}
                          onChange={() =>
                            toggleCategory(
                              createCategories,
                              cat,
                              setCreateCategories,
                            )
                          }
                          className="rounded border-border"
                        />
                        <span>{t(`mcpSettings.categories.${cat}`)}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="mcp-token-expires">
                    {t("mcpSettings.fields.expiresAt")}
                  </Label>
                  <Input
                    id="mcp-token-expires"
                    type="datetime-local"
                    value={createExpiresLocal}
                    onChange={(e) => setCreateExpiresLocal(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("mcpSettings.fields.expiresAtHint")}
                  </p>
                </div>

                {/* 强制数据外发提示与确认勾选框 */}
                <div
                  data-testid="mcp-data-sharing-notice"
                  className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2.5 text-xs text-amber-900 dark:text-amber-200"
                >
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <p>{t("mcpSettings.dataSharingNotice")}</p>
                  </div>
                  <label className="flex items-start gap-2 font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      data-testid="mcp-ack-checkbox"
                      checked={ackDataSharing}
                      onChange={(e) => setAckDataSharing(e.target.checked)}
                      className="mt-0.5 rounded border-amber-600"
                    />
                    <span>{t("mcpSettings.dataSharingConfirm")}</span>
                  </label>
                </div>

                {createError && (
                  <p className="text-xs text-destructive" role="alert">
                    {createError}
                  </p>
                )}
              </div>
              <DialogFooter>
                <Button
                  type="button"
                  variant="outline"
                  onClick={closeCreateDialog}
                >
                  {t("common.cancel")}
                </Button>
                <Button
                  type="button"
                  data-testid="mcp-create-submit-btn"
                  disabled={
                    !ackDataSharing ||
                    !createName.trim() ||
                    createCategories.length === 0 ||
                    createMutation.isPending
                  }
                  onClick={() => createMutation.mutate()}
                  className="gap-1.5"
                >
                  {createMutation.isPending && (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  )}
                  {t("mcpSettings.createConfirm")}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* 编辑 Token 对话框 */}
      <Dialog
        open={Boolean(editingToken)}
        onOpenChange={(open) => {
          if (!open) setEditingToken(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("mcpSettings.editDialogTitle")}</DialogTitle>
            <DialogDescription>
              {t("mcpSettings.editDialogDesc")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <Label htmlFor="mcp-edit-name">
                {t("mcpSettings.fields.name")}
              </Label>
              <Input
                id="mcp-edit-name"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                maxLength={64}
              />
            </div>

            <div className="space-y-2">
              <Label>{t("mcpSettings.fields.categories")}</Label>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {ALL_MCP_CATEGORIES.map((cat) => (
                  <label
                    key={cat}
                    className="flex items-center gap-2 rounded-md border border-border/70 px-2.5 py-2 text-xs cursor-pointer hover:bg-muted/40"
                  >
                    <input
                      type="checkbox"
                      checked={editCategories.includes(cat)}
                      onChange={() =>
                        toggleCategory(editCategories, cat, setEditCategories)
                      }
                      className="rounded border-border"
                    />
                    <span>{t(`mcpSettings.categories.${cat}`)}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="mcp-edit-expires">
                {t("mcpSettings.fields.expiresAt")}
              </Label>
              <Input
                id="mcp-edit-expires"
                type="datetime-local"
                value={editExpiresLocal}
                onChange={(e) => setEditExpiresLocal(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t("mcpSettings.fields.expiresAtClearHint")}
              </p>
            </div>

            {editError && (
              <p className="text-xs text-destructive" role="alert">
                {editError}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setEditingToken(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              disabled={
                !editingToken ||
                !editName.trim() ||
                editCategories.length === 0 ||
                updateMutation.isPending
              }
              onClick={() => {
                if (!editingToken) return;
                const iso = fromDatetimeLocalValue(editExpiresLocal);
                updateMutation.mutate({
                  id: editingToken.id,
                  input: {
                    name: editName.trim(),
                    categories: editCategories,
                    ...(iso ? { expires_at: iso } : { clear_expires_at: true }),
                  },
                });
              }}
              className="gap-1.5"
            >
              {updateMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 撤销 Token 二次确认弹窗 */}
      <AlertDialog
        open={Boolean(revokingToken)}
        onOpenChange={(open) => {
          if (!open) setRevokingToken(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("mcpSettings.revokeDialogTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("mcpSettings.revokeDialogDesc", {
                name: revokingToken?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              data-testid="mcp-revoke-confirm-btn"
              onClick={() => {
                if (revokingToken) {
                  deleteMutation.mutate(revokingToken.id);
                }
              }}
            >
              {t("mcpSettings.revokeConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default MCPSettingsPage;
