import { useMemo, useState } from "react";
import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  Info,
  Loader2,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import {
  createProxyManualNode,
  deleteProxyManualNode,
  listProxyManualNodes,
  listProxySourceNodes,
  listProxySources,
  updateProxyManualNode,
  type ManualNodeDTO,
  type ProxyNodeMap,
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

const DEFAULT_MANUAL_NODE_JSON = JSON.stringify(
  {
    name: "manual-ss",
    type: "ss",
    server: "203.0.113.10",
    port: 443,
    cipher: "aes-256-gcm",
    password: "",
  },
  null,
  2,
);

export function ProxyNodesPage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const { instanceId, refetchStatus, isAdmin } = useProxyContext();

  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [inspectNode, setInspectNode] = useState<ProxyNodeMap | null>(null);

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<ManualNodeDTO | null>(null);
  const [nodeName, setNodeName] = useState("");
  const [nodeEnabled, setNodeEnabled] = useState(true);
  const [nodeOrder, setNodeOrder] = useState("0");
  const [definitionText, setDefinitionText] = useState(
    DEFAULT_MANUAL_NODE_JSON,
  );
  const [deleteTarget, setDeleteTarget] = useState<ManualNodeDTO | null>(null);

  const sourcesQuery = useQuery({
    queryKey: ["proxy", "sources", instanceId],
    queryFn: () => listProxySources(instanceId),
    enabled: Boolean(instanceId),
  });

  const subscriptionSources = useMemo(
    () => (sourcesQuery.data ?? []).filter((s) => s.kind === "subscription"),
    [sourcesQuery.data],
  );

  const sourceNodesQueries = useQueries({
    queries: subscriptionSources.map((src) => ({
      queryKey: ["proxy", "source-nodes", src.id],
      queryFn: () => listProxySourceNodes(src.id),
      enabled: Boolean(instanceId),
    })),
  });

  const manualNodesQuery = useQuery({
    queryKey: ["proxy", "manual-nodes", instanceId],
    queryFn: () => listProxyManualNodes(instanceId),
    enabled: Boolean(instanceId),
  });

  const manualNodes = manualNodesQuery.data ?? [];

  const groupedSourceNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return subscriptionSources
      .map((src, idx) => {
        const nodes = sourceNodesQueries[idx]?.data ?? [];
        const filtered = nodes.filter((n) => {
          if (!q) return true;
          const name = String(n.name ?? "").toLowerCase();
          const type = String(n.type ?? "").toLowerCase();
          const server = String(n.server ?? "").toLowerCase();
          return name.includes(q) || type.includes(q) || server.includes(q);
        });
        return {
          source: src,
          loading: sourceNodesQueries[idx]?.isLoading ?? false,
          nodes: filtered,
          total: nodes.length,
        };
      })
      .filter((g) => sourceFilter === "all" || g.source.id === sourceFilter);
  }, [subscriptionSources, sourceNodesQueries, searchQuery, sourceFilter]);

  const invalidate = () => {
    refetchStatus();
    void qc.invalidateQueries({
      queryKey: ["proxy", "manual-nodes", instanceId],
    });
  };

  const saveMut = useMutation({
    mutationFn: async () => {
      let parsed: ProxyNodeMap;
      try {
        const raw = JSON.parse(definitionText) as unknown;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          throw new Error("not object");
        }
        parsed = raw as ProxyNodeMap;
      } catch {
        throw new LocalizedClientError(t("proxy.nodes.invalidDefinitionJson"));
      }
      const cleanName = nodeName.trim() || String(parsed.name ?? "").trim();
      if (!cleanName) {
        throw new LocalizedClientError(t("proxy.nodes.nameRequired"));
      }
      parsed.name = cleanName;
      const input = {
        name: cleanName,
        definition: parsed,
        enabled: nodeEnabled,
        order: Number(nodeOrder) || 0,
      };
      if (editing) {
        return updateProxyManualNode(editing.id, input);
      }
      return createProxyManualNode(instanceId, input);
    },
    onSuccess: () => {
      setDialogOpen(false);
      setEditing(null);
      invalidate();
      toast.success(
        editing ? t("proxy.nodes.updated") : t("proxy.nodes.created"),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteProxyManualNode(id),
    onSuccess: () => {
      setDeleteTarget(null);
      invalidate();
      toast.success(t("proxy.nodes.deleted"));
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const openCreate = () => {
    setEditing(null);
    setNodeName("");
    setNodeEnabled(true);
    setNodeOrder("0");
    setDefinitionText(DEFAULT_MANUAL_NODE_JSON);
    setDialogOpen(true);
  };

  const openEdit = (n: ManualNodeDTO) => {
    setEditing(n);
    setNodeName(n.name);
    setNodeEnabled(n.enabled);
    setNodeOrder(String(n.order ?? 0));
    setDefinitionText(JSON.stringify(n.definition ?? {}, null, 2));
    setDialogOpen(true);
  };

  const preventRedactedCopy = (e: React.ClipboardEvent) => {
    e.preventDefault();
    toast.info(t("proxy.takeover.redactedNoCopyHint"));
  };

  return (
    <div className="space-y-4">
      <Tabs defaultValue="sources">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <TabsList>
            <TabsTrigger value="sources">
              {t("proxy.nodes.sourceNodesTab")}
            </TabsTrigger>
            <TabsTrigger value="manual">
              {t("proxy.nodes.manualNodesTab")} ({manualNodes.length})
            </TabsTrigger>
          </TabsList>
          {isAdmin && (
            <Button size="sm" onClick={openCreate}>
              <Plus className="w-4 h-4 mr-1.5" />
              {t("proxy.nodes.addManual")}
            </Button>
          )}
        </div>

        {/* 来源节点（只读脱敏） */}
        <TabsContent value="sources" className="space-y-4 mt-4">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="w-4 h-4 absolute left-2.5 top-2.5 text-muted-foreground" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={t("proxy.nodes.searchPlaceholder")}
                className="pl-8 h-9"
              />
            </div>
            <Select value={sourceFilter} onValueChange={setSourceFilter}>
              <SelectTrigger className="w-[220px] h-9">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">
                  {t("proxy.nodes.allSources")}
                </SelectItem>
                {subscriptionSources.map((s) => (
                  <SelectItem key={s.id} value={s.id}>
                    {s.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {groupedSourceNodes.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                {t("proxy.nodes.noSubscriptionSources")}
              </CardContent>
            </Card>
          ) : (
            groupedSourceNodes.map(({ source, loading, nodes, total }) => (
              <Card key={source.id}>
                <CardHeader className="py-3">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm font-semibold">
                      {source.name}
                    </CardTitle>
                    <Badge variant="secondary" className="text-xs">
                      {nodes.length} / {total}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="pt-0">
                  {loading ? (
                    <div className="flex justify-center py-6">
                      <Loader2 className="w-4 h-4 animate-spin text-primary" />
                    </div>
                  ) : nodes.length === 0 ? (
                    <p className="text-xs text-muted-foreground py-3">
                      {t("proxy.nodes.noMatchedNodes")}
                    </p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("proxy.nodes.colName")}</TableHead>
                          <TableHead>{t("proxy.nodes.colType")}</TableHead>
                          <TableHead>{t("proxy.nodes.colServer")}</TableHead>
                          <TableHead>{t("proxy.nodes.colPort")}</TableHead>
                          <TableHead className="text-right">
                            {t("proxy.nodes.colDetail")}
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {nodes.map((node, idx) => (
                          <TableRow key={`${source.id}-${idx}`}>
                            <TableCell className="text-xs font-medium">
                              {String(node.name ?? "—")}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="text-[11px]">
                                {String(node.type ?? "—")}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs font-mono">
                              {String(node.server ?? "—")}
                            </TableCell>
                            <TableCell className="text-xs font-mono">
                              {String(node.port ?? "—")}
                            </TableCell>
                            <TableCell className="text-right">
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 text-xs"
                                onClick={() => setInspectNode(node)}
                              >
                                {t("proxy.nodes.viewRedacted")}
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            ))
          )}
        </TabsContent>

        {/* 手动节点（CRUD，编辑时自动保留脱敏占位符） */}
        <TabsContent value="manual" className="space-y-4 mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                {t("proxy.nodes.manualTitle")}
              </CardTitle>
              <CardDescription>{t("proxy.nodes.manualDesc")}</CardDescription>
            </CardHeader>
            <CardContent>
              {manualNodesQuery.isLoading ? (
                <div className="flex justify-center py-8">
                  <Loader2 className="w-5 h-5 animate-spin text-primary" />
                </div>
              ) : manualNodes.length === 0 ? (
                <p className="text-sm text-muted-foreground text-center py-6">
                  {t("proxy.nodes.emptyManual")}
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("proxy.nodes.colName")}</TableHead>
                      <TableHead>{t("proxy.nodes.colType")}</TableHead>
                      <TableHead>{t("proxy.nodes.colServer")}</TableHead>
                      <TableHead>{t("proxy.nodes.colPort")}</TableHead>
                      <TableHead>{t("proxy.sources.status")}</TableHead>
                      {isAdmin && (
                        <TableHead className="text-right">
                          {t("proxy.takeover.colAction")}
                        </TableHead>
                      )}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {manualNodes.map((node) => (
                      <TableRow key={node.id}>
                        <TableCell className="text-xs font-medium">
                          {node.name}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[11px]">
                            {node.type}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs font-mono">
                          {node.server}
                        </TableCell>
                        <TableCell className="text-xs font-mono">
                          {node.port}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={node.enabled ? "secondary" : "outline"}
                            className="text-[11px]"
                          >
                            {node.enabled
                              ? t("proxy.sources.enabled")
                              : t("proxy.sources.disabled")}
                          </Badge>
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right space-x-1">
                            <Button
                              size="icon"
                              variant="ghost"
                              className="h-7 w-7"
                              aria-label={t("common.edit")}
                              onClick={() => openEdit(node)}
                            >
                              <Pencil className="w-3.5 h-3.5" />
                            </Button>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="h-7 w-7 text-destructive"
                              aria-label={t("common.delete")}
                              onClick={() => setDeleteTarget(node)}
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
        </TabsContent>
      </Tabs>

      {/* 查看脱敏来源节点详情 */}
      <Dialog
        open={Boolean(inspectNode)}
        onOpenChange={(open) => {
          if (!open) setInspectNode(null);
        }}
      >
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{String(inspectNode?.name ?? "")}</DialogTitle>
            <DialogDescription className="flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              {t("proxy.nodes.redactedReadOnlyNotice")}
            </DialogDescription>
          </DialogHeader>
          <pre
            className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 text-xs font-mono select-none"
            onCopy={preventRedactedCopy}
          >
            {inspectNode ? JSON.stringify(inspectNode, null, 2) : ""}
          </pre>
        </DialogContent>
      </Dialog>

      {/* 新增 / 编辑手动节点 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("proxy.nodes.editManualTitle")
                : t("proxy.nodes.createManualTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("proxy.nodes.manualDialogDesc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-2">
            {editing && (
              <div className="rounded-md border border-blue-500/30 bg-blue-500/5 p-2.5 text-xs flex items-start gap-2">
                <Info className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
                <span>{t("proxy.nodes.redactedPreserveHint")}</span>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="manual-node-name">
                  {t("proxy.nodes.colName")}
                </Label>
                <Input
                  id="manual-node-name"
                  value={nodeName}
                  onChange={(e) => setNodeName(e.target.value)}
                  placeholder="my-node"
                />
              </div>
              <div className="flex items-end gap-4 pb-1">
                <div className="flex items-center gap-2">
                  <Switch
                    id="manual-node-enabled"
                    checked={nodeEnabled}
                    onCheckedChange={setNodeEnabled}
                  />
                  <Label htmlFor="manual-node-enabled" className="text-xs">
                    {t("proxy.sources.enabled")}
                  </Label>
                </div>
                <div className="flex items-center gap-1.5">
                  <Label htmlFor="manual-node-order" className="text-xs">
                    {t("proxy.sources.order")}
                  </Label>
                  <Input
                    id="manual-node-order"
                    type="number"
                    className="w-20 h-8"
                    value={nodeOrder}
                    onChange={(e) => setNodeOrder(e.target.value)}
                  />
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="manual-node-def">
                {t("proxy.nodes.definitionJson")}
              </Label>
              <textarea
                id="manual-node-def"
                rows={12}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs font-mono"
                value={definitionText}
                onChange={(e) => setDefinitionText(e.target.value)}
              />
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              disabled={saveMut.isPending}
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
              {t("proxy.nodes.deleteConfirmTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("proxy.nodes.deleteConfirmDesc", {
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

export default ProxyNodesPage;
