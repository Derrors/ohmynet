import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  Ban,
  Check,
  Eye,
  GitMerge,
  Info,
  Link2,
  Loader2,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Radio,
  Search,
  Smartphone,
  Trash2,
} from "lucide-react";
import { EmptyState } from "@/components/common/empty-state";
import { PageHeader } from "@/components/layout/page-header";
import { toast } from "sonner";
import { formatApiError } from "@/lib/format-api-error";
import { useAuth } from "@/lib/auth";
import { deviceApi, type TopologyNodeDTO } from "@/lib/api/device-api";
import { listDeviceLinkedSubscriptions } from "@/lib/api/proxy-subscription-api";
import { trafficApi } from "@/lib/api/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY, useManagedDevices } from "@/lib/hooks/use-devices";
import { normalizeIP } from "@/lib/device-ip";
import { isDeviceOnline } from "@/lib/device-status";
import { cn, formatTimestamp, parseApiTimestamp } from "@/lib/utils";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import { DeviceDetailDialog } from "./device-detail-dialog";
import {
  DeviceDeleteAlertDialog,
  DeviceFormDialog,
  type DeviceFormInitialDraft,
  DeviceIgnoreDialog,
  DeviceMergeDialog,
} from "./device-action-dialogs";
import { DeviceCardList } from "./device-card-list";
import { DeviceNameQuickEditCell } from "./device-quick-edit-popover";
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
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

function DeviceLinkedSubscriptionsCell({
  deviceId,
  isAdmin,
  hideWhenEmpty = false,
}: {
  deviceId: string;
  isAdmin: boolean;
  hideWhenEmpty?: boolean;
}) {
  const { t } = useTranslation();
  const subsQuery = useQuery({
    queryKey: ["proxy", "device-linked-subs", deviceId],
    queryFn: () => listDeviceLinkedSubscriptions(deviceId),
    enabled: Boolean(deviceId),
    retry: false,
  });

  if (subsQuery.isLoading) {
    return hideWhenEmpty ? null : (
      <span className="text-xs text-muted-foreground">…</span>
    );
  }

  const items = subsQuery.data ?? [];
  if (items.length === 0) {
    return hideWhenEmpty ? null : (
      <span className="text-xs text-muted-foreground">—</span>
    );
  }

  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((sub) => {
        const badgeContent = (
          <Badge
            variant={sub.enabled ? "outline" : "secondary"}
            className="text-[11px] gap-1 font-normal"
          >
            <Link2 className="w-3 h-3 shrink-0" />
            <span className="font-medium">{sub.name}</span>
            <span className="font-mono text-[10px] text-muted-foreground">
              {sub.token_prefix}…
            </span>
            {!sub.enabled && (
              <span className="text-[10px] text-muted-foreground">
                ({t("common.disabled")})
              </span>
            )}
          </Badge>
        );
        return isAdmin ? (
          <Link
            key={sub.id}
            to={`/proxy/subscriptions?instance=${encodeURIComponent(sub.instance)}`}
            title={t("devicesPage.linkedSubsTooltip", {
              instance: sub.instance_name || sub.instance,
              count: sub.fetch_count,
            })}
            className="hover:opacity-80 transition-opacity"
          >
            {badgeContent}
          </Link>
        ) : (
          <span
            key={sub.id}
            title={t("devicesPage.linkedSubsTooltip", {
              instance: sub.instance_name || sub.instance,
              count: sub.fetch_count,
            })}
          >
            {badgeContent}
          </span>
        );
      })}
    </div>
  );
}

type DeviceTabKey = "confirmed" | "pending" | "ignored";

/** 根据双重 NAT 下路由器的私网 WAN IPv4 推测上游光猫管理地址（如 192.168.1.2 -> 192.168.1.1）。 */
function inferSuggestedOntIP(
  natType?: string,
  nodes?: TopologyNodeDTO[],
): string {
  if (natType !== "double_nat" || !nodes) return "";
  const routerNode = nodes.find((n) => n.role === "router");
  const rawWan =
    typeof routerNode?.meta?.wan_ipv4 === "string"
      ? routerNode.meta.wan_ipv4.trim()
      : "";
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(rawWan);
  if (!m) return "";
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return "";
  const isRFC1918 =
    a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  if (!isRFC1918) return "";
  return `${a}.${b}.${c}.1`;
}

function DevicesPage() {
  const { t, i18n } = useTranslation();
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const { devices, allowedKinds, unmatchedTrafficIPs, isLoading, error } =
    useManagedDevices(true);

  const [activeTab, setActiveTab] = React.useState<DeviceTabKey>("confirmed");
  const [search, setSearch] = React.useState("");

  const [detailId, setDetailId] = React.useState<string | null>(null);
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<DeviceDTO | null>(null);
  const [initialDraft, setInitialDraft] =
    React.useState<DeviceFormInitialDraft | null>(null);
  const [deleting, setDeleting] = React.useState<DeviceDTO | null>(null);
  const [merging, setMerging] = React.useState<DeviceDTO | null>(null);
  const [ignoring, setIgnoring] = React.useState<DeviceDTO | null>(null);
  const [formError, setFormError] = React.useState("");

  const hasONT = React.useMemo(
    () => devices.some((d) => d.kind === "ont"),
    [devices],
  );

  const topologyQuery = useQuery({
    queryKey: ["devices", "topology"],
    queryFn: () => deviceApi.getTopology(),
    enabled: isAdmin && !isLoading && !hasONT,
    retry: false,
  });

  const suggestedOntIP = React.useMemo(
    () =>
      inferSuggestedOntIP(
        topologyQuery.data?.nat_type,
        topologyQuery.data?.nodes,
      ),
    [topologyQuery.data],
  );

  const ignoredQuery = useQuery({
    queryKey: ["devices", "ignored-macs"],
    queryFn: () => deviceApi.listIgnoredMACs(),
    enabled: activeTab === "ignored",
    retry: false,
  });

  const confirmedDevices = React.useMemo(
    () => devices.filter((d) => d.confirmed !== false),
    [devices],
  );
  const pendingDevices = React.useMemo(
    () => devices.filter((d) => d.confirmed === false),
    [devices],
  );

  const activeList =
    activeTab === "pending" ? pendingDevices : confirmedDevices;

  const filteredDevices = React.useMemo(() => {
    const q = search.trim();
    if (!q) return activeList;
    const lower = q.toLowerCase();
    const normQ = normalizeIP(q);
    return activeList.filter((dev) => {
      if (dev.name.toLowerCase().includes(lower)) return true;
      if (dev.mac && dev.mac.toLowerCase().includes(lower)) return true;
      if (dev.vendor && dev.vendor.toLowerCase().includes(lower)) return true;
      if (dev.model && dev.model.toLowerCase().includes(lower)) return true;
      if (dev.hostname && dev.hostname.toLowerCase().includes(lower))
        return true;
      if (dev.notes && dev.notes.toLowerCase().includes(lower)) return true;
      const allIPs = [
        ...(dev.ips || []),
        ...(dev.discovered_ips || []).map((d) => d.ip),
      ];
      return allIPs.some((ip) => {
        if (ip.toLowerCase().includes(lower)) return true;
        if (normQ && normalizeIP(ip) === normQ) return true;
        return false;
      });
    });
  }, [activeList, search]);

  const detailDevice = React.useMemo(
    () => devices.find((d) => d.id === detailId) ?? null,
    [devices, detailId],
  );

  const openCreate = () => {
    setEditing(null);
    setInitialDraft(null);
    setFormError("");
    setDialogOpen(true);
  };

  const openCreateONT = () => {
    setEditing(null);
    setInitialDraft({
      name: t("devicesPage.ontQuickAddDefaultName"),
      kind: "ont",
      ips: suggestedOntIP ? [suggestedOntIP] : [],
    });
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (dev: DeviceDTO) => {
    setEditing(dev);
    setInitialDraft(null);
    setFormError("");
    setDialogOpen(true);
  };

  const createMutation = useMutation({
    mutationFn: trafficApi.createManagedDevice,
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      void queryClient.invalidateQueries({
        queryKey: ["devices", "topology"],
      });
      toast.success(t("devicesPage.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      body,
    }: {
      id: string;
      body: Parameters<typeof trafficApi.updateManagedDevice>[1];
    }) => trafficApi.updateManagedDevice(id, body),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.updatedToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => trafficApi.deleteManagedDevice(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.deletedToast"));
      setDeleting(null);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const confirmMutation = useMutation({
    mutationFn: (id: string) => deviceApi.confirmDevice(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.pending.confirmedToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const mergeMutation = useMutation({
    mutationFn: ({
      sourceId,
      targetId,
    }: {
      sourceId: string;
      targetId: string;
    }) => deviceApi.mergeDevice(sourceId, targetId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.pending.mergedToast"));
      setMerging(null);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const ignoreMutation = useMutation({
    mutationFn: ({ id, note }: { id: string; note: string }) =>
      deviceApi.ignoreDevice(id, note),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      void queryClient.invalidateQueries({
        queryKey: ["devices", "ignored-macs"],
      });
      toast.success(t("devicesPage.pending.ignoredToast"));
      setIgnoring(null);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const unignoreMutation = useMutation({
    mutationFn: (id: string) => deviceApi.removeIgnoredMAC(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["devices", "ignored-macs"],
      });
      toast.success(t("devicesPage.ignored.removedToast"));
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const isSaving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("devicesPage.title")}
        description={t("devicesPage.description")}
        icon={<Smartphone />}
        actions={
          <>
            <Button asChild variant="outline" size="sm">
              <Link to="/devices/topology" className="gap-1.5">
                <Network className="w-4 h-4" />
                {t("nav.devicesSub.topology")}
              </Link>
            </Button>
            <Button asChild variant="outline" size="sm">
              <Link to="/traffic/devices" className="gap-1.5">
                <Activity className="w-4 h-4" />
                {t("devicesPage.viewTraffic")}
              </Link>
            </Button>
            {isAdmin && (
              <Button size="sm" onClick={openCreate} className="gap-1.5">
                <Plus className="w-4 h-4" />
                {t("devicesPage.create")}
              </Button>
            )}
          </>
        }
      />

      {/* IPv6 隐私地址、跨网段光猫/交换机说明与只读权限提示 */}
      <div className="flex items-start gap-2.5 rounded-xl border border-border/60 bg-muted/40 px-4 py-3 text-xs text-muted-foreground">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-primary" />
        <div className="space-y-1.5 flex-1">
          <p>{t("devicesPage.ipv6Note")}</p>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p>
              {t("devicesPage.discoveryCoverageNote")}{" "}
              {isAdmin && (
                <Link
                  to="/settings/discovery"
                  className="text-primary hover:underline font-medium"
                >
                  {t("devicesPage.openDiscoverySettings")}
                </Link>
              )}
            </p>
            {isAdmin && !isLoading && !hasONT && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={openCreateONT}
                className="h-7 text-xs gap-1 shrink-0"
              >
                <Radio className="w-3.5 h-3.5" />
                {suggestedOntIP
                  ? t("devicesPage.quickAddOntWithIp", { ip: suggestedOntIP })
                  : t("devicesPage.quickAddOnt")}
              </Button>
            )}
          </div>
          {!isAdmin && (
            <p className="text-foreground/80 font-medium">
              {t("devicesPage.readOnlyHint")}
            </p>
          )}
        </div>
      </div>

      {/* 有流量但邻居表中不存在的 IP 提示 */}
      {unmatchedTrafficIPs.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
          <div className="space-y-1">
            <div className="font-medium text-amber-700 dark:text-amber-300">
              {t("devicesPage.unmatchedTrafficHint", {
                count: unmatchedTrafficIPs.length,
              })}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {unmatchedTrafficIPs.slice(0, 12).map((uip) => (
                <Badge
                  key={uip}
                  variant="outline"
                  className="font-mono text-[11px]"
                >
                  {uip}
                </Badge>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 页签切换：已确认设备 / 待确认设备 / 忽略 MAC */}
      <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
        <button
          type="button"
          onClick={() => setActiveTab("confirmed")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-all cursor-pointer ${
            activeTab === "confirmed"
              ? "bg-card text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <span>{t("devicesPage.tabs.confirmed")}</span>
          <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
            {confirmedDevices.length}
          </Badge>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab("pending")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-all cursor-pointer ${
            activeTab === "pending"
              ? "bg-card text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <span>{t("devicesPage.tabs.pending")}</span>
          {pendingDevices.length > 0 && (
            <Badge
              variant="outline"
              className="text-[10px] px-1.5 py-0 border-amber-500 text-amber-600"
            >
              {pendingDevices.length}
            </Badge>
          )}
        </button>
        <button
          type="button"
          onClick={() => setActiveTab("ignored")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-all cursor-pointer ${
            activeTab === "ignored"
              ? "bg-card text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground"
          }`}
        >
          <span>{t("devicesPage.tabs.ignored")}</span>
        </button>
      </div>

      {activeTab === "ignored" ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {t("devicesPage.ignored.title")}
            </CardTitle>
            <CardDescription>
              {t("devicesPage.ignored.description")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {ignoredQuery.isLoading ? (
              <div className="py-10 flex items-center justify-center text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" />
              </div>
            ) : (ignoredQuery.data?.items ?? []).length === 0 ? (
              <EmptyState
                icon={<Smartphone strokeWidth={1.6} />}
                title={t("devicesPage.ignored.empty")}
              />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>MAC</TableHead>
                    <TableHead>{t("devicesPage.notes")}</TableHead>
                    <TableHead className="text-right">
                      {t("devicesPage.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(ignoredQuery.data?.items ?? []).map((item) => (
                    <TableRow key={item.id}>
                      <TableCell className="font-mono text-xs">
                        {item.mac}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {item.note || "—"}
                      </TableCell>
                      <TableCell className="text-right">
                        {isAdmin && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 text-xs"
                            disabled={unignoreMutation.isPending}
                            onClick={() => unignoreMutation.mutate(item.id)}
                          >
                            {t("devicesPage.ignored.remove")}
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4">
            <div>
              <CardTitle className="text-base">
                {activeTab === "pending"
                  ? `${t("devicesPage.tabs.pending")} (${filteredDevices.length})`
                  : `${t("devicesPage.title")} (${filteredDevices.length})`}
              </CardTitle>
              {activeTab === "pending" && (
                <CardDescription>
                  {t("devicesPage.pending.description")}
                </CardDescription>
              )}
            </div>
            <div className="relative w-full sm:w-72">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("devicesPage.searchPlaceholder")}
                className="pl-9 h-9"
              />
            </div>
          </CardHeader>

          <CardContent>
            {isLoading ? (
              <div className="py-12 flex items-center justify-center text-muted-foreground gap-2">
                <Loader2 className="w-4 h-4 animate-spin" />
                <span className="text-sm">{t("app.loading")}</span>
              </div>
            ) : error ? (
              <div className="py-8 text-center text-sm text-destructive">
                {formatApiError(t, error)}
              </div>
            ) : filteredDevices.length === 0 ? (
              <EmptyState
                icon={<Smartphone strokeWidth={1.6} />}
                title={
                  activeTab === "pending"
                    ? t("devicesPage.pending.empty")
                    : t("devicesPage.empty")
                }
                description={
                  activeTab === "pending"
                    ? t("devicesPage.pending.description")
                    : t("devicesPage.emptyHint")
                }
              />
            ) : (() => {
              const hasNotes = filteredDevices.some(
                (d) => (d.notes ?? "").trim().length > 0,
              );
              const nowMs = Date.now();
              return (
              <>
                <DeviceCardList
                  devices={filteredDevices}
                  activeTab={activeTab === "pending" ? "pending" : "confirmed"}
                  isAdmin={isAdmin}
                  nowMs={nowMs}
                  locale={locale}
                  confirmPending={confirmMutation.isPending}
                  renderLinkedSubscriptions={(dev) => (
                    <DeviceLinkedSubscriptionsCell
                      deviceId={dev.id}
                      isAdmin={isAdmin}
                      hideWhenEmpty
                    />
                  )}
                  onOpenDetail={(id) => setDetailId(id)}
                  onOpenEdit={openEdit}
                  onDelete={(dev) => setDeleting(dev)}
                  onConfirm={(id) => confirmMutation.mutate(id)}
                  onMerge={(dev) => setMerging(dev)}
                  onIgnore={(dev) => setIgnoring(dev)}
                />
                <div
                  data-testid="device-table-wrapper"
                  className="hidden lg:block overflow-x-auto"
                >
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("devicesPage.name")}</TableHead>
                      <TableHead>{t("devicesPage.kind")}</TableHead>
                      <TableHead>{t("devicesPage.ips")}</TableHead>
                      <TableHead>MAC</TableHead>
                      <TableHead>{t("devicesPage.status")}</TableHead>
                      <TableHead>
                        {t("devicesPage.linkedSubscriptions")}
                      </TableHead>
                      {hasNotes && (
                        <TableHead>{t("devicesPage.notes")}</TableHead>
                      )}
                      <TableHead className="text-right">
                        {t("devicesPage.actions")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredDevices.map((dev) => {
                      const firstIP =
                        dev.ips[0] || dev.discovered_ips?.[0]?.ip || "";
                      const trafficHref = firstIP
                        ? `/traffic/devices?ip=${encodeURIComponent(firstIP)}`
                        : "/traffic/devices";
                      const discIPs = dev.discovered_ips ?? [];
                      const online = isDeviceOnline(dev, nowMs);
                      const parsedLastSeen = dev.last_seen
                        ? parseApiTimestamp(dev.last_seen)
                        : null;
                      const hasValidLastSeen = Boolean(
                        parsedLastSeen &&
                          Number.isFinite(parsedLastSeen.getTime()),
                      );
                      const lastSeenText = hasValidLastSeen
                        ? formatTimestamp(parsedLastSeen!.toISOString(), locale)
                        : "—";
                      return (
                        <TableRow key={dev.id}>
                          <TableCell className="font-medium whitespace-nowrap">
                            <DeviceNameQuickEditCell
                              device={dev}
                              isAdmin={isAdmin}
                              onOpenDetail={(id) => setDetailId(id)}
                              onOpenFullEdit={openEdit}
                            />
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary" className="text-xs">
                              {t(`devicesPage.kinds.${dev.kind}`, {
                                defaultValue: dev.kind,
                              })}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            {dev.ips.length > 0 || discIPs.length > 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {dev.ips.map((ip) => (
                                  <Badge
                                    key={`m-${ip}`}
                                    variant="outline"
                                    className="font-mono text-[11px]"
                                  >
                                    {ip}
                                  </Badge>
                                ))}
                                {discIPs.map((dip) => (
                                  <Badge
                                    key={`d-${dip.ip}`}
                                    variant="secondary"
                                    className="font-mono text-[11px]"
                                    title={dip.sources.join(", ")}
                                  >
                                    {dip.ip}
                                  </Badge>
                                ))}
                              </div>
                            ) : (
                              <span className="text-xs text-muted-foreground">
                                —
                              </span>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <span>{dev.mac || "—"}</span>
                              {dev.mac_randomized && (
                                <Badge
                                  variant="outline"
                                  className="border-border bg-muted px-1 py-0 text-[10px] font-medium text-muted-foreground"
                                  title={t(
                                    "devicesPage.detail.randomizedMacHint",
                                  )}
                                >
                                  {t("devicesPage.randomizedBadge")}
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <div className="flex flex-col gap-0.5">
                              <span
                                className={cn(
                                  "inline-flex items-center gap-1.5 text-xs font-semibold",
                                  online
                                    ? "text-success-strong"
                                    : "text-muted-foreground",
                                )}
                              >
                                <span
                                  className={cn(
                                    "h-2 w-2 shrink-0 rounded-full",
                                    online ? "bg-success" : "bg-faint",
                                  )}
                                />
                                {online
                                  ? t("devicesPage.statusOnline")
                                  : t("devicesPage.statusOffline")}
                              </span>
                              <span
                                className="font-mono text-[11px] tabular-nums text-muted-foreground truncate max-w-[132px]"
                                title={
                                  hasValidLastSeen ? lastSeenText : undefined
                                }
                              >
                                {lastSeenText}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className="max-w-[240px]">
                            <DeviceLinkedSubscriptionsCell
                              deviceId={dev.id}
                              isAdmin={isAdmin}
                            />
                          </TableCell>
                          {hasNotes && (
                            <TableCell className="text-xs text-muted-foreground max-w-[220px] truncate">
                              {dev.notes || "—"}
                            </TableCell>
                          )}
                          <TableCell className="text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1">
                              {activeTab === "pending" && isAdmin ? (
                                <>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1"
                                    onClick={() => setDetailId(dev.id)}
                                    aria-label={t("devicesPage.detail.open")}
                                  >
                                    <Eye className="w-3.5 h-3.5" />
                                    {t("devicesPage.detail.open")}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="icon"
                                    className="h-8 w-8"
                                    onClick={() => openEdit(dev)}
                                    aria-label={t("devicesPage.edit")}
                                  >
                                    <Pencil className="w-3.5 h-3.5" />
                                  </Button>
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1"
                                    disabled={confirmMutation.isPending}
                                    onClick={() =>
                                      confirmMutation.mutate(dev.id)
                                    }
                                  >
                                    <Check className="w-3.5 h-3.5" />
                                    {t("devicesPage.pending.confirm")}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1"
                                    onClick={() => setMerging(dev)}
                                  >
                                    <GitMerge className="w-3.5 h-3.5" />
                                    {t("devicesPage.pending.merge")}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1 text-destructive"
                                    onClick={() => setIgnoring(dev)}
                                  >
                                    <Ban className="w-3.5 h-3.5" />
                                    {t("devicesPage.pending.ignore")}
                                  </Button>
                                </>
                              ) : (
                                <>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1 text-brand-700 dark:text-brand-400 font-semibold"
                                    onClick={() => setDetailId(dev.id)}
                                    aria-label={t("devicesPage.detail.open")}
                                  >
                                    <Eye className="w-3.5 h-3.5" />
                                    {t("devicesPage.detail.open")}
                                  </Button>
                                  {isAdmin ? (
                                    <DropdownMenu>
                                      <DropdownMenuTrigger asChild>
                                        <Button
                                          variant="ghost"
                                          size="icon"
                                          className="h-8 w-8"
                                          aria-label={t("devicesPage.actions")}
                                        >
                                          <MoreHorizontal className="w-4 h-4" />
                                        </Button>
                                      </DropdownMenuTrigger>
                                      <DropdownMenuContent
                                        align="end"
                                        className="w-44"
                                      >
                                        <DropdownMenuItem asChild>
                                          <Link to={trafficHref}>
                                            <Activity className="w-4 h-4" />
                                            {t("devicesPage.viewTraffic")}
                                          </Link>
                                        </DropdownMenuItem>
                                        <DropdownMenuItem
                                          onClick={() => openEdit(dev)}
                                        >
                                          <Pencil className="w-4 h-4" />
                                          {t("devicesPage.edit")}
                                        </DropdownMenuItem>
                                        <DropdownMenuSeparator />
                                        <DropdownMenuItem
                                          variant="destructive"
                                          onClick={() => setDeleting(dev)}
                                        >
                                          <Trash2 className="w-4 h-4" />
                                          {t("devicesPage.delete")}
                                        </DropdownMenuItem>
                                      </DropdownMenuContent>
                                    </DropdownMenu>
                                  ) : (
                                    <Button
                                      asChild
                                      variant="ghost"
                                      size="sm"
                                      className="h-8 px-2 text-xs gap-1"
                                    >
                                      <Link to={trafficHref}>
                                        <Activity className="w-3.5 h-3.5" />
                                        {t("devicesPage.viewTraffic")}
                                      </Link>
                                    </Button>
                                  )}
                                </>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
                </div>
              </>
              );
            })()}
          </CardContent>
        </Card>
      )}

      {/* 设备详情弹窗（含发现 IP、主机名建议、观测记录与光猫状态卡片/配置） */}
      <DeviceDetailDialog
        device={detailDevice}
        open={Boolean(detailDevice)}
        onOpenChange={(open) => {
          if (!open) setDetailId(null);
        }}
        isAdmin={isAdmin}
        onEdit={openEdit}
      />

      <DeviceFormDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        editing={editing}
        initialDraft={initialDraft}
        allowedKinds={allowedKinds}
        isSaving={isSaving}
        submitError={formError}
        onClearSubmitError={() => setFormError("")}
        onCreate={(payload) => createMutation.mutate(payload)}
        onUpdate={(id, body) => updateMutation.mutate({ id, body })}
      />

      <DeviceMergeDialog
        merging={merging}
        confirmedDevices={confirmedDevices}
        isPending={mergeMutation.isPending}
        onClose={() => setMerging(null)}
        onConfirm={(sourceId, targetId) =>
          mergeMutation.mutate({ sourceId, targetId })
        }
      />

      <DeviceIgnoreDialog
        ignoring={ignoring}
        isPending={ignoreMutation.isPending}
        onClose={() => setIgnoring(null)}
        onConfirm={(id, note) => ignoreMutation.mutate({ id, note })}
      />

      <DeviceDeleteAlertDialog
        deleting={deleting}
        onClose={() => setDeleting(null)}
        onConfirm={(id) => deleteMutation.mutate(id)}
      />
    </div>
  );
}

export default DevicesPage;
