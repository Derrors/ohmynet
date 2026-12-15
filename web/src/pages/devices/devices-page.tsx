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
  Network,
  Pencil,
  Plus,
  Search,
  Smartphone,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { deviceApi } from "@/lib/device-api";
import { listDeviceLinkedSubscriptions } from "@/lib/proxy-api";
import { trafficApi } from "@/lib/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY, useManagedDevices } from "@/lib/use-devices";
import { isValidIP, normalizeIP } from "@/lib/device-ip";
import type {
  DeviceDTO,
  DeviceKind,
  DeviceUpdateInput,
} from "@/lib/traffic-types";
import { DeviceDetailDialog } from "./device-detail-dialog";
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
}: {
  deviceId: string;
  isAdmin: boolean;
}) {
  const { t } = useTranslation();
  const subsQuery = useQuery({
    queryKey: ["proxy", "device-linked-subs", deviceId],
    queryFn: () => listDeviceLinkedSubscriptions(deviceId),
    enabled: Boolean(deviceId),
    retry: false,
  });

  if (subsQuery.isLoading) {
    return <span className="text-xs text-muted-foreground">…</span>;
  }

  const items = subsQuery.data ?? [];
  if (items.length === 0) {
    return <span className="text-xs text-muted-foreground">—</span>;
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

export function DevicesPage() {
  const { t } = useTranslation();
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
  const [deleting, setDeleting] = React.useState<DeviceDTO | null>(null);
  const [merging, setMerging] = React.useState<DeviceDTO | null>(null);
  const [mergeTargetId, setMergeTargetId] = React.useState("");
  const [ignoring, setIgnoring] = React.useState<DeviceDTO | null>(null);
  const [ignoreNote, setIgnoreNote] = React.useState("");

  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<DeviceKind>("client");
  const [mac, setMac] = React.useState("");
  const [vendor, setVendor] = React.useState("");
  const [model, setModel] = React.useState("");
  const [ips, setIps] = React.useState<string[]>([]);
  const [ipDraft, setIpDraft] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [formError, setFormError] = React.useState("");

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
    setName("");
    setKind("client");
    setMac("");
    setVendor("");
    setModel("");
    setIps([]);
    setIpDraft("");
    setNotes("");
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (dev: DeviceDTO) => {
    setEditing(dev);
    setName(dev.name);
    setKind(dev.kind || "client");
    setMac(dev.mac || "");
    setVendor(dev.vendor || "");
    setModel(dev.model || "");
    setIps(Array.isArray(dev.ips) ? [...dev.ips] : []);
    setIpDraft("");
    setNotes(dev.notes || "");
    setFormError("");
    setDialogOpen(true);
  };

  const handleAddIp = () => {
    const raw = ipDraft.trim();
    if (!raw) return;
    if (!isValidIP(raw)) {
      setFormError(t("devicesPage.invalidIp"));
      return;
    }
    const normalized = normalizeIP(raw);
    if (ips.some((existing) => normalizeIP(existing) === normalized)) {
      setFormError(t("devicesPage.duplicateIp"));
      return;
    }
    setIps((prev) => [...prev, normalized]);
    setIpDraft("");
    setFormError("");
  };

  const handleRemoveIp = (target: string) => {
    setIps((prev) => prev.filter((item) => item !== target));
  };

  const createMutation = useMutation({
    mutationFn: trafficApi.createManagedDevice,
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: MANAGED_DEVICES_QUERY_KEY,
      });
      toast.success(t("devicesPage.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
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
      setFormError(err instanceof APIError ? err.message : String(err));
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
      toast.error(err instanceof APIError ? err.message : String(err));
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
      toast.error(err instanceof APIError ? err.message : String(err));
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
      setMergeTargetId("");
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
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
      setIgnoreNote("");
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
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
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError(t("devicesPage.requiredName"));
      return;
    }

    const finalIps = [...ips];
    const pendingIp = ipDraft.trim();
    if (pendingIp) {
      if (!isValidIP(pendingIp)) {
        setFormError(t("devicesPage.invalidIp"));
        return;
      }
      const norm = normalizeIP(pendingIp);
      if (!finalIps.some((existing) => normalizeIP(existing) === norm)) {
        finalIps.push(norm);
      }
    }

    setFormError("");
    const trimmedVendor = vendor.trim();
    const trimmedModel = model.trim();
    const basePayload = {
      name: trimmedName,
      kind,
      mac: mac.trim(),
      ips: finalIps,
      notes: notes.trim(),
    };

    if (editing) {
      const updateBody: DeviceUpdateInput = {
        mac: mac.trim(),
        ips: finalIps,
        notes: notes.trim(),
      };
      if (trimmedName !== (editing.name || "").trim()) {
        updateBody.name = trimmedName;
      }
      if (kind !== editing.kind) {
        updateBody.kind = kind;
      }
      if (trimmedVendor !== (editing.vendor || "").trim()) {
        updateBody.vendor = trimmedVendor;
      }
      if (trimmedModel !== (editing.model || "").trim()) {
        updateBody.model = trimmedModel;
      }
      updateMutation.mutate({ id: editing.id, body: updateBody });
    } else {
      createMutation.mutate({
        ...basePayload,
        vendor: trimmedVendor,
        model: trimmedModel,
      });
    }
  };

  const isSaving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Smartphone className="w-6 h-6 text-primary" />
            {t("devicesPage.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("devicesPage.description")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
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
        </div>
      </div>

      {/* IPv6 隐私地址与只读权限提示 */}
      <div className="flex items-start gap-2.5 rounded-xl border border-border/60 bg-muted/40 px-4 py-3 text-xs text-muted-foreground">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-primary" />
        <div className="space-y-1">
          <p>{t("devicesPage.ipv6Note")}</p>
          {!isAdmin && (
            <p className="text-foreground/80 font-medium">
              {t("devicesPage.readOnlyHint")}
            </p>
          )}
        </div>
      </div>

      {/* 有流量但邻居表中不存在的 IP 提示（M5 §3.1 #4） */}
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
              <p className="py-8 text-center text-sm text-muted-foreground">
                {t("devicesPage.ignored.empty")}
              </p>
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
              <CardDescription>
                {activeTab === "pending"
                  ? t("devicesPage.pending.description")
                  : t("devicesPage.description")}
              </CardDescription>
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
                {error instanceof Error ? error.message : String(error)}
              </div>
            ) : filteredDevices.length === 0 ? (
              <div className="py-12 text-center space-y-2">
                <Smartphone className="w-10 h-10 mx-auto text-muted-foreground/40" />
                <p className="text-sm font-medium">
                  {activeTab === "pending"
                    ? t("devicesPage.pending.empty")
                    : t("devicesPage.empty")}
                </p>
                <p className="text-xs text-muted-foreground max-w-md mx-auto">
                  {t("devicesPage.emptyHint")}
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("devicesPage.name")}</TableHead>
                      <TableHead>{t("devicesPage.kind")}</TableHead>
                      <TableHead>{t("devicesPage.ips")}</TableHead>
                      <TableHead>MAC</TableHead>
                      <TableHead>
                        {t("devicesPage.linkedSubscriptions")}
                      </TableHead>
                      <TableHead>{t("devicesPage.notes")}</TableHead>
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
                                  className="text-[10px] border-amber-500 text-amber-600 px-1 py-0"
                                  title={t(
                                    "devicesPage.detail.randomizedMacHint",
                                  )}
                                >
                                  {t("devicesPage.randomizedBadge")}
                                </Badge>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="max-w-[240px]">
                            <DeviceLinkedSubscriptionsCell
                              deviceId={dev.id}
                              isAdmin={isAdmin}
                            />
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground max-w-[220px] truncate">
                            {dev.notes || "—"}
                          </TableCell>
                          <TableCell className="text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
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

                              {activeTab === "pending" && isAdmin ? (
                                <>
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
                                    onClick={() => {
                                      setMerging(dev);
                                      setMergeTargetId(
                                        confirmedDevices[0]?.id ?? "",
                                      );
                                    }}
                                  >
                                    <GitMerge className="w-3.5 h-3.5" />
                                    {t("devicesPage.pending.merge")}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 px-2 text-xs gap-1 text-destructive"
                                    onClick={() => {
                                      setIgnoring(dev);
                                      setIgnoreNote("");
                                    }}
                                  >
                                    <Ban className="w-3.5 h-3.5" />
                                    {t("devicesPage.pending.ignore")}
                                  </Button>
                                </>
                              ) : (
                                <>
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
                                  {isAdmin && (
                                    <>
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
                                        variant="ghost"
                                        size="icon"
                                        className="h-8 w-8 text-destructive hover:text-destructive"
                                        onClick={() => setDeleting(dev)}
                                        aria-label={t("devicesPage.delete")}
                                      >
                                        <Trash2 className="w-3.5 h-3.5" />
                                      </Button>
                                    </>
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
            )}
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

      {/* 新建 / 编辑设备弹窗 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleSubmit}>
            <DialogHeader>
              <DialogTitle>
                {editing
                  ? t("devicesPage.editTitle")
                  : t("devicesPage.createTitle")}
              </DialogTitle>
              <DialogDescription>
                {t("devicesPage.description")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4 py-4">
              <div className="space-y-1.5">
                <Label htmlFor="device-name">{t("devicesPage.name")}</Label>
                <Input
                  id="device-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("devicesPage.namePlaceholder")}
                  required
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label>{t("devicesPage.kind")}</Label>
                  <Select
                    value={kind}
                    onValueChange={(v) => setKind(v as DeviceKind)}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {allowedKinds.map((k) => (
                        <SelectItem key={k} value={k}>
                          {t(`devicesPage.kinds.${k}`, { defaultValue: k })}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="device-mac">{t("devicesPage.mac")}</Label>
                  <Input
                    id="device-mac"
                    value={mac}
                    onChange={(e) => setMac(e.target.value)}
                    placeholder={t("devicesPage.macPlaceholder")}
                    className="font-mono text-sm"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label htmlFor="device-vendor">
                    {t("devicesPage.vendor")}
                  </Label>
                  <Input
                    id="device-vendor"
                    value={vendor}
                    onChange={(e) => setVendor(e.target.value)}
                    placeholder={t("devicesPage.vendorPlaceholder")}
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="device-model">
                    {t("devicesPage.model")}
                  </Label>
                  <Input
                    id="device-model"
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                    placeholder={t("devicesPage.modelPlaceholder")}
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="device-ip-input">{t("devicesPage.ips")}</Label>
                <div className="flex gap-2">
                  <Input
                    id="device-ip-input"
                    value={ipDraft}
                    onChange={(e) => setIpDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddIp();
                      }
                    }}
                    placeholder={t("devicesPage.ipsPlaceholder")}
                    className="font-mono text-sm"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={handleAddIp}
                  >
                    {t("devicesPage.addIp")}
                  </Button>
                </div>
                {ips.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {ips.map((ip) => (
                      <Badge
                        key={ip}
                        variant="secondary"
                        className="font-mono text-xs gap-1 pr-1"
                      >
                        {ip}
                        <button
                          type="button"
                          onClick={() => handleRemoveIp(ip)}
                          className="rounded-full p-0.5 hover:bg-muted-foreground/20 cursor-pointer"
                          aria-label={`Remove ${ip}`}
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="device-notes">{t("devicesPage.notes")}</Label>
                <Input
                  id="device-notes"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t("devicesPage.notesPlaceholder")}
                />
              </div>

              {formError && (
                <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                  {formError}
                </div>
              )}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={isSaving}
              >
                {t("devicesPage.cancel")}
              </Button>
              <Button type="submit" disabled={isSaving}>
                {isSaving ? t("devicesPage.saving") : t("devicesPage.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* 合并待确认设备弹窗 */}
      <Dialog
        open={Boolean(merging)}
        onOpenChange={(open) => {
          if (!open) setMerging(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("devicesPage.pending.mergeTitle")}</DialogTitle>
            <DialogDescription>
              {t("devicesPage.pending.mergeDesc", {
                name: merging?.name ?? "",
              })}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label>{t("devicesPage.pending.mergeTarget")}</Label>
            <Select value={mergeTargetId} onValueChange={setMergeTargetId}>
              <SelectTrigger>
                <SelectValue
                  placeholder={t("devicesPage.pending.mergeTargetPlaceholder")}
                />
              </SelectTrigger>
              <SelectContent>
                {confirmedDevices.map((d) => (
                  <SelectItem key={d.id} value={d.id}>
                    {d.name} {d.mac ? `(${d.mac})` : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setMerging(null)}>
              {t("devicesPage.cancel")}
            </Button>
            <Button
              disabled={!mergeTargetId || mergeMutation.isPending}
              onClick={() => {
                if (merging && mergeTargetId) {
                  mergeMutation.mutate({
                    sourceId: merging.id,
                    targetId: mergeTargetId,
                  });
                }
              }}
            >
              {t("devicesPage.pending.mergeConfirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 忽略待确认设备弹窗 */}
      <Dialog
        open={Boolean(ignoring)}
        onOpenChange={(open) => {
          if (!open) setIgnoring(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("devicesPage.pending.ignoreTitle")}</DialogTitle>
            <DialogDescription>
              {t("devicesPage.pending.ignoreDesc", {
                mac: ignoring?.mac ?? "",
              })}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="ignore-note">{t("devicesPage.notes")}</Label>
            <Input
              id="ignore-note"
              value={ignoreNote}
              onChange={(e) => setIgnoreNote(e.target.value)}
              placeholder={t("devicesPage.pending.ignoreNotePlaceholder")}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIgnoring(null)}>
              {t("devicesPage.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={ignoreMutation.isPending}
              onClick={() => {
                if (ignoring) {
                  ignoreMutation.mutate({
                    id: ignoring.id,
                    note: ignoreNote.trim(),
                  });
                }
              }}
            >
              {t("devicesPage.pending.ignoreConfirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认框 */}
      <AlertDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("devicesPage.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("devicesPage.deleteDesc", { name: deleting?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("devicesPage.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => deleting && deleteMutation.mutate(deleting.id)}
            >
              {t("devicesPage.deleteConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default DevicesPage;
