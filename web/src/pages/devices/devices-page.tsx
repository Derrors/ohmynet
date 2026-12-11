import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Info,
  Link2,
  Loader2,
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
import { listDeviceLinkedSubscriptions } from "@/lib/proxy-api";
import { trafficApi } from "@/lib/traffic-api";
import { MANAGED_DEVICES_QUERY_KEY, useManagedDevices } from "@/lib/use-devices";
import { isValidIP, normalizeIP } from "@/lib/device-ip";
import type { DeviceDTO, DeviceKind } from "@/lib/traffic-types";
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

export function DevicesPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const { devices, allowedKinds, isLoading, error } = useManagedDevices(true);
  const [search, setSearch] = React.useState("");

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<DeviceDTO | null>(null);
  const [deleting, setDeleting] = React.useState<DeviceDTO | null>(null);

  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<DeviceKind>("client");
  const [mac, setMac] = React.useState("");
  const [ips, setIps] = React.useState<string[]>([]);
  const [ipDraft, setIpDraft] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [formError, setFormError] = React.useState("");

  const filteredDevices = React.useMemo(() => {
    const q = search.trim();
    if (!q) return devices;
    const lower = q.toLowerCase();
    const normQ = normalizeIP(q);
    return devices.filter((dev) => {
      if (dev.name.toLowerCase().includes(lower)) return true;
      if (dev.mac && dev.mac.toLowerCase().includes(lower)) return true;
      if (dev.notes && dev.notes.toLowerCase().includes(lower)) return true;
      return dev.ips.some((ip) => {
        if (ip.toLowerCase().includes(lower)) return true;
        if (normQ && normalizeIP(ip) === normQ) return true;
        return false;
      });
    });
  }, [devices, search]);

  const openCreate = () => {
    setEditing(null);
    setName("");
    setKind("client");
    setMac("");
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

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError(t("devicesPage.requiredName"));
      return;
    }

    // 如果输入框中还有未点击“添加”的 IP，顺手校验并合并，避免用户漏点添加按钮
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
    const payload = {
      name: trimmedName,
      kind,
      mac: mac.trim(),
      ips: finalIps,
      notes: notes.trim(),
    };

    if (editing) {
      updateMutation.mutate({ id: editing.id, body: payload });
    } else {
      createMutation.mutate(payload);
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

        <div className="flex items-center gap-2">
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

      {/* IPv6 privacy address notice (M2b §4.4) */}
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

      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4">
          <div>
            <CardTitle className="text-base">
              {t("devicesPage.title")} ({filteredDevices.length})
            </CardTitle>
            <CardDescription>{t("devicesPage.description")}</CardDescription>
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
              <p className="text-sm font-medium">{t("devicesPage.empty")}</p>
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
                    <TableHead>{t("devicesPage.linkedSubscriptions")}</TableHead>
                    <TableHead>{t("devicesPage.notes")}</TableHead>
                    <TableHead className="text-right">
                      {t("devicesPage.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredDevices.map((dev) => {
                    const trafficHref =
                      dev.ips.length > 0
                        ? `/traffic/devices?ip=${encodeURIComponent(dev.ips[0])}`
                        : "/traffic/devices";
                    return (
                      <TableRow key={dev.id}>
                        <TableCell className="font-medium whitespace-nowrap">
                          {dev.name}
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary" className="text-xs">
                            {t(`devicesPage.kinds.${dev.kind}`, {
                              defaultValue: dev.kind,
                            })}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          {dev.ips.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {dev.ips.map((ip) => (
                                <Badge
                                  key={ip}
                                  variant="outline"
                                  className="font-mono text-[11px]"
                                >
                                  {ip}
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
                          {dev.mac || "—"}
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
                                  aria-label={t("devicesPage.edit")}
                                  onClick={() => openEdit(dev)}
                                >
                                  <Pencil className="w-3.5 h-3.5" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-8 w-8 text-destructive hover:text-destructive"
                                  aria-label={t("devicesPage.deleteConfirm")}
                                  onClick={() => setDeleting(dev)}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </Button>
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

      {/* Create / Edit Dialog (Admin only) */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleSubmit} className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {editing ? t("devicesPage.edit") : t("devicesPage.create")}
              </DialogTitle>
              <DialogDescription>
                {t("devicesPage.description")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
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

      {/* Delete Confirmation */}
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
              onClick={() => {
                if (deleting) {
                  deleteMutation.mutate(deleting.id);
                }
              }}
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
