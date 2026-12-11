import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  exposureApi,
  type ServiceDTO,
  type ServiceInput,
} from "@/lib/exposure-api";
import { useManagedDevices } from "@/lib/use-devices";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

interface ServiceFormState {
  name: string;
  device: string;
  scheme: "http" | "https";
  host: string;
  port: string;
  upstream_tls_skip_verify: boolean;
  note: string;
}

const EMPTY_FORM: ServiceFormState = {
  name: "",
  device: "",
  scheme: "http",
  host: "",
  port: "8080",
  upstream_tls_skip_verify: false,
  note: "",
};

const NO_DEVICE_VALUE = "__none__";

export function ServicesPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const queryClient = useQueryClient();

  const {
    data: servicesRes,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: ["exposure", "services"],
    queryFn: () => exposureApi.listServices(),
  });
  const services = servicesRes?.items ?? [];

  const { devices } = useManagedDevices(true);

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<ServiceDTO | null>(null);
  const [form, setForm] = React.useState<ServiceFormState>(EMPTY_FORM);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<ServiceDTO | null>(
    null,
  );

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setFormError(null);
    setDialogOpen(true);
  };

  const openEdit = (svc: ServiceDTO) => {
    setEditing(svc);
    setForm({
      name: svc.name,
      device: svc.device ?? "",
      scheme: svc.scheme === "https" ? "https" : "http",
      host: svc.host,
      port: String(svc.port),
      upstream_tls_skip_verify: svc.upstream_tls_skip_verify,
      note: svc.note ?? "",
    });
    setFormError(null);
    setDialogOpen(true);
  };

  const saveMutation = useMutation({
    mutationFn: async (input: ServiceInput) => {
      if (editing) {
        return exposureApi.updateService(editing.id, input);
      }
      return exposureApi.createService(input);
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["exposure", "services"] });
      void queryClient.invalidateQueries({ queryKey: ["exposure", "list"] });
      toast.success(
        editing
          ? t("services.toasts.updated")
          : t("services.toasts.created"),
      );
      setDialogOpen(false);
    },
    onError: (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      setFormError(msg);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => exposureApi.deleteService(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["exposure", "services"] });
      toast.success(t("services.toasts.deleted"));
      setDeleteTarget(null);
    },
    onError: (err: unknown) => {
      if (err instanceof APIError && err.status === 409) {
        toast.error(err.message);
      } else {
        toast.error(err instanceof Error ? err.message : String(err));
      }
      setDeleteTarget(null);
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const name = form.name.trim();
    const host = form.host.trim();
    const port = Number.parseInt(form.port, 10);
    if (!name) {
      setFormError(t("services.errors.nameRequired"));
      return;
    }
    if (!host) {
      setFormError(t("services.errors.hostRequired"));
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setFormError(t("services.errors.portRange"));
      return;
    }
    saveMutation.mutate({
      name,
      device: form.device || undefined,
      scheme: form.scheme,
      host,
      port,
      upstream_tls_skip_verify:
        form.scheme === "https" ? form.upstream_tls_skip_verify : false,
      note: form.note.trim(),
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Server className="w-6 h-6 text-primary" />
            {t("services.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("services.subtitle")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void refetch()}
            disabled={isLoading}
          >
            <RefreshCw className="w-4 h-4 mr-1.5" />
            {t("common.refresh")}
          </Button>
          {isAdmin && (
            <Button size="sm" onClick={openCreate}>
              <Plus className="w-4 h-4 mr-1.5" />
              {t("services.addService")}
            </Button>
          )}
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("services.listTitle")}</CardTitle>
          <CardDescription>{t("services.listDesc")}</CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="flex items-center justify-center py-12">
              <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
            </div>
          ) : services.length === 0 ? (
            <div className="text-center py-12 text-sm text-muted-foreground">
              {t("services.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("services.columns.name")}</TableHead>
                    <TableHead>{t("services.columns.upstream")}</TableHead>
                    <TableHead>{t("services.columns.device")}</TableHead>
                    <TableHead>{t("services.columns.exposures")}</TableHead>
                    <TableHead>{t("services.columns.note")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("services.columns.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {services.map((svc) => (
                    <TableRow key={svc.id}>
                      <TableCell className="font-medium">{svc.name}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <code className="text-xs font-mono bg-muted px-1.5 py-0.5 rounded">
                            {svc.scheme}://{svc.host}:{svc.port}
                          </code>
                          {svc.upstream_tls_skip_verify && (
                            <Badge
                              variant="outline"
                              className="text-[10px] border-amber-500/40 text-amber-700 dark:text-amber-300"
                            >
                              {t("services.tlsSkipVerifyBadge")}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {svc.device_name || svc.device || "—"}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-xs">
                          {svc.exposure_count}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground max-w-xs truncate">
                        {svc.note || "—"}
                      </TableCell>
                      {isAdmin && (
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => openEdit(svc)}
                              aria-label={t("common.edit")}
                            >
                              <Pencil className="w-4 h-4" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="text-destructive hover:text-destructive"
                              onClick={() => setDeleteTarget(svc)}
                              aria-label={t("common.delete")}
                            >
                              <Trash2 className="w-4 h-4" />
                            </Button>
                          </div>
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editing ? t("services.editTitle") : t("services.createTitle")}
            </DialogTitle>
            <DialogDescription>{t("services.formDesc")}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSubmit} className="space-y-4">
            {formError && (
              <div className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{formError}</span>
              </div>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="svc-name">{t("services.fields.name")}</Label>
              <Input
                id="svc-name"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="nas-web"
                required
              />
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1.5">
                <Label>{t("services.fields.scheme")}</Label>
                <Select
                  value={form.scheme}
                  onValueChange={(v) =>
                    setForm({ ...form, scheme: v as "http" | "https" })
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="http">http</SelectItem>
                    <SelectItem value="https">https</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="svc-host">{t("services.fields.host")}</Label>
                <Input
                  id="svc-host"
                  value={form.host}
                  onChange={(e) => setForm({ ...form, host: e.target.value })}
                  placeholder="192.168.1.50"
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="svc-port">{t("services.fields.port")}</Label>
                <Input
                  id="svc-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={form.port}
                  onChange={(e) => setForm({ ...form, port: e.target.value })}
                  required
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label>{t("services.fields.device")}</Label>
              <Select
                value={form.device || NO_DEVICE_VALUE}
                onValueChange={(v) => {
                  const devId = v === NO_DEVICE_VALUE ? "" : v;
                  const chosen = devices.find((d) => d.id === devId);
                  setForm((prev) => ({
                    ...prev,
                    device: devId,
                    host:
                      !prev.host && chosen && chosen.ips && chosen.ips[0]
                        ? chosen.ips[0]
                        : prev.host,
                  }));
                }}
              >
                <SelectTrigger>
                  <SelectValue placeholder={t("services.fields.deviceNone")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={NO_DEVICE_VALUE}>
                    {t("services.fields.deviceNone")}
                  </SelectItem>
                  {devices.map((d) => (
                    <SelectItem key={d.id} value={d.id}>
                      {d.name}
                      {d.ips && d.ips.length > 0 ? ` (${d.ips[0]})` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            {form.scheme === "https" && (
              <div className="flex items-center justify-between rounded-lg border p-3">
                <div className="space-y-0.5 pr-4">
                  <Label className="text-sm flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-amber-500" />
                    {t("services.fields.tlsSkipVerify")}
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    {t("services.fields.tlsSkipVerifyHint")}
                  </p>
                </div>
                <Switch
                  checked={form.upstream_tls_skip_verify}
                  onCheckedChange={(checked) =>
                    setForm({ ...form, upstream_tls_skip_verify: checked })
                  }
                />
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="svc-note">{t("services.fields.note")}</Label>
              <Input
                id="svc-note"
                value={form.note}
                onChange={(e) => setForm({ ...form, note: e.target.value })}
                placeholder={t("services.fields.notePlaceholder")}
              />
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saveMutation.isPending}>
                {saveMutation.isPending && (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                )}
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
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
            <AlertDialogTitle>{t("services.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("services.deleteConfirm", { name: deleteTarget?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                if (deleteTarget) deleteMutation.mutate(deleteTarget.id);
              }}
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ServicesPage;
