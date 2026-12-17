import * as React from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Pencil,
  Plus,
  Radio,
  RefreshCw,
  Save,
  ShieldAlert,
  Trash2,
  Waypoints,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  m3aApi,
  type IngressAccessMode,
  type IngressCertStatus,
  type IngressRouteDTO,
  type IngressRouteInput,
  type IngressSettings,
} from "@/lib/m3a-api";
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
import { validateIngressRouteForm } from "./ingress-validation";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";

function parseListenList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function CertStatusBadge({
  status,
  label,
}: {
  status: IngressCertStatus;
  label: string;
}) {
  if (status === "valid") {
    return (
      <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 gap-1">
        <CheckCircle2 className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (status === "expiring") {
    return (
      <Badge className="bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 gap-1">
        <AlertTriangle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  // missing 或 expired 一律标红（M3a §4.7）
  return (
    <Badge
      variant="destructive"
      data-cert-alert="red"
      className="gap-1 bg-destructive text-destructive-foreground"
    >
      <XCircle className="w-3 h-3" />
      {label}
    </Badge>
  );
}

export function IngressPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";

  const statusQuery = useQuery({
    queryKey: ["ingress", "status"],
    queryFn: () => m3aApi.getIngressStatus(),
    refetchInterval: 15_000,
  });

  const routesQuery = useQuery({
    queryKey: ["ingress", "routes"],
    queryFn: () => m3aApi.listIngressRoutes(),
  });

  const secretsQuery = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
    enabled: isAdmin,
  });

  const basicAuthSecrets = React.useMemo(
    () =>
      (secretsQuery.data?.items ?? []).filter(
        (s) => s.kind.toLowerCase() === "basic_auth",
      ),
    [secretsQuery.data?.items],
  );

  // Listener settings form state
  const [directListenText, setDirectListenText] = React.useState("");
  const [frpListen, setFrpListen] = React.useState("");
  const [settingsDirty, setSettingsDirty] = React.useState(false);
  const [settingsError, setSettingsError] = React.useState("");

  React.useEffect(() => {
    if (statusQuery.data?.settings && !settingsDirty) {
      setDirectListenText(
        (statusQuery.data.settings.direct_listen ?? []).join("\n"),
      );
      setFrpListen(statusQuery.data.settings.frp_listen ?? "");
    }
  }, [statusQuery.data?.settings, settingsDirty]);

  const updateSettingsMutation = useMutation({
    mutationFn: (body: IngressSettings) => m3aApi.updateIngressSettings(body),
    onSuccess: () => {
      setSettingsDirty(false);
      setSettingsError("");
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("ingress.settingsSaved"));
    },
    onError: (err) => {
      const msg = err instanceof APIError ? err.message : String(err);
      setSettingsError(msg);
      toast.error(msg);
    },
  });

  // Route modal state
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<IngressRouteDTO | null>(null);
  const [hostname, setHostname] = React.useState("");
  const [upstream, setUpstream] = React.useState("");
  const [tlsSkipVerify, setTlsSkipVerify] = React.useState(false);
  const [access, setAccess] = React.useState<IngressAccessMode>("public");
  const [basicAuthId, setBasicAuthId] = React.useState("");
  const [allowAdminUI, setAllowAdminUI] = React.useState(false);
  const [allowAdminUIConfirmed, setAllowAdminUIConfirmed] =
    React.useState(false);
  const [enabled, setEnabled] = React.useState(true);
  const [formError, setFormError] = React.useState("");
  const [deleting, setDeleting] = React.useState<IngressRouteDTO | null>(null);

  const openCreate = () => {
    setEditing(null);
    setHostname("");
    setUpstream("");
    setTlsSkipVerify(false);
    setAccess("public");
    setBasicAuthId(basicAuthSecrets[0]?.id ?? "");
    setAllowAdminUI(false);
    setAllowAdminUIConfirmed(false);
    setEnabled(true);
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (route: IngressRouteDTO) => {
    if (route.owned_by) return;
    setEditing(route);
    setHostname(route.hostname);
    setUpstream(route.upstream);
    setTlsSkipVerify(route.upstream_tls_skip_verify);
    setAccess(route.access);
    setBasicAuthId(route.basic_auth || "");
    setAllowAdminUI(route.allow_admin_ui);
    setAllowAdminUIConfirmed(route.allow_admin_ui);
    setEnabled(route.enabled);
    setFormError("");
    setDialogOpen(true);
  };

  const createRouteMutation = useMutation({
    mutationFn: (body: IngressRouteInput) => m3aApi.createIngressRoute(body),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("ingress.routeCreated"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const updateRouteMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: IngressRouteInput }) =>
      m3aApi.updateIngressRoute(id, body),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("ingress.routeUpdated"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const deleteRouteMutation = useMutation({
    mutationFn: (id: string) => m3aApi.deleteIngressRoute(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["ingress"] });
      toast.success(t("ingress.routeDeleted"));
      setDeleting(null);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const handleSettingsSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSettingsError("");
    updateSettingsMutation.mutate({
      direct_listen: parseListenList(directListenText),
      frp_listen: frpListen.trim(),
    });
  };

  const handleRouteSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const errKey = validateIngressRouteForm({
      hostname,
      upstream,
      access,
      basicAuth: basicAuthId,
      allowAdminUI,
      allowAdminUIConfirmed,
    });
    if (errKey) {
      setFormError(t(errKey));
      return;
    }

    const payload: IngressRouteInput = {
      hostname: hostname.trim().toLowerCase().replace(/\.$/, ""),
      upstream: upstream.trim(),
      upstream_tls_skip_verify: tlsSkipVerify,
      access,
      basic_auth: access === "basic_auth" ? basicAuthId : "",
      allow_admin_ui: allowAdminUI,
      enabled,
    };
    if (editing) {
      updateRouteMutation.mutate({ id: editing.id, body: payload });
    } else {
      createRouteMutation.mutate(payload);
    }
  };

  const status = statusQuery.data;
  const fallbackUplinkWarning = status?.fallback_uplink_warning;
  const routes = routesQuery.data?.items ?? [];
  const listeners = status?.listeners ?? [];
  const directListeners = listeners.filter((l) => l.type === "direct");
  const frpListeners = listeners.filter((l) => l.type === "frp");
  const savingRoute =
    createRouteMutation.isPending || updateRouteMutation.isPending;

  const fallbackUplinkWarningText = React.useMemo(() => {
    if (!fallbackUplinkWarning) return "";
    const kind = fallbackUplinkWarning.uplink_kind || "veth";
    const iface = fallbackUplinkWarning.interface || "-";
    if (fallbackUplinkWarning.code === "fallback_uplink_l2_virtual") {
      return t("ingress.fallbackUplinkWarningL2Virtual", { kind, iface });
    }
    if (fallbackUplinkWarning.code === "fallback_uplink_veth") {
      return t("ingress.fallbackUplinkWarningVeth", { kind, iface });
    }
    return fallbackUplinkWarning.message;
  }, [fallbackUplinkWarning, t]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Waypoints className="w-6 h-6 text-primary" />
            {t("ingress.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("ingress.description")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void statusQuery.refetch();
              void routesQuery.refetch();
            }}
            disabled={statusQuery.isFetching || routesQuery.isFetching}
            className="gap-1.5"
          >
            <RefreshCw
              className={`w-4 h-4 ${statusQuery.isFetching ? "animate-spin" : ""}`}
            />
            {t("ingress.refresh")}
          </Button>
          {isAdmin && (
            <Button size="sm" onClick={openCreate} className="gap-1.5">
              <Plus className="w-4 h-4" />
              {t("ingress.createRoute")}
            </Button>
          )}
        </div>
      </div>

      {status?.cert_load_error && (
        <div
          role="alert"
          data-testid="ingress-cert-load-error"
          className="flex items-start gap-2.5 rounded-xl border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-1 min-w-0">
            <p className="font-semibold">{t("ingress.certLoadErrorTitle")}</p>
            <p className="break-words">
              {t("ingress.certLoadErrorHint", {
                error: status.cert_load_error,
              })}
            </p>
          </div>
        </div>
      )}

      {fallbackUplinkWarning && (
        <div
          role="status"
          data-testid="ingress-fallback-uplink-warning"
          data-warning-code={fallbackUplinkWarning.code}
          className="flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold">
              {t("ingress.fallbackUplinkWarningTitle")}
            </p>
            <p>{fallbackUplinkWarningText}</p>
          </div>
        </div>
      )}

      {/* Listeners Status & Configuration */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Radio className="w-4 h-4 text-primary" />
            {t("ingress.listenersTitle")}
          </CardTitle>
          <CardDescription>{t("ingress.listenersDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {/* Direct Listener Status */}
            <div className="rounded-xl border border-border/60 bg-muted/30 p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">
                  {t("ingress.directListenerTitle")}
                </span>
                {directListeners.length === 0 ? (
                  <Badge variant="secondary">{t("ingress.notListening")}</Badge>
                ) : directListeners.every((l) => l.listening) ? (
                  <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30">
                    {t("ingress.listening")}
                  </Badge>
                ) : (
                  <Badge variant="destructive">{t("ingress.listenError")}</Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground">
                {t("ingress.directListenerHint")}
              </p>
              {directListeners.map((l) => (
                <div
                  key={l.address}
                  className="text-xs font-mono flex items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/40"
                >
                  <span>{l.bound_addr || l.address}</span>
                  {l.error && (
                    <span className="text-destructive truncate">{l.error}</span>
                  )}
                </div>
              ))}
            </div>

            {/* FRP Listener Status */}
            <div className="rounded-xl border border-border/60 bg-muted/30 p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold">
                  {t("ingress.frpListenerTitle")}
                </span>
                {frpListeners.length === 0 ? (
                  <Badge variant="secondary">{t("ingress.notListening")}</Badge>
                ) : frpListeners.every((l) => l.listening) ? (
                  <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30">
                    {t("ingress.listening")}
                  </Badge>
                ) : (
                  <Badge variant="destructive">{t("ingress.listenError")}</Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground">
                {t("ingress.frpListenerHint")}
              </p>
              {frpListeners.map((l) => (
                <div
                  key={l.address}
                  className="text-xs font-mono flex items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/40"
                >
                  <span>{l.bound_addr || l.address}</span>
                  {l.error && (
                    <span className="text-destructive truncate">{l.error}</span>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap gap-4 text-xs text-muted-foreground">
            <span>
              {t("ingress.loadedCerts", { count: status?.loaded_certs ?? 0 })}
            </span>
            <span>
              {t("ingress.routeCount", { count: status?.route_count ?? 0 })}
            </span>
          </div>

          {routes.some((r) => r.enabled && r.access === "lan_only") && (
            <div
              role="note"
              className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{t("ingress.lanOnlyHostNetworkNotice")}</span>
            </div>
          )}

          {isAdmin && (
            <form
              onSubmit={handleSettingsSubmit}
              className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-border/50"
            >
              <div className="space-y-1.5">
                <Label htmlFor="ingress-direct-listen">
                  {t("ingress.directListenLabel")}
                </Label>
                <Input
                  id="ingress-direct-listen"
                  value={directListenText}
                  onChange={(e) => {
                    setDirectListenText(e.target.value);
                    setSettingsDirty(true);
                  }}
                  placeholder="[::]:8443"
                  className="font-mono text-sm"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("ingress.directListenInputHint")}
                </p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="ingress-frp-listen">
                  {t("ingress.frpListenLabel")}
                </Label>
                <Input
                  id="ingress-frp-listen"
                  value={frpListen}
                  onChange={(e) => {
                    setFrpListen(e.target.value);
                    setSettingsDirty(true);
                  }}
                  placeholder="127.0.0.1:18443"
                  className="font-mono text-sm"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("ingress.frpListenInputHint")}
                </p>
              </div>
              {settingsError && (
                <p
                  role="alert"
                  className="md:col-span-2 text-xs text-destructive"
                >
                  {settingsError}
                </p>
              )}
              <div className="md:col-span-2 flex justify-end">
                <Button
                  type="submit"
                  size="sm"
                  disabled={updateSettingsMutation.isPending}
                  className="gap-1.5"
                >
                  {updateSettingsMutation.isPending ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Save className="w-3.5 h-3.5" />
                  )}
                  {t("ingress.saveSettings")}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      {/* Routes Table */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("ingress.routesTitle")}</CardTitle>
          <CardDescription>{t("ingress.routesDesc")}</CardDescription>
        </CardHeader>
        <CardContent>
          {routesQuery.isLoading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{t("app.loading")}</span>
            </div>
          ) : routes.length === 0 ? (
            <div className="py-12 text-center space-y-2">
              <Waypoints className="w-10 h-10 mx-auto text-muted-foreground/40" />
              <p className="text-sm font-medium">{t("ingress.emptyRoutes")}</p>
              <p className="text-xs text-muted-foreground max-w-md mx-auto">
                {t("ingress.emptyRoutesHint")}
              </p>
            </div>
          ) : (
            <div className="rounded-lg border border-border/60 overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("ingress.hostname")}</TableHead>
                    <TableHead>{t("ingress.upstream")}</TableHead>
                    <TableHead>{t("ingress.access")}</TableHead>
                    <TableHead>{t("ingress.certStatus")}</TableHead>
                    <TableHead>{t("ingress.state")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("ingress.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {routes.map((route) => {
                    const isReadOnly = Boolean(route.owned_by);
                    return (
                      <TableRow key={route.id}>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-xs font-medium">
                              {route.hostname}
                            </span>
                            {isReadOnly && (
                              <OwnedByBadge
                                ownedBy={route.owned_by}
                                targetLabel={route.hostname}
                              />
                            )}
                            {route.allow_admin_ui && (
                              <Badge
                                variant="destructive"
                                className="text-[10px]"
                              >
                                Admin UI
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-xs">
                              {route.upstream}
                            </span>
                            {route.upstream_tls_skip_verify && (
                              <Badge
                                variant="outline"
                                className="text-[10px] border-amber-500/40 text-amber-700 dark:text-amber-300"
                              >
                                {t("ingress.tlsSkipVerifyBadge")}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary" className="text-xs">
                            {t(`ingress.accessModes.${route.access}`)}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <CertStatusBadge
                            status={route.cert_status}
                            label={t(`ingress.certStatuses.${route.cert_status}`)}
                          />
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={route.enabled ? "default" : "secondary"}
                            className="text-xs"
                          >
                            {route.enabled
                              ? t("ingress.enabled")
                              : t("ingress.disabled")}
                          </Badge>
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                disabled={isReadOnly}
                                onClick={() => openEdit(route)}
                                aria-label={t("ingress.editRoute")}
                              >
                                <Pencil className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-destructive hover:text-destructive"
                                disabled={isReadOnly}
                                onClick={() => setDeleting(route)}
                                aria-label={t("ingress.deleteRoute")}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create / Edit Route Dialog */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleRouteSubmit} noValidate className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {editing ? t("ingress.editRoute") : t("ingress.createRoute")}
              </DialogTitle>
              <DialogDescription>{t("ingress.routeDialogDesc")}</DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="route-hostname">{t("ingress.hostname")}</Label>
                <Input
                  id="route-hostname"
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="app.example.com"
                  className="font-mono text-sm"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("ingress.hostnameHint")}
                </p>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="route-upstream">{t("ingress.upstream")}</Label>
                <Input
                  id="route-upstream"
                  value={upstream}
                  onChange={(e) => setUpstream(e.target.value)}
                  placeholder="http://127.0.0.1:8080"
                  className="font-mono text-sm"
                />
              </div>

              <div className="rounded-lg border border-border/60 px-3 py-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label
                    htmlFor="route-tls-skip-verify"
                    className="cursor-pointer"
                  >
                    {t("ingress.tlsSkipVerify")}
                  </Label>
                  <Switch
                    id="route-tls-skip-verify"
                    checked={tlsSkipVerify}
                    onCheckedChange={setTlsSkipVerify}
                  />
                </div>
                {tlsSkipVerify && (
                  <p
                    role="alert"
                    className="text-[11px] text-amber-800 dark:text-amber-300 flex items-start gap-1.5"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    <span>{t("ingress.tlsSkipVerifyWarning")}</span>
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="route-access">{t("ingress.access")}</Label>
                <Select
                  value={access}
                  onValueChange={(v) => setAccess(v as IngressAccessMode)}
                >
                  <SelectTrigger id="route-access">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="public">
                      {t("ingress.accessModes.public")}
                    </SelectItem>
                    <SelectItem value="basic_auth">
                      {t("ingress.accessModes.basic_auth")}
                    </SelectItem>
                    <SelectItem value="lan_only">
                      {t("ingress.accessModes.lan_only")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {access === "lan_only" && (
                <div
                  role="note"
                  className="flex items-start gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-900 dark:text-amber-200"
                >
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>{t("ingress.lanOnlyHostNetworkNotice")}</span>
                </div>
              )}

              {access === "basic_auth" && (
                <div className="space-y-1.5">
                  <Label htmlFor="route-basic-auth">
                    {t("ingress.basicAuthSecret")}
                  </Label>
                  <Select value={basicAuthId} onValueChange={setBasicAuthId}>
                    <SelectTrigger id="route-basic-auth">
                      <SelectValue
                        placeholder={t("ingress.selectBasicAuthSecret")}
                      />
                    </SelectTrigger>
                    <SelectContent>
                      {basicAuthSecrets.map((s) => (
                        <SelectItem key={s.id} value={s.id}>
                          {s.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {basicAuthSecrets.length === 0 && (
                    <p className="text-[11px] text-amber-700 dark:text-amber-300">
                      {t("ingress.noBasicAuthSecrets")}{" "}
                      <Link to="/settings/secrets" className="underline">
                        {t("settings.tabs.secrets")}
                      </Link>
                    </p>
                  )}
                </div>
              )}

              <div className="rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Label
                    htmlFor="route-allow-admin-ui"
                    className="cursor-pointer"
                  >
                    {t("ingress.allowAdminUI")}
                  </Label>
                  <Switch
                    id="route-allow-admin-ui"
                    checked={allowAdminUI}
                    onCheckedChange={(checked) => {
                      setAllowAdminUI(checked);
                      if (!checked) setAllowAdminUIConfirmed(false);
                    }}
                  />
                </div>
                {allowAdminUI && (
                  <div className="space-y-2 text-xs text-destructive">
                    <div className="flex items-start gap-1.5">
                      <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{t("ingress.allowAdminUIWarning")}</span>
                    </div>
                    <label className="flex items-start gap-2 cursor-pointer font-medium">
                      <input
                        type="checkbox"
                        checked={allowAdminUIConfirmed}
                        onChange={(e) =>
                          setAllowAdminUIConfirmed(e.target.checked)
                        }
                        className="mt-0.5 h-4 w-4 accent-destructive"
                      />
                      <span>{t("ingress.allowAdminUIConfirmCheckbox")}</span>
                    </label>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
                <Label htmlFor="route-enabled" className="cursor-pointer">
                  {t("ingress.enabled")}
                </Label>
                <Switch
                  id="route-enabled"
                  checked={enabled}
                  onCheckedChange={setEnabled}
                />
              </div>

              {formError && (
                <p role="alert" className="text-xs text-destructive">
                  {formError}
                </p>
              )}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={savingRoute}
              >
                {t("ingress.cancel")}
              </Button>
              <Button type="submit" disabled={savingRoute}>
                {savingRoute && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />
                )}
                {t("ingress.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Route Confirmation */}
      <AlertDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("ingress.deleteRouteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("ingress.deleteRouteDesc", {
                hostname: deleting?.hostname ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("ingress.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                if (deleting) {
                  deleteRouteMutation.mutate(deleting.id);
                }
              }}
            >
              {t("ingress.deleteRoute")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default IngressPage;
