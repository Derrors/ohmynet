import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Download,
  FileUp,
  Globe,
  Loader2,
  Pencil,
  Play,
  Plus,
  RotateCw,
  ScrollText,
  Square,
  Trash2,
  XCircle,
} from "lucide-react";
import { planOpBadgeClass } from "@/components/reachability/plan-op-badge";
import type { FRPPendingAction, FRPServerDTO } from "@/lib/tunnel-api";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function FRPPendingBadge({ action }: { action?: FRPPendingAction }) {
  const { t } = useTranslation();
  if (!action) return null;
  return (
    <Badge
      variant="outline"
      className={cn("text-[10px]", planOpBadgeClass(action))}
      data-testid={`frp-pending-badge-${action}`}
    >
      {t(`tunnel.pending.badges.${action}`, { defaultValue: action })}
    </Badge>
  );
}

function FRPServerStatusBadge({ srv }: { srv: FRPServerDTO }) {
  const { t } = useTranslation();
  const isPublished = srv.published !== false;
  const publishedEnabled =
    srv.published_enabled ?? (isPublished ? srv.enabled : false);
  if (
    !publishedEnabled &&
    srv.status !== "running" &&
    srv.status !== "starting"
  ) {
    return <Badge variant="secondary">{t("tunnel.statusDisabled")}</Badge>;
  }
  switch (srv.status) {
    case "running":
      return (
        <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30 gap-1">
          <CheckCircle2 className="w-3 h-3" />
          {t("tunnel.statusRunning")}
        </Badge>
      );
    case "starting":
      return (
        <Badge variant="outline" className="gap-1">
          <Loader2 className="w-3 h-3 animate-spin" />
          {t("tunnel.statusStarting")}
        </Badge>
      );
    case "error":
      return (
        <Badge variant="destructive" className="gap-1">
          <XCircle className="w-3 h-3" />
          {t("tunnel.statusError")}
        </Badge>
      );
    default:
      return <Badge variant="secondary">{t("tunnel.statusStopped")}</Badge>;
  }
}

export interface FRPServersListProps {
  servers: FRPServerDTO[];
  isLoading: boolean;
  isAdmin: boolean;
  selectedServerId: string;
  onSelectServer: (id: string) => void;
  onAddServer: () => void;
  onImportPodux: () => void;
  onStartServer: (id: string) => void;
  onStopServer: (id: string) => void;
  onRestartServer: (id: string) => void;
  onResolveServer: (id: string) => void;
  onViewLogs: (srv: FRPServerDTO) => void;
  onExportToml: (srv: FRPServerDTO) => void;
  onEditServer: (srv: FRPServerDTO) => void;
  onDeleteServer: (srv: FRPServerDTO) => void;
  isStartPending: boolean;
  isStopPending: boolean;
  isRestartPending: boolean;
  isResolvePending: boolean;
}

export function FRPServersList({
  servers,
  isLoading,
  isAdmin,
  selectedServerId,
  onSelectServer,
  onAddServer,
  onImportPodux,
  onStartServer,
  onStopServer,
  onRestartServer,
  onResolveServer,
  onViewLogs,
  onExportToml,
  onEditServer,
  onDeleteServer,
  isStartPending,
  isStopPending,
  isRestartPending,
  isResolvePending,
}: FRPServersListProps) {
  const { t } = useTranslation();

  if (isLoading) {
    return (
      <div className="py-12 flex justify-center">
        <Loader2 className="w-5 h-5 animate-spin text-primary" />
      </div>
    );
  }

  if (servers.length === 0) {
    return (
      <Card>
        <CardContent className="py-10 text-center space-y-2">
          <p className="text-sm text-muted-foreground">
            {t("tunnel.noServers")}
          </p>
          {isAdmin && (
            <div className="flex justify-center gap-2 pt-2">
              <Button type="button" size="sm" onClick={onAddServer}>
                <Plus className="w-4 h-4 mr-1" />
                {t("tunnel.addServer")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onImportPodux}
              >
                <FileUp className="w-4 h-4 mr-1" />
                {t("tunnel.importPodux")}
              </Button>
            </div>
          )}
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {servers.map((srv) => {
        const active = srv.id === selectedServerId;
        return (
          <Card
            key={srv.id}
            className={`cursor-pointer transition-all ${
              active
                ? "ring-2 ring-primary/60 border-primary/40"
                : "hover:border-border"
            }`}
            onClick={() => onSelectServer(srv.id)}
          >
            <CardHeader className="pb-3">
              <div className="flex items-start justify-between gap-2">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle
                      className={cn(
                        "text-base truncate",
                        srv.pending_action === "delete" &&
                          "line-through text-muted-foreground",
                      )}
                    >
                      {srv.name}
                    </CardTitle>
                    <FRPServerStatusBadge srv={srv} />
                    <FRPPendingBadge action={srv.pending_action} />
                    {(srv.pending_changes_count ?? 0) > 0 && (
                      <Badge
                        variant="outline"
                        className="text-[10px] bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"
                      >
                        {t("tunnel.pending.serverBadge", {
                          count: srv.pending_changes_count,
                        })}
                      </Badge>
                    )}
                    <Badge variant="outline" className="text-[11px] font-mono">
                      {srv.transport?.protocol || "tcp"}
                    </Badge>
                    {srv.tls_unverified && (
                      <Badge
                        variant="destructive"
                        className="gap-1 text-[10px]"
                      >
                        <AlertTriangle className="w-2.5 h-2.5" />
                        {t("tunnel.tlsUnverifiedBadge")}
                      </Badge>
                    )}
                    {srv.agent_id && (
                      <Badge
                        variant="outline"
                        className="gap-1 text-[10px] bg-primary/10 text-primary border-primary/30"
                      >
                        <Cloud className="w-2.5 h-2.5" />
                        {srv.agent_name || srv.agent_id}
                      </Badge>
                    )}
                    {srv.agent_frps_ca_changed_at && (
                      <Badge
                        variant="outline"
                        className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                      >
                        <AlertTriangle className="w-2.5 h-2.5" />
                        {t("tunnel.agentCAChangedBadge")}
                      </Badge>
                    )}
                  </div>
                  <CardDescription className="font-mono text-xs">
                    {srv.server_addr}:{srv.server_port}
                  </CardDescription>
                </div>

                <div
                  className="flex flex-wrap items-center gap-1 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  {isAdmin &&
                    (srv.status === "running" || srv.status === "starting" ? (
                      <>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => onRestartServer(srv.id)}
                          disabled={isRestartPending}
                          title={t("tunnel.restart")}
                        >
                          <RotateCw className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => onStopServer(srv.id)}
                          disabled={isStopPending}
                          title={t("tunnel.stop")}
                        >
                          <Square className="w-3.5 h-3.5" />
                        </Button>
                      </>
                    ) : (
                      (() => {
                        const isPublished = srv.published !== false;
                        const publishedEnabled =
                          srv.published_enabled ??
                          (isPublished ? srv.enabled : false);
                        const startDisabledReason = !isPublished
                          ? t("tunnel.startDisabledUnpublished")
                          : srv.pending_action === "delete"
                            ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                            : !publishedEnabled
                              ? srv.enabled
                                ? t("tunnel.startDisabledPendingEnable")
                                : t("tunnel.startDisabledNotEnabled")
                              : srv.published_unsupported_reason || undefined;
                        return (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => onStartServer(srv.id)}
                            disabled={
                              Boolean(startDisabledReason) || isStartPending
                            }
                            title={startDisabledReason || t("tunnel.start")}
                          >
                            <Play className="w-3.5 h-3.5" />
                          </Button>
                        );
                      })()
                    ))}
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => onViewLogs(srv)}
                    title={t("tunnel.logs")}
                  >
                    <ScrollText className="w-3.5 h-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => onExportToml(srv)}
                    title={t("tunnel.export")}
                  >
                    <Download className="w-3.5 h-3.5" />
                  </Button>
                  {isAdmin && (
                    <>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => onResolveServer(srv.id)}
                        disabled={
                          srv.published === false ||
                          srv.pending_action === "delete" ||
                          isResolvePending
                        }
                        title={t("tunnel.resolveNow")}
                      >
                        <Globe className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={srv.pending_action === "delete"}
                        onClick={() => onEditServer(srv)}
                        title={t("common.edit")}
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        disabled={srv.pending_action === "delete"}
                        onClick={() => onDeleteServer(srv)}
                        title={t("common.delete")}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </>
                  )}
                </div>
              </div>
            </CardHeader>

            <CardContent className="space-y-2.5 pt-0 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 rounded-lg bg-muted/40 border border-border/50 p-2.5">
                <div>
                  <div className="text-muted-foreground">
                    {t("tunnel.resolvedIPs")}
                  </div>
                  <div className="font-mono mt-0.5 truncate">
                    {srv.resolved_ips?.length
                      ? srv.resolved_ips.join(", ")
                      : "—"}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">
                    {t("tunnel.boundLocalIP")}
                  </div>
                  <div className="font-mono mt-0.5 truncate">
                    {srv.bound_local_ip || "—"}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">
                    {t("tunnel.proxies")}
                  </div>
                  <div className="font-mono font-medium mt-0.5">
                    {srv.online_proxy_count} / {srv.proxy_count}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">
                    {t("tunnel.visitors")}
                  </div>
                  <div className="font-mono font-medium mt-0.5">
                    {srv.visitor_count}
                  </div>
                </div>
              </div>

              {srv.published !== false &&
                srv.published_enabled !== undefined &&
                srv.enabled !== srv.published_enabled && (
                  <div
                    data-testid={`frp-published-enabled-hint-${srv.id}`}
                    className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-800 dark:text-amber-300"
                  >
                    {srv.enabled
                      ? t("tunnel.enabledDiffersPublishedHint")
                      : t("tunnel.disabledDiffersPublishedHint")}
                  </div>
                )}

              {(srv.unsupported_reason || srv.published_unsupported_reason) && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-800 dark:text-amber-300">
                  {srv.unsupported_reason || srv.published_unsupported_reason}
                </div>
              )}

              {srv.last_error && (
                <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-destructive break-words">
                  {srv.last_error}
                </div>
              )}
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}
