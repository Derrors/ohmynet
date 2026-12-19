import { useTranslation } from "react-i18next";
import { AlertTriangle, Pencil, Plus, Trash2 } from "lucide-react";
import { formatApiError } from "@/lib/format-api-error";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
import type { FRPProxyDTO } from "@/lib/api/tunnel-api";
import type { InboundTunnelItem } from "@/lib/api/traffic-types";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { FRPPendingBadge } from "./frp-servers-list";

interface FRPProxiesTabProps {
  proxies: FRPProxyDTO[];
  isAdmin: boolean;
  selectedServerPendingDelete: boolean;
  selectedProxyIds: string[];
  onToggleProxySelection: (id: string) => void;
  onBatchSetEnabled: (ids: string[], enabled: boolean) => void;
  isBatchPending: boolean;
  onAddProxy: () => void;
  onEditProxy: (proxy: FRPProxyDTO) => void;
  onDeleteProxy: (proxy: FRPProxyDTO) => void;
  inboundWindow: "24h" | "7d";
  inboundTunnelByProxy: ReadonlyMap<string, InboundTunnelItem>;
  inboundError: unknown;
  isInboundError: boolean;
}

export function FRPProxiesTab({
  proxies,
  isAdmin,
  selectedServerPendingDelete,
  selectedProxyIds,
  onToggleProxySelection,
  onBatchSetEnabled,
  isBatchPending,
  onAddProxy,
  onEditProxy,
  onDeleteProxy,
  inboundWindow,
  inboundTunnelByProxy,
  inboundError,
  isInboundError,
}: FRPProxiesTabProps) {
  const { t } = useTranslation();

  return (
    <>
      {isInboundError && (
        <div
          role="alert"
          data-testid="frp-inbound-error"
          className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span className="break-words">
            {formatApiError(t, inboundError, {
              fallbackMessage: t("tunnel.inbound.loadError"),
            })}
          </span>
        </div>
      )}
      {isAdmin && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {selectedProxyIds.length > 0 && (
              <>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={selectedServerPendingDelete || isBatchPending}
                  title={
                    selectedServerPendingDelete
                      ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                      : undefined
                  }
                  onClick={() => onBatchSetEnabled(selectedProxyIds, true)}
                >
                  {t("tunnel.batchEnable")} ({selectedProxyIds.length})
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={selectedServerPendingDelete || isBatchPending}
                  title={
                    selectedServerPendingDelete
                      ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                      : undefined
                  }
                  onClick={() => onBatchSetEnabled(selectedProxyIds, false)}
                >
                  {t("tunnel.batchDisable")} ({selectedProxyIds.length})
                </Button>
              </>
            )}
          </div>
          <Button
            type="button"
            size="sm"
            disabled={selectedServerPendingDelete}
            title={
              selectedServerPendingDelete
                ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                : undefined
            }
            onClick={onAddProxy}
            className="gap-1.5"
          >
            <Plus className="w-4 h-4" />
            {t("tunnel.addProxy")}
          </Button>
        </div>
      )}

      {proxies.length === 0 ? (
        <p className="text-sm text-muted-foreground py-6 text-center">
          {t("tunnel.noProxies")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                {isAdmin && <TableHead className="w-8" />}
                <TableHead>{t("tunnel.name")}</TableHead>
                <TableHead>{t("tunnel.proxyType")}</TableHead>
                <TableHead>{t("tunnel.localTarget")}</TableHead>
                <TableHead>{t("tunnel.remoteTarget")}</TableHead>
                <TableHead>
                  {t("tunnel.inbound.column")} (
                  {t(`tunnel.inbound.windows.${inboundWindow}`)})
                </TableHead>
                <TableHead>{t("tunnel.status")}</TableHead>
                {isAdmin && (
                  <TableHead className="text-right">
                    {t("tunnel.actions")}
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {proxies.map((p) => {
                const plugType =
                  typeof p.plugin?.type === "string" ? p.plugin.type : "";
                const localTarget = plugType
                  ? `plugin:${plugType}`
                  : `${p.local_ip || "127.0.0.1"}:${p.local_port}`;
                const remoteTarget =
                  p.custom_domains?.length > 0
                    ? p.custom_domains.join(", ")
                    : p.subdomain
                      ? `*.${p.subdomain}`
                      : p.remote_port > 0
                        ? `:${p.remote_port}`
                        : "—";
                return (
                  <TableRow key={p.id}>
                    {isAdmin && (
                      <TableCell>
                        <input
                          type="checkbox"
                          aria-label={p.name}
                          disabled={
                            Boolean(p.owned_by) ||
                            selectedServerPendingDelete ||
                            p.pending_action === "delete"
                          }
                          checked={selectedProxyIds.includes(p.id)}
                          onChange={() => onToggleProxySelection(p.id)}
                        />
                      </TableCell>
                    )}
                    <TableCell className="font-mono font-medium">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={cn(
                            p.pending_action === "delete" &&
                              "line-through text-muted-foreground",
                          )}
                        >
                          {p.name}
                        </span>
                        <FRPPendingBadge action={p.pending_action} />
                      </div>
                      {p.owned_by && (
                        <OwnedByBadge
                          ownedBy={p.owned_by}
                          targetLabel={p.custom_domains?.[0] || p.name}
                          className="mt-0.5"
                        />
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="font-mono text-xs">
                        {p.proxy_type}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {localTarget}
                    </TableCell>
                    <TableCell className="font-mono text-xs max-w-[200px] truncate">
                      {remoteTarget}
                    </TableCell>
                    <TableCell data-testid={`frp-proxy-inbound-${p.name}`}>
                      {(() => {
                        const pType = (p.proxy_type || "").toLowerCase();
                        const stat = inboundTunnelByProxy.get(
                          `${p.name}\0${pType}`,
                        );
                        if (pType === "xtcp" || stat?.p2p_not_counted) {
                          return (
                            <Badge
                              variant="outline"
                              className="text-[10px] bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40"
                              data-testid="frp-xtcp-badge"
                            >
                              {t("tunnel.inbound.xtcpNotCounted")}
                            </Badge>
                          );
                        }
                        if (isInboundError) {
                          return (
                            <span className="text-xs text-destructive">
                              {t("tunnel.inbound.loadFailedShort")}
                            </span>
                          );
                        }
                        if (
                          stat &&
                          (stat.conns > 0 ||
                            stat.bytes_in > 0 ||
                            stat.bytes_out > 0)
                        ) {
                          return (
                            <div className="space-y-0.5 text-xs font-mono tabular-nums">
                              <div>
                                {formatNumber(stat.conns)}{" "}
                                {t("tunnel.inbound.connsUnit")}
                              </div>
                              <div className="text-[11px] text-muted-foreground">
                                ↓ {formatBytes(stat.bytes_in)} / ↑{" "}
                                {formatBytes(stat.bytes_out)}
                              </div>
                              {stat.wire_bytes_note && (
                                <Badge
                                  variant="secondary"
                                  className="text-[10px] font-sans"
                                  data-testid={`frp-wire-note-${p.name}`}
                                >
                                  {t("tunnel.inbound.wireBytesBadge")}
                                </Badge>
                              )}
                            </div>
                          );
                        }
                        return (
                          <span className="text-xs text-muted-foreground">
                            —
                          </span>
                        );
                      })()}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {!p.enabled ? (
                          <Badge variant="secondary">
                            {t("tunnel.statusDisabled")}
                          </Badge>
                        ) : p.boot_status === "online" ? (
                          <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30">
                            {t("tunnel.proxyOnline")}
                          </Badge>
                        ) : p.boot_status === "error" ? (
                          <Badge variant="destructive">
                            {t("tunnel.statusError")}
                          </Badge>
                        ) : (
                          <Badge variant="secondary">
                            {t("tunnel.proxyOffline")}
                          </Badge>
                        )}
                      </div>
                      {(p.unsupported_reason || p.last_error) && (
                        <div className="text-[11px] text-destructive mt-1 max-w-[240px] break-words">
                          {p.unsupported_reason || p.last_error}
                        </div>
                      )}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right space-x-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={
                            Boolean(p.owned_by) ||
                            selectedServerPendingDelete ||
                            p.pending_action === "delete"
                          }
                          title={
                            selectedServerPendingDelete
                              ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                              : p.pending_action === "delete"
                                ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                : t("common.edit")
                          }
                          onClick={() => onEditProxy(p)}
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:text-destructive"
                          disabled={
                            Boolean(p.owned_by) ||
                            selectedServerPendingDelete ||
                            p.pending_action === "delete"
                          }
                          title={
                            selectedServerPendingDelete
                              ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                              : p.pending_action === "delete"
                                ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                                : t("common.delete")
                          }
                          onClick={() => onDeleteProxy(p)}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </TableCell>
                    )}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
