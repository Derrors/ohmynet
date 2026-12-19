import { useTranslation } from "react-i18next";
import { Pencil, Plus, Trash2 } from "lucide-react";
import type { FRPVisitorDTO } from "@/lib/tunnel-api";
import { cn } from "@/lib/utils";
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

export interface FRPVisitorsTabProps {
  visitors: FRPVisitorDTO[];
  isAdmin: boolean;
  selectedServerPendingDelete: boolean;
  selectedVisitorIds: string[];
  onToggleVisitorSelection: (id: string) => void;
  onBatchSetEnabled: (ids: string[], enabled: boolean) => void;
  isBatchPending: boolean;
  onAddVisitor: () => void;
  onEditVisitor: (visitor: FRPVisitorDTO) => void;
  onDeleteVisitor: (visitor: FRPVisitorDTO) => void;
}

export function FRPVisitorsTab({
  visitors,
  isAdmin,
  selectedServerPendingDelete,
  selectedVisitorIds,
  onToggleVisitorSelection,
  onBatchSetEnabled,
  isBatchPending,
  onAddVisitor,
  onEditVisitor,
  onDeleteVisitor,
}: FRPVisitorsTabProps) {
  const { t } = useTranslation();

  return (
    <>
      {isAdmin && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {selectedVisitorIds.length > 0 && (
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
                  onClick={() => onBatchSetEnabled(selectedVisitorIds, true)}
                >
                  {t("tunnel.batchEnable")} ({selectedVisitorIds.length})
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
                  onClick={() => onBatchSetEnabled(selectedVisitorIds, false)}
                >
                  {t("tunnel.batchDisable")} ({selectedVisitorIds.length})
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
            onClick={onAddVisitor}
            className="gap-1.5"
          >
            <Plus className="w-4 h-4" />
            {t("tunnel.addVisitor")}
          </Button>
        </div>
      )}

      {visitors.length === 0 ? (
        <p className="text-sm text-muted-foreground py-6 text-center">
          {t("tunnel.noVisitors")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                {isAdmin && <TableHead className="w-8" />}
                <TableHead>{t("tunnel.name")}</TableHead>
                <TableHead>{t("tunnel.visitorType")}</TableHead>
                <TableHead>{t("tunnel.visitorServerName")}</TableHead>
                <TableHead>{t("tunnel.bindTarget")}</TableHead>
                <TableHead>{t("tunnel.status")}</TableHead>
                {isAdmin && (
                  <TableHead className="text-right">
                    {t("tunnel.actions")}
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {visitors.map((v) => (
                <TableRow key={v.id}>
                  {isAdmin && (
                    <TableCell>
                      <input
                        type="checkbox"
                        aria-label={v.name}
                        disabled={
                          selectedServerPendingDelete ||
                          v.pending_action === "delete"
                        }
                        checked={selectedVisitorIds.includes(v.id)}
                        onChange={() => onToggleVisitorSelection(v.id)}
                      />
                    </TableCell>
                  )}
                  <TableCell className="font-mono font-medium">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={cn(
                          v.pending_action === "delete" &&
                            "line-through text-muted-foreground",
                        )}
                      >
                        {v.name}
                      </span>
                      <FRPPendingBadge action={v.pending_action} />
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="font-mono text-xs">
                      {v.visitor_type}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {v.server_name}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {v.bind_addr || "127.0.0.1"}:{v.bind_port}
                  </TableCell>
                  <TableCell>
                    <Badge variant={v.enabled ? "default" : "secondary"}>
                      {v.enabled
                        ? t("tunnel.enabled")
                        : t("tunnel.statusDisabled")}
                    </Badge>
                    {v.unsupported_reason && (
                      <div className="text-[11px] text-destructive mt-1">
                        {v.unsupported_reason}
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
                          selectedServerPendingDelete ||
                          v.pending_action === "delete"
                        }
                        title={
                          selectedServerPendingDelete
                            ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                            : v.pending_action === "delete"
                              ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                              : t("common.edit")
                        }
                        onClick={() => onEditVisitor(v)}
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        disabled={
                          selectedServerPendingDelete ||
                          v.pending_action === "delete"
                        }
                        title={
                          selectedServerPendingDelete
                            ? t("tunnel.pending.serverPendingDeleteDisabledHint")
                            : v.pending_action === "delete"
                              ? t("tunnel.pending.itemPendingDeleteDisabledHint")
                              : t("common.delete")
                        }
                        onClick={() => onDeleteVisitor(v)}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
