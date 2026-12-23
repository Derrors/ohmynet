import { useTranslation } from "react-i18next";
import { Loader2, RotateCcw } from "lucide-react";
import type { FRPServerSnapshotSummary } from "@/lib/api/tunnel-api";
import { formatTimestamp } from "@/lib/utils";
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

interface FRPSnapshotsTabProps {
  snapshots: FRPServerSnapshotSummary[];
  isLoading: boolean;
  isAdmin: boolean;
  fallbackServerName: string;
  isRollbackPending: boolean;
  onRequestRollback: (snap: FRPServerSnapshotSummary) => void;
}

export function FRPSnapshotsTab({
  snapshots,
  isLoading,
  isAdmin,
  fallbackServerName,
  isRollbackPending,
  onRequestRollback,
}: FRPSnapshotsTabProps) {
  const { t, i18n } = useTranslation();

  const formatSnapshotActor = (snap: FRPServerSnapshotSummary) => {
    const kind = (snap.actor_kind ?? "").trim();
    const label = (snap.actor_label ?? "").trim();
    if (kind === "system") {
      return t("tunnel.snapshots.actors.system", {
        module: label || "tunnel",
      });
    }
    if (kind === "admin") {
      return label
        ? t("tunnel.snapshots.actors.adminNamed", { name: label })
        : t("tunnel.snapshots.actors.admin");
    }
    if (kind === "user") {
      return label || t("tunnel.snapshots.actors.unknown");
    }
    if (kind === "deleted_user") {
      return t("tunnel.snapshots.actors.deletedUser");
    }
    if (kind === "unknown") {
      return t("tunnel.snapshots.actors.unknown");
    }
    const raw = (snap.created_by ?? "").trim();
    if (!raw) return "—";
    if (raw === "admin") {
      return t("tunnel.snapshots.actors.admin");
    }
    if (raw.startsWith("system:")) {
      return t("tunnel.snapshots.actors.system", {
        module: raw.slice("system:".length) || "tunnel",
      });
    }
    return t("tunnel.snapshots.actors.unknown");
  };

  if (isLoading) {
    return (
      <div className="py-6 flex justify-center">
        <Loader2 className="w-4 h-4 animate-spin text-primary" />
      </div>
    );
  }

  if (snapshots.length === 0) {
    return (
      <p className="text-sm text-muted-foreground py-6 text-center">
        {t("tunnel.snapshots.empty")}
      </p>
    );
  }

  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t("tunnel.snapshots.time")}</TableHead>
            <TableHead>{t("tunnel.snapshots.summary")}</TableHead>
            <TableHead>{t("tunnel.snapshots.type")}</TableHead>
            <TableHead>{t("tunnel.snapshots.actor")}</TableHead>
            {isAdmin && (
              <TableHead className="text-right">{t("tunnel.actions")}</TableHead>
            )}
          </TableRow>
        </TableHeader>
        <TableBody>
          {snapshots.map((snap) => {
            const snapAction =
              snap.action ??
              (snap.deleted
                ? "deleted"
                : snap.applied_at
                  ? "applied"
                  : "baseline");
            return (
              <TableRow key={snap.id}>
                <TableCell className="font-mono text-xs whitespace-nowrap">
                  {formatTimestamp(
                    snap.applied_at || snap.created,
                    i18n.language,
                  )}
                </TableCell>
                <TableCell className="text-xs">
                  {snap.deleted ? (
                    <span className="font-mono text-muted-foreground">
                      {snap.server_name || fallbackServerName || "—"}
                    </span>
                  ) : (
                    <div className="space-y-0.5">
                      <div className="font-mono font-medium">
                        {snap.server_name || fallbackServerName}
                      </div>
                      <div className="text-muted-foreground">
                        {t("tunnel.snapshots.counts", {
                          proxies: snap.proxy_count,
                          visitors: snap.visitor_count,
                        })}
                      </div>
                    </div>
                  )}
                </TableCell>
                <TableCell className="text-xs">
                  <Badge
                    variant={snap.deleted ? "destructive" : "secondary"}
                    className="text-[10px]"
                  >
                    {t(`tunnel.snapshots.actions.${snapAction}`, {
                      defaultValue: snapAction,
                    })}
                  </Badge>
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {formatSnapshotActor(snap)}
                </TableCell>
                {isAdmin && (
                  <TableCell className="text-right">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={Boolean(snap.deleted) || isRollbackPending}
                      onClick={() => onRequestRollback(snap)}
                      className="gap-1.5"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      {t("tunnel.snapshots.rollback")}
                    </Button>
                  </TableCell>
                )}
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
