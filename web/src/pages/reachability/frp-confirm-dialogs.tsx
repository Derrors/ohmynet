import { useTranslation } from "react-i18next";
import type {
  FRPProxyDTO,
  FRPServerDTO,
  FRPServerSnapshotSummary,
  FRPVisitorDTO,
} from "@/lib/tunnel-api";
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

export interface FRPConfirmDialogsProps {
  discardConfirmOpen: boolean;
  onCloseDiscard: () => void;
  onConfirmDiscard: () => void;
  isDiscardPending: boolean;
  rollbackTarget: FRPServerSnapshotSummary | null;
  onCloseRollback: () => void;
  onConfirmRollback: (snap: FRPServerSnapshotSummary) => void;
  isRollbackPending: boolean;
  deletingServer: FRPServerDTO | null;
  onCloseDeleteServer: () => void;
  onConfirmDeleteServer: (id: string) => void;
  deletingProxy: FRPProxyDTO | null;
  onCloseDeleteProxy: () => void;
  onConfirmDeleteProxy: (id: string) => void;
  deletingVisitor: FRPVisitorDTO | null;
  onCloseDeleteVisitor: () => void;
  onConfirmDeleteVisitor: (id: string) => void;
}

export function FRPConfirmDialogs({
  discardConfirmOpen,
  onCloseDiscard,
  onConfirmDiscard,
  isDiscardPending,
  rollbackTarget,
  onCloseRollback,
  onConfirmRollback,
  isRollbackPending,
  deletingServer,
  onCloseDeleteServer,
  onConfirmDeleteServer,
  deletingProxy,
  onCloseDeleteProxy,
  onConfirmDeleteProxy,
  deletingVisitor,
  onCloseDeleteVisitor,
  onConfirmDeleteVisitor,
}: FRPConfirmDialogsProps) {
  const { t } = useTranslation();

  return (
    <>
      {/* 放弃暂存变更确认 */}
      <AlertDialog
        open={discardConfirmOpen}
        onOpenChange={(o) => !o && onCloseDiscard()}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.pending.discardTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.pending.discardDesc")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={onConfirmDiscard}
              disabled={isDiscardPending}
            >
              {t("tunnel.pending.discard")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 快照回滚确认 */}
      <AlertDialog
        open={Boolean(rollbackTarget)}
        onOpenChange={(o) => !o && onCloseRollback()}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.snapshots.rollbackTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.snapshots.rollbackDesc", {
                hash: rollbackTarget?.content_hash?.slice(0, 8) ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => rollbackTarget && onConfirmRollback(rollbackTarget)}
              disabled={isRollbackPending}
            >
              {t("tunnel.snapshots.rollback")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 删除服务器 / 代理 / Visitor 确认 */}
      <AlertDialog
        open={Boolean(deletingServer)}
        onOpenChange={(o) => !o && onCloseDeleteServer()}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("tunnel.deleteServerTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteServerDesc", {
                name: deletingServer?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingServer && onConfirmDeleteServer(deletingServer.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={Boolean(deletingProxy)}
        onOpenChange={(o) => !o && onCloseDeleteProxy()}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("tunnel.deleteProxyTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteProxyDesc", { name: deletingProxy?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingProxy && onConfirmDeleteProxy(deletingProxy.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={Boolean(deletingVisitor)}
        onOpenChange={(o) => !o && onCloseDeleteVisitor()}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("tunnel.deleteVisitorTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("tunnel.deleteVisitorDesc", {
                name: deletingVisitor?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() =>
                deletingVisitor && onConfirmDeleteVisitor(deletingVisitor.id)
              }
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
