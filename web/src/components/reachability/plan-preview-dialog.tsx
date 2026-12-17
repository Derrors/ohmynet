import * as React from "react";
import { CheckCircle2, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

export interface ReconcileManualAction {
  reason: string;
}

export interface ReconcilePlanPreviewDialogProps {
  open: boolean;
  title: string;
  description: string;
  contentClassName?: string;
  preamble?: React.ReactNode;
  warnings?: string[];
  planDrifted: boolean;
  driftedTitle: string;
  driftedBody: string;
  planInvalidated?: boolean;
  invalidatedTitle?: string;
  invalidatedBody?: string;
  manualActions?: ReconcileManualAction[];
  manualActionTitle?: string;
  expiresAtLabel?: string;
  expiresAtFormatted?: string;
  canRepreview: boolean;
  canApply: boolean;
  previewPending: boolean;
  applyPending: boolean;
  cancelLabel: string;
  repreviewLabel: string;
  confirmApplyLabel: string;
  applyingLabel: string;
  onClose: () => void;
  onRepreview: () => void;
  onApply: () => void;
  children: React.ReactNode;
}

export function ReconcilePlanPreviewDialog({
  open,
  title,
  description,
  contentClassName = "max-w-xl",
  preamble,
  warnings = [],
  planDrifted,
  driftedTitle,
  driftedBody,
  planInvalidated = false,
  invalidatedTitle,
  invalidatedBody,
  manualActions = [],
  manualActionTitle,
  expiresAtLabel,
  expiresAtFormatted,
  canRepreview,
  canApply,
  previewPending,
  applyPending,
  cancelLabel,
  repreviewLabel,
  confirmApplyLabel,
  applyingLabel,
  onClose,
  onRepreview,
  onApply,
  children,
}: ReconcilePlanPreviewDialogProps) {
  return (
    <Dialog open={open} onOpenChange={(isOpen) => !isOpen && onClose()}>
      <DialogContent className={contentClassName}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          {preamble}

          {warnings.length > 0 && (
            <div className="space-y-1.5">
              {warnings.map((w, idx) => (
                <div
                  key={idx}
                  className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
                >
                  {w}
                </div>
              ))}
            </div>
          )}

          {planDrifted && (
            <div
              role="alert"
              data-testid="plan-drifted-alert"
              className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-1.5"
            >
              <div className="font-semibold">{driftedTitle}</div>
              <p>{driftedBody}</p>
            </div>
          )}

          {!planDrifted && planInvalidated && invalidatedTitle && (
            <div
              role="alert"
              data-testid="plan-invalidated-alert"
              className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-800 dark:text-amber-300 space-y-1.5"
            >
              <div className="font-semibold">{invalidatedTitle}</div>
              {invalidatedBody && <p>{invalidatedBody}</p>}
            </div>
          )}

          {manualActions.length > 0 && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/50 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-1.5"
            >
              {manualActionTitle && (
                <div className="font-semibold">{manualActionTitle}</div>
              )}
              {manualActions.map((m, i) => (
                <div key={i}>{m.reason}</div>
              ))}
            </div>
          )}

          {children}

          {expiresAtLabel && expiresAtFormatted && (
            <div className="text-[11px] text-muted-foreground font-mono">
              {expiresAtLabel}: {expiresAtFormatted}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {cancelLabel}
          </Button>
          {(planDrifted || planInvalidated) && canRepreview ? (
            <Button
              type="button"
              onClick={onRepreview}
              disabled={previewPending}
            >
              {previewPending && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{repreviewLabel}</span>
            </Button>
          ) : (
            <Button
              type="button"
              onClick={onApply}
              disabled={applyPending || !canApply || planInvalidated}
            >
              {applyPending ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <CheckCircle2 className="w-4 h-4" />
              )}
              <span>{applyPending ? applyingLabel : confirmApplyLabel}</span>
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
