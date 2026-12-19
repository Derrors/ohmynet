import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Eye, EyeOff, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/http-client";
import { formatApiError } from "@/lib/format-api-error";
import {
  agentApi,
  type AgentDTO,
  type FRPSPlanPreview,
} from "@/lib/api/agent-api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatDiffValue } from "./agents-helpers";

interface AgentPairDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onPaired: (created: AgentDTO) => void;
}

export function AgentPairDialog({
  open,
  onOpenChange,
  onPaired,
}: AgentPairDialogProps) {
  const { t } = useTranslation();

  const [pairName, setPairName] = React.useState("");
  const [pairURL, setPairURL] = React.useState("");
  const [pairSPKI, setPairSPKI] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [showPairCode, setShowPairCode] = React.useState(false);
  const [pairError, setPairError] = React.useState("");
  const [pairMismatch, setPairMismatch] = React.useState<{
    expected: string;
    actual: string;
  } | null>(null);

  React.useEffect(() => {
    if (open) {
      setPairError("");
      setPairMismatch(null);
    }
  }, [open]);

  const pairMutation = useMutation({
    mutationFn: () =>
      agentApi.pair({
        name: pairName.trim(),
        url: pairURL.trim(),
        spki_sha256: pairSPKI.trim(),
        pair_code: pairCode.trim(),
      }),
    onSuccess: (created) => {
      toast.success(t("agents.pairSuccess", { name: created.name }));
      onOpenChange(false);
      setPairName("");
      setPairURL("");
      setPairSPKI("");
      setPairCode("");
      setPairError("");
      setPairMismatch(null);
      onPaired(created);
    },
    onError: (err) => {
      if (
        err instanceof APIError &&
        err.data?.code === "fingerprint_mismatch" &&
        typeof err.data?.expected_spki === "string" &&
        typeof err.data?.actual_spki === "string"
      ) {
        setPairMismatch({
          expected: err.data.expected_spki,
          actual: err.data.actual_spki,
        });
        setPairError(t("agents.spkiMismatchTitle"));
        return;
      }
      setPairMismatch(null);
      setPairError(formatApiError(t, err, { domain: "agent" }));
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setPairError("");
            pairMutation.mutate();
          }}
          className="space-y-4"
        >
          <DialogHeader>
            <DialogTitle>{t("agents.pairDialogTitle")}</DialogTitle>
            <DialogDescription>{t("agents.pairDialogDesc")}</DialogDescription>
          </DialogHeader>

          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="pair-name">{t("agents.pairFields.name")}</Label>
              <Input
                id="pair-name"
                value={pairName}
                onChange={(e) => setPairName(e.target.value)}
                placeholder="vps-edge-1"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pair-url">{t("agents.pairFields.url")}</Label>
              <Input
                id="pair-url"
                value={pairURL}
                onChange={(e) => setPairURL(e.target.value)}
                placeholder="https://vps.example.com:9443"
                className="font-mono text-sm"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pair-spki">{t("agents.pairFields.spki")}</Label>
              <Input
                id="pair-spki"
                value={pairSPKI}
                onChange={(e) => setPairSPKI(e.target.value)}
                placeholder="sha256:..."
                className="font-mono text-xs"
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pair-code">
                {t("agents.pairFields.pairCode")}
              </Label>
              <div className="relative">
                <Input
                  id="pair-code"
                  type={showPairCode ? "text" : "password"}
                  value={pairCode}
                  onChange={(e) => setPairCode(e.target.value)}
                  placeholder={t("agents.pairFields.pairCodePlaceholder")}
                  className="font-mono text-xs pr-9"
                  autoComplete="off"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPairCode((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  aria-label={t("agents.togglePairCode")}
                >
                  {showPairCode ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {pairError && (
            <div
              className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive space-y-1.5"
              role="alert"
            >
              <p className="font-medium">{pairError}</p>
              {pairMismatch && (
                <div className="space-y-1 font-mono text-[11px] break-all">
                  <div>
                    <span className="font-sans text-muted-foreground">
                      {t("agents.spkiExpectedLabel")}:{" "}
                    </span>
                    {pairMismatch.expected}
                  </div>
                  <div>
                    <span className="font-sans text-muted-foreground">
                      {t("agents.spkiActualLabel")}:{" "}
                    </span>
                    {pairMismatch.actual}
                  </div>
                </div>
              )}
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={pairMutation.isPending}>
              {pairMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("agents.confirmPair")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

interface AgentPreviewDiffDialogProps {
  preview: FRPSPlanPreview | null;
  isApplying: boolean;
  onClose: () => void;
  onApply: (preview: FRPSPlanPreview) => void;
}

export function AgentPreviewDiffDialog({
  preview,
  isApplying,
  onClose,
  onApply,
}: AgentPreviewDiffDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog
      open={Boolean(preview)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="sm:max-w-xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {preview?.mode === "revert"
              ? t("agents.revertPreviewTitle")
              : t("agents.applyPreviewTitle")}
          </DialogTitle>
          <DialogDescription>
            {t("agents.previewDesc", {
              name: preview?.agent_name ?? "",
              version: preview?.current_version ?? "0",
            })}
          </DialogDescription>
        </DialogHeader>

        {preview && (
          <div className="space-y-3">
            {preview.warnings && preview.warnings.length > 0 && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 space-y-1">
                {preview.warnings.map((w) => (
                  <div key={w} className="flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      {w === "frps_tls_force_disabled"
                        ? t("agents.warnings.tlsForceDisabled")
                        : w}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {preview.noop ? (
              <p className="text-sm text-muted-foreground py-4 text-center">
                {t("agents.previewNoop")}
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("agents.diffTable.field")}</TableHead>
                    <TableHead>{t("agents.diffTable.action")}</TableHead>
                    <TableHead>{t("agents.diffTable.before")}</TableHead>
                    <TableHead>{t("agents.diffTable.after")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {preview.diffs.map((d) => (
                    <TableRow key={d.field}>
                      <TableCell className="font-mono text-xs font-medium">
                        {d.field}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="text-[11px]">
                          {d.action}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {formatDiffValue(d.before)}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-foreground">
                        {formatDiffValue(d.after)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            disabled={!preview || preview.noop || isApplying}
            onClick={() => {
              if (!preview) return;
              onApply(preview);
            }}
          >
            {isApplying && <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />}
            {t("agents.confirmApply")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface AgentRotateTokenDialogProps {
  target: AgentDTO | null;
  isPending: boolean;
  onClose: () => void;
  onConfirm: (agentId: string) => void;
}

export function AgentRotateTokenDialog({
  target,
  isPending,
  onClose,
  onConfirm,
}: AgentRotateTokenDialogProps) {
  const { t } = useTranslation();

  return (
    <AlertDialog
      open={Boolean(target)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("agents.rotateDialogTitle")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t("agents.rotateDialogDesc", {
              name: target?.name ?? "",
            })}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            onClick={(e) => {
              e.preventDefault();
              if (target) {
                onConfirm(target.id);
              }
            }}
            disabled={isPending}
          >
            {isPending && <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />}
            {t("agents.rotateToken")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

interface AgentUnpairDialogProps {
  target: AgentDTO | null;
  onClose: () => void;
  onUnpaired: () => void;
}

export function AgentUnpairDialog({
  target,
  onClose,
  onUnpaired,
}: AgentUnpairDialogProps) {
  const { t } = useTranslation();

  const [deleteForce, setDeleteForce] = React.useState(false);
  const [deleteError, setDeleteError] = React.useState("");
  const [deleteRefs, setDeleteRefs] = React.useState<string[]>([]);

  React.useEffect(() => {
    if (target) {
      setDeleteForce(target.status !== "online");
      setDeleteError("");
      setDeleteRefs([]);
    }
  }, [target]);

  const deleteMutation = useMutation({
    mutationFn: ({ id, force }: { id: string; force: boolean }) =>
      agentApi.remove(id, force),
    onSuccess: () => {
      toast.success(t("agents.unpairSuccess"));
      setDeleteForce(false);
      setDeleteError("");
      setDeleteRefs([]);
      onClose();
      onUnpaired();
    },
    onError: (err) => {
      setDeleteError(formatApiError(t, err, { domain: "agent" }));
      if (err instanceof APIError) {
        const refs = Array.isArray(err.data?.references)
          ? (err.data?.references as string[])
          : [];
        setDeleteRefs(refs);
      } else {
        setDeleteRefs([]);
      }
    },
  });

  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(open) => {
        if (!open) {
          onClose();
          setDeleteError("");
          setDeleteRefs([]);
        }
      }}
    >
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("agents.unpairDialogTitle")}</DialogTitle>
          <DialogDescription>
            {t("agents.unpairDialogDesc", {
              name: target?.name ?? "",
            })}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 text-xs">
          <div className="flex items-center justify-between rounded-lg border border-border/60 p-3">
            <div className="pr-3">
              <Label
                htmlFor="agent-force-delete"
                className="text-xs font-medium cursor-pointer"
              >
                {t("agents.forceUnpairLabel")}
              </Label>
              <p className="text-[11px] text-muted-foreground mt-0.5">
                {t("agents.forceUnpairHint")}
              </p>
            </div>
            <Switch
              id="agent-force-delete"
              checked={deleteForce}
              onCheckedChange={setDeleteForce}
            />
          </div>

          {deleteError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-destructive space-y-1"
            >
              <p>{deleteError}</p>
              {deleteRefs.length > 0 && (
                <ul className="list-disc pl-4 font-mono">
                  {deleteRefs.map((ref) => (
                    <li key={ref}>{ref}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            variant="destructive"
            disabled={deleteMutation.isPending}
            onClick={() => {
              if (!target) return;
              setDeleteError("");
              setDeleteRefs([]);
              deleteMutation.mutate({
                id: target.id,
                force: deleteForce,
              });
            }}
          >
            {deleteMutation.isPending && (
              <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
            )}
            {t("agents.unpair")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
