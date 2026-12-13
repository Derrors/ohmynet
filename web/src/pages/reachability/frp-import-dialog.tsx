import * as React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  FileUp,
  KeyRound,
  Loader2,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import {
  tunnelApi,
  type FRPImportConflictMode,
  type FRPImportPreviewResponse,
} from "@/lib/tunnel-api";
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
  textareaClass,
} from "./frp-dialog-shared";

// ==================== Podux Import Dialog (§6) ====================

export interface ImportPoduxDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}

export function ImportPoduxDialog({
  open,
  onOpenChange,
  onImported,
}: ImportPoduxDialogProps) {
  const { t } = useTranslation();
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null);
  const [tomlText, setTomlText] = React.useState("");
  const [preview, setPreview] = React.useState<FRPImportPreviewResponse | null>(
    null,
  );
  const [conflictMode, setConflictMode] =
    React.useState<FRPImportConflictMode>("skip");
  const [serverNameOverride, setServerNameOverride] = React.useState("");
  const [errorMsg, setErrorMsg] = React.useState("");

  React.useEffect(() => {
    if (!open) {
      setSelectedFile(null);
      setTomlText("");
      setPreview(null);
      setConflictMode("skip");
      setServerNameOverride("");
      setErrorMsg("");
    }
  }, [open]);

  const previewMutation = useMutation({
    mutationFn: () =>
      selectedFile
        ? tunnelApi.previewImportFile(selectedFile)
        : tunnelApi.previewImportToml(tomlText),
    onSuccess: (data) => {
      setPreview(data);
      setServerNameOverride(data.server.name);
      setErrorMsg("");
    },
    onError: (err) => {
      setErrorMsg(err instanceof APIError ? err.message : String(err));
    },
  });

  const confirmMutation = useMutation({
    mutationFn: () => {
      const opts = {
        conflict_mode: conflictMode,
        server_name_override: serverNameOverride.trim() || undefined,
      };
      return selectedFile
        ? tunnelApi.confirmImportFile(selectedFile, opts)
        : tunnelApi.confirmImportToml(tomlText, opts);
    },
    onSuccess: (res) => {
      toast.success(
        t("tunnel.importSuccess", {
          proxies: res.proxies_created + res.proxies_renamed,
          visitors: res.visitors_created + res.visitors_renamed,
          secrets: res.secrets_created,
        }),
      );
      onImported();
      onOpenChange(false);
    },
    onError: (err) => {
      setErrorMsg(err instanceof APIError ? err.message : String(err));
    },
  });

  const canPreview = Boolean(selectedFile || tomlText.trim());

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileUp className="w-5 h-5 text-primary" />
            {t("tunnel.importTitle")}
          </DialogTitle>
          <DialogDescription>{t("tunnel.importDesc")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="frp-import-file">{t("tunnel.importUploadLabel")}</Label>
            <Input
              id="frp-import-file"
              type="file"
              accept=".toml,.zip"
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null;
                setSelectedFile(f);
                setPreview(null);
                setErrorMsg("");
              }}
            />
            <p className="text-[11px] text-muted-foreground">
              {t("tunnel.importSizeLimit")}
            </p>
          </div>

          {!selectedFile && (
            <div className="space-y-1.5">
              <Label htmlFor="frp-import-toml">{t("tunnel.importPasteLabel")}</Label>
              <textarea
                id="frp-import-toml"
                className={`${textareaClass} min-h-[120px]`}
                value={tomlText}
                onChange={(e) => {
                  setTomlText(e.target.value);
                  setPreview(null);
                }}
                placeholder={'serverAddr = "frps.example.com"\nserverPort = 7000'}
              />
            </div>
          )}

          <div className="flex justify-end">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!canPreview || previewMutation.isPending}
              onClick={() => previewMutation.mutate()}
            >
              {previewMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("tunnel.importPreviewBtn")}
            </Button>
          </div>

          {preview && (
            <div className="space-y-3 rounded-xl border border-border/70 bg-muted/30 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-sm">
                  {preview.server.server_addr}:{preview.server.server_port} (
                  {preview.server.protocol})
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline">{preview.format.toUpperCase()}</Badge>
                  {preview.server.is_duplicate && (
                    <Badge variant="secondary">
                      {t("tunnel.importDuplicate")}
                    </Badge>
                  )}
                  {preview.server.will_disable && (
                    <Badge variant="destructive">
                      {t("tunnel.importWillDisable")}
                    </Badge>
                  )}
                  {preview.server.secret_fields.length > 0 && (
                    <Badge variant="outline" className="gap-1">
                      <KeyRound className="w-3 h-3" />
                      {t("tunnel.importVaultBadge", {
                        count: preview.server.secret_fields.length,
                      })}
                    </Badge>
                  )}
                </div>
              </div>

              {preview.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 space-y-1 text-amber-800 dark:text-amber-300">
                  <div className="font-medium flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    {t("tunnel.importWarnings", {
                      count: preview.warnings.length,
                    })}
                  </div>
                  <ul className="list-disc pl-5 space-y-0.5">
                    {preview.warnings.map((w, idx) => (
                      <li key={idx}>
                        <span className="font-mono">{w.code}</span>
                        {w.target ? ` [${w.target}]` : ""}
                        {w.detail ? `: ${w.detail}` : ""}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="font-medium">
                  {t("tunnel.proxies")} ({preview.proxies.length})
                </div>
                {preview.proxies.length === 0 ? (
                  <p className="text-muted-foreground">{t("tunnel.noProxies")}</p>
                ) : (
                  <div className="space-y-1 max-h-40 overflow-y-auto">
                    {preview.proxies.map((p) => (
                      <div
                        key={p.name}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/50"
                      >
                        <div>
                          <span className="font-medium font-mono">{p.name}</span>{" "}
                          <Badge variant="outline" className="text-[10px]">
                            {p.proxy_type}
                          </Badge>
                          {p.original_name && (
                            <span className="text-muted-foreground ml-1.5">
                              ({p.original_name})
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          {p.secret_fields.length > 0 && (
                            <Badge variant="outline" className="text-[10px] gap-1">
                              <KeyRound className="w-2.5 h-2.5" />
                              {t("tunnel.importVaultBadge", {
                                count: p.secret_fields.length,
                              })}
                            </Badge>
                          )}
                          {p.is_duplicate && (
                            <Badge variant="secondary" className="text-[10px]">
                              {t("tunnel.importDuplicate")}
                            </Badge>
                          )}
                          {p.will_reject && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillReject")}
                            </Badge>
                          )}
                          {p.will_disable && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillDisable")}
                            </Badge>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <div className="font-medium">
                  {t("tunnel.visitors")} ({preview.visitors.length})
                </div>
                {preview.visitors.length === 0 ? (
                  <p className="text-muted-foreground">{t("tunnel.noVisitors")}</p>
                ) : (
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {preview.visitors.map((v) => (
                      <div
                        key={v.name}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-card px-2.5 py-1.5 border border-border/50"
                      >
                        <div>
                          <span className="font-medium font-mono">{v.name}</span>{" "}
                          <Badge variant="outline" className="text-[10px]">
                            {v.visitor_type}
                          </Badge>
                          <span className="text-muted-foreground ml-1.5 font-mono">
                            → {v.server_name}
                          </span>
                        </div>
                        <div className="flex items-center gap-1">
                          {v.secret_fields.length > 0 && (
                            <Badge variant="outline" className="text-[10px] gap-1">
                              <KeyRound className="w-2.5 h-2.5" />
                              {t("tunnel.importVaultBadge", {
                                count: v.secret_fields.length,
                              })}
                            </Badge>
                          )}
                          {v.will_disable && (
                            <Badge variant="destructive" className="text-[10px]">
                              {t("tunnel.importWillDisable")}
                            </Badge>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-border/50">
                <div className="space-y-1">
                  <Label htmlFor="frp-import-srv-name">
                    {t("tunnel.importServerName")}
                  </Label>
                  <Input
                    id="frp-import-srv-name"
                    value={serverNameOverride}
                    onChange={(e) => setServerNameOverride(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <Label>{t("tunnel.importConflictMode")}</Label>
                  <Select
                    value={conflictMode}
                    onValueChange={(v) =>
                      setConflictMode(v as FRPImportConflictMode)
                    }
                  >
                    <SelectTrigger aria-label={t("tunnel.importConflictMode")}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="skip">
                        {t("tunnel.conflictSkip")}
                      </SelectItem>
                      <SelectItem value="rename">
                        {t("tunnel.conflictRename")}
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </div>
          )}

          {errorMsg && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {errorMsg}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            disabled={!preview || Boolean(preview.server.will_reject) || confirmMutation.isPending}
            onClick={() => confirmMutation.mutate()}
          >
            {confirmMutation.isPending && (
              <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
            )}
            {t("tunnel.importConfirmBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
