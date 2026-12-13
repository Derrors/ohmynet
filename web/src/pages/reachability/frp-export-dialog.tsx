import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Copy,
  Download,
  Loader2,
} from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import {
  tunnelApi,
  type FRPServerDTO,
} from "@/lib/tunnel-api";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

// ==================== Export TOML Dialog ====================

export interface ExportTomlDialogProps {
  server: FRPServerDTO | null;
  onClose: () => void;
  isAdmin: boolean;
}

export function ExportTomlDialog({
  server,
  onClose,
  isAdmin,
}: ExportTomlDialogProps) {
  const { t } = useTranslation();
  const [includeSecrets, setIncludeSecrets] = React.useState(false);

  React.useEffect(() => {
    if (!server) setIncludeSecrets(false);
  }, [server]);

  const exportQuery = useQuery({
    queryKey: ["tunnel", "export", server?.id, includeSecrets],
    queryFn: () => tunnelApi.exportServer(server!.id, includeSecrets),
    enabled: Boolean(server),
  });

  const handleCopy = async () => {
    if (!exportQuery.data?.toml) return;
    const ok = await copyToClipboard(exportQuery.data.toml);
    if (ok) {
      toast.success(t("tunnel.copiedToast"));
    }
  };

  const handleDownload = () => {
    if (!exportQuery.data?.toml || !server) return;
    const blob = new Blob([exportQuery.data.toml], {
      type: "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${server.name}-frpc.toml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog open={Boolean(server)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {t("tunnel.exportTitle", { name: server?.name ?? "" })}
          </DialogTitle>
          <DialogDescription>{t("tunnel.exportDesc")}</DialogDescription>
        </DialogHeader>

        {isAdmin && (
          <div className="flex items-center justify-between rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs">
            <Label htmlFor="frp-export-secrets" className="cursor-pointer">
              {t("tunnel.exportIncludeSecrets")}
            </Label>
            <Switch
              id="frp-export-secrets"
              checked={includeSecrets}
              onCheckedChange={setIncludeSecrets}
            />
          </div>
        )}

        {exportQuery.isLoading ? (
          <div className="py-10 flex justify-center">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : exportQuery.error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {exportQuery.error instanceof APIError
              ? exportQuery.error.message
              : String(exportQuery.error)}
          </div>
        ) : (
          <pre className="rounded-lg border border-border bg-muted/40 p-3 text-xs font-mono overflow-x-auto max-h-[50vh] whitespace-pre-wrap break-all">
            {exportQuery.data?.toml ?? ""}
          </pre>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={!exportQuery.data?.toml}
            onClick={() => void handleCopy()}
            className="gap-1.5"
          >
            <Copy className="w-3.5 h-3.5" />
            {t("tunnel.copy")}
          </Button>
          <Button
            type="button"
            disabled={!exportQuery.data?.toml}
            onClick={handleDownload}
            className="gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            {t("tunnel.download")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
