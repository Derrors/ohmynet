import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Loader2 } from "lucide-react";
import { ddnsApi, type DNSProviderDTO } from "@/lib/ddns-api";
import type { SecretMetadata } from "@/lib/secrets-api";
import { formatApiError } from "@/lib/format-api-error";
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
import { formatDDNSAPIError } from "./ddns-helpers";

export interface DDNSProviderDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: DNSProviderDTO | null;
  providerTypes: string[];
  secrets: SecretMetadata[];
}

export function DDNSProviderDialog({
  open,
  onOpenChange,
  editing,
  providerTypes,
  secrets,
}: DDNSProviderDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [name, setName] = useState("");
  const [type, setType] = useState("cloudflare");
  const [cred, setCred] = useState("");
  const [enabled, setEnabled] = useState(true);

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setType(editing.type);
      setCred(editing.credential);
      setEnabled(editing.enabled);
    } else {
      setName("");
      setType(providerTypes[0] ?? "cloudflare");
      setCred(secrets[0]?.id ?? "");
      setEnabled(true);
    }
  }, [open, editing, providerTypes, secrets]);

  const saveMutation = useMutation({
    mutationFn: () => {
      const payload = {
        name: name.trim(),
        type,
        credential: cred,
        enabled,
      };
      return editing
        ? ddnsApi.updateProvider(editing.id, payload)
        : ddnsApi.createProvider(payload);
    },
    onSuccess: () => {
      toast.success(
        editing
          ? t("ddns.providers.updatedToast")
          : t("ddns.providers.createdToast"),
      );
      onOpenChange(false);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) => toast.error(formatApiError(t, err, { domain: "ddns" })),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {editing ? t("ddns.providers.edit") : t("ddns.providers.create")}
          </DialogTitle>
          <DialogDescription>
            {t("ddns.providers.credentialHint")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="prov-name">{t("ddns.providers.name")}</Label>
            <Input
              id="prov-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="cloudflare-main"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="prov-type">{t("ddns.providers.type")}</Label>
            <select
              id="prov-type"
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              {providerTypes.map((pt) => (
                <option key={pt} value={pt}>
                  {t(`ddns.providers.types.${pt}`, { defaultValue: pt })}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="prov-secret">
              {t("ddns.providers.credential")}
            </Label>
            <select
              id="prov-secret"
              value={cred}
              onChange={(e) => setCred(e.target.value)}
              className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              <option value="">
                {type === "fake"
                  ? t("ddns.providers.noSecret")
                  : t("ddns.providers.selectSecret")}
              </option>
              {secrets.map((sec) => (
                <option key={sec.id} value={sec.id}>
                  {sec.name} ({sec.kind})
                </option>
              ))}
            </select>
          </div>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <span>{t("ddns.records.enabled")}</span>
          </label>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("settings.secrets.cancel")}
          </Button>
          <Button
            onClick={() => saveMutation.mutate()}
            disabled={saveMutation.isPending || !name.trim()}
          >
            {saveMutation.isPending && (
              <Loader2 className="w-4 h-4 animate-spin" />
            )}
            <span>{t("settings.secrets.save")}</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DDNSDeleteProviderDialogProps {
  provider: DNSProviderDTO | null;
  onClose: () => void;
}

export function DDNSDeleteProviderDialog({
  provider,
  onClose,
}: DDNSDeleteProviderDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const deleteMutation = useMutation({
    mutationFn: (id: string) => ddnsApi.deleteProvider(id),
    onSuccess: () => {
      toast.success(t("ddns.providers.deletedToast"));
      onClose();
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) =>
      toast.error(formatDDNSAPIError(err, "ddns.providers.inUseError", t)),
  });

  return (
    <Dialog open={provider !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("ddns.providers.deleteTitle")}</DialogTitle>
          <DialogDescription>
            {t("ddns.providers.deleteDesc", { name: provider?.name })}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("settings.secrets.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={deleteMutation.isPending}
            onClick={() => provider && deleteMutation.mutate(provider.id)}
          >
            {t("settings.secrets.deleteConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
