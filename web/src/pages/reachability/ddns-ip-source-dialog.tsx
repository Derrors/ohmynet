import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { AlertTriangle, Loader2 } from "lucide-react";
import { ddnsApi, type IPSourceDTO } from "@/lib/ddns-api";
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

export interface DDNSIPSourceDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: IPSourceDTO | null;
}

export function DDNSIPSourceDialog({
  open,
  onOpenChange,
  editing,
}: DDNSIPSourceDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const [name, setName] = useState("");
  const [kind, setKind] = useState<IPSourceDTO["kind"]>("interface");
  const [family, setFamily] = useState<4 | 6>(6);
  const [iface, setIface] = useState("");
  const [suffix, setSuffix] = useState("");
  const [prefixLen, setPrefixLen] = useState("64");
  const [matchPrefix, setMatchPrefix] = useState("");
  const [mac, setMAC] = useState("");
  const [staticIP, setStaticIP] = useState("");

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setKind(editing.kind);
      setFamily(editing.family);
      const p = editing.params ?? {};
      setIface(String(p.interface ?? ""));
      setSuffix(String(p.ipv6_suffix ?? ""));
      setPrefixLen(String(p.prefix_len ?? 64));
      setMatchPrefix(String(p.match_prefix ?? ""));
      setMAC(String(p.mac ?? ""));
      setStaticIP(String(p.ip ?? ""));
    } else {
      setName("");
      setKind("interface");
      setFamily(6);
      setIface("");
      setSuffix("");
      setPrefixLen("64");
      setMatchPrefix("");
      setMAC("");
      setStaticIP("");
    }
  }, [open, editing]);

  const handleKindChange = (nextKind: IPSourceDTO["kind"]) => {
    setKind(nextKind);
    if (nextKind === "upnp_wan") setFamily(4);
    if (nextKind === "neighbor") setFamily(6);
  };

  const saveMutation = useMutation({
    mutationFn: () => {
      let params: Record<string, unknown> = {};
      if (kind === "interface") {
        params = {
          ...(iface.trim() ? { interface: iface.trim() } : {}),
          ...(family === 6 && suffix.trim()
            ? {
                ipv6_suffix: suffix.trim(),
                prefix_len: Number.parseInt(prefixLen, 10) || 64,
              }
            : {}),
          ...(family === 6 && matchPrefix.trim()
            ? { match_prefix: matchPrefix.trim() }
            : {}),
        };
      } else if (kind === "neighbor") {
        params = {
          mac: mac.trim(),
          ...(iface.trim() ? { interface: iface.trim() } : {}),
        };
      } else if (kind === "static") {
        params = { ip: staticIP.trim() };
      }
      const payload = {
        name: name.trim(),
        kind,
        family,
        params,
      };
      return editing
        ? ddnsApi.updateIPSource(editing.id, payload)
        : ddnsApi.createIPSource(payload);
    },
    onSuccess: () => {
      toast.success(
        editing
          ? t("ddns.sources.updatedToast")
          : t("ddns.sources.createdToast"),
      );
      onOpenChange(false);
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) => toast.error(formatApiError(t, err, { domain: "ddns" })),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {editing ? t("ddns.sources.edit") : t("ddns.sources.create")}
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="src-name">{t("ddns.sources.name")}</Label>
            <Input
              id="src-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="nas-ipv6"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-2">
              <Label htmlFor="src-kind">{t("ddns.sources.kind")}</Label>
              <select
                id="src-kind"
                value={kind}
                onChange={(e) =>
                  handleKindChange(e.target.value as IPSourceDTO["kind"])
                }
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {(
                  [
                    "interface",
                    "upnp_wan",
                    "http_echo",
                    "neighbor",
                    "static",
                  ] as const
                ).map((k) => (
                  <option key={k} value={k}>
                    {t(`ddns.sources.kinds.${k}`)}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="src-family">{t("ddns.sources.family")}</Label>
              <select
                id="src-family"
                value={family}
                disabled={kind === "upnp_wan" || kind === "neighbor"}
                onChange={(e) =>
                  setFamily(Number(e.target.value) === 4 ? 4 : 6)
                }
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm disabled:opacity-60"
              >
                <option value={4}>IPv4</option>
                <option value={6}>IPv6</option>
              </select>
            </div>
          </div>

          {kind === "interface" && (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="src-iface">
                  {t("ddns.sources.interfaceLabel")}
                </Label>
                <Input
                  id="src-iface"
                  value={iface}
                  onChange={(e) => setIface(e.target.value)}
                  placeholder="eth0"
                />
              </div>
              {family === 6 && (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="sm:col-span-2 space-y-1.5">
                      <Label htmlFor="src-suffix">
                        {t("ddns.sources.ipv6SuffixLabel")}
                      </Label>
                      <Input
                        id="src-suffix"
                        value={suffix}
                        onChange={(e) => setSuffix(e.target.value)}
                        placeholder={t("ddns.sources.ipv6SuffixPlaceholder")}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="src-plen">
                        {t("ddns.sources.prefixLenLabel")}
                      </Label>
                      <Input
                        id="src-plen"
                        type="number"
                        min={48}
                        max={64}
                        value={prefixLen}
                        onChange={(e) => setPrefixLen(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="src-match">
                      {t("ddns.sources.matchPrefixLabel")}
                    </Label>
                    <Input
                      id="src-match"
                      value={matchPrefix}
                      onChange={(e) => setMatchPrefix(e.target.value)}
                      placeholder={t("ddns.sources.matchPrefixPlaceholder")}
                    />
                  </div>
                  {suffix.trim() !== "" && (
                    <div
                      role="note"
                      className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2"
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{t("ddns.sources.suffixWarning")}</span>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {kind === "neighbor" && (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="src-mac">{t("ddns.sources.macLabel")}</Label>
                <Input
                  id="src-mac"
                  value={mac}
                  onChange={(e) => setMAC(e.target.value)}
                  placeholder={t("ddns.sources.macPlaceholder")}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="src-n-iface">
                  {t("ddns.sources.interfaceLabel")}
                </Label>
                <Input
                  id="src-n-iface"
                  value={iface}
                  onChange={(e) => setIface(e.target.value)}
                  placeholder="eth0"
                />
              </div>
            </div>
          )}

          {kind === "static" && (
            <div className="space-y-1.5">
              <Label htmlFor="src-static-ip">
                {t("ddns.sources.staticIPLabel")}
              </Label>
              <Input
                id="src-static-ip"
                value={staticIP}
                onChange={(e) => setStaticIP(e.target.value)}
                placeholder={t("ddns.sources.staticIPPlaceholder")}
              />
            </div>
          )}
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

export interface DDNSDeleteIPSourceDialogProps {
  source: IPSourceDTO | null;
  onClose: () => void;
}

export function DDNSDeleteIPSourceDialog({
  source,
  onClose,
}: DDNSDeleteIPSourceDialogProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const deleteMutation = useMutation({
    mutationFn: (id: string) => ddnsApi.deleteIPSource(id),
    onSuccess: () => {
      toast.success(t("ddns.sources.deletedToast"));
      onClose();
      void queryClient.invalidateQueries({ queryKey: ["ddns"] });
    },
    onError: (err) =>
      toast.error(formatDDNSAPIError(err, "ddns.sources.inUseError", t)),
  });

  return (
    <Dialog open={source !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("ddns.sources.deleteTitle")}</DialogTitle>
          <DialogDescription>
            {t("ddns.sources.deleteDesc", { name: source?.name })}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("settings.secrets.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={deleteMutation.isPending}
            onClick={() => source && deleteMutation.mutate(source.id)}
          >
            {t("settings.secrets.deleteConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
