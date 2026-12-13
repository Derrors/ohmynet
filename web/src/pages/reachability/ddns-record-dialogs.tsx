import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, CheckCircle2, Loader2 } from "lucide-react";
import type {
  DNSProviderDTO,
  DNSRecordDTO,
  IPSourceDTO,
  ManualAction,
  PlanPreview,
  RecordDraft,
} from "@/lib/api";
import { formatTimestamp } from "@/lib/utils";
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
import { opBadgeClass } from "./ddns-helpers";

export interface DDNSRecordFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: DNSRecordDTO | null;
  providers: DNSProviderDTO[];
  sources: IPSourceDTO[];
  previewPending: boolean;
  onPreviewDraft: (draft: RecordDraft, editing: DNSRecordDTO | null) => void;
}

export function DDNSRecordFormDialog({
  open,
  onOpenChange,
  editing,
  providers,
  sources,
  previewPending,
  onPreviewDraft,
}: DDNSRecordFormDialogProps) {
  const { t } = useTranslation();

  const [provider, setProvider] = useState("");
  const [zone, setZone] = useState("");
  const [name, setName] = useState("");
  const [type, setType] = useState<"A" | "AAAA">("AAAA");
  const [source, setSource] = useState("");
  const [ttl, setTTL] = useState("300");
  const [proxied, setProxied] = useState(false);
  const [verifyNS, setVerifyNS] = useState(false);

  useEffect(() => {
    if (!open) return;
    if (editing) {
      setProvider(editing.provider);
      setZone(editing.zone);
      setName(editing.name);
      setType(editing.type);
      setSource(editing.source);
      setTTL(String(editing.ttl || 300));
      setProxied(editing.proxied);
      setVerifyNS(editing.verify_ns);
    } else {
      const defaultType: "A" | "AAAA" = sources.some((s) => s.family === 6)
        ? "AAAA"
        : "A";
      const firstMatch = sources.find(
        (s) => s.family === (defaultType === "AAAA" ? 6 : 4),
      );
      setProvider(providers[0]?.id ?? "");
      setZone("");
      setName("");
      setType(defaultType);
      setSource(firstMatch?.id ?? "");
      setTTL("300");
      setProxied(false);
      setVerifyNS(false);
    }
  }, [open, editing, providers, sources]);

  const matchingSources = sources.filter(
    (s) => s.family === (type === "AAAA" ? 6 : 4),
  );
  const selectedProvObj = providers.find((p) => p.id === provider);

  const handleTypeChange = (nextType: "A" | "AAAA") => {
    setType(nextType);
    const wantFam = nextType === "AAAA" ? 6 : 4;
    const firstMatch = sources.find((s) => s.family === wantFam);
    setSource(firstMatch?.id ?? "");
  };

  const handleSubmit = () => {
    const draft: RecordDraft = {
      provider,
      zone: zone.trim(),
      name: name.trim(),
      type,
      source,
      ttl: Number.parseInt(ttl, 10) || 300,
      proxied: selectedProvObj?.type === "cloudflare" ? proxied : false,
      enabled: editing ? editing.enabled : true,
      verify_ns: verifyNS,
    };
    onPreviewDraft(draft, editing);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            {editing
              ? t("ddns.records.formEditTitle")
              : t("ddns.records.formCreateTitle")}
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="rec-provider">
                {t("ddns.records.providerLabel")}
              </Label>
              <select
                id="rec-provider"
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.type})
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rec-type">{t("ddns.records.typeLabel")}</Label>
              <select
                id="rec-type"
                value={type}
                onChange={(e) =>
                  handleTypeChange(e.target.value as "A" | "AAAA")
                }
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="A">A (IPv4)</option>
                <option value="AAAA">AAAA (IPv6)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="rec-zone">{t("ddns.records.zoneLabel")}</Label>
              <Input
                id="rec-zone"
                value={zone}
                onChange={(e) => setZone(e.target.value)}
                placeholder={t("ddns.records.zonePlaceholder")}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rec-name">{t("ddns.records.nameLabel")}</Label>
              <Input
                id="rec-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("ddns.records.namePlaceholder")}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="rec-source">
                {t("ddns.records.sourceLabel")}
              </Label>
              <select
                id="rec-source"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {matchingSources.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.kind})
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rec-ttl">{t("ddns.records.ttlLabel")}</Label>
              <Input
                id="rec-ttl"
                type="number"
                min={1}
                max={86400}
                value={ttl}
                onChange={(e) => setTTL(e.target.value)}
              />
            </div>
          </div>

          <div className="space-y-2">
            {selectedProvObj?.type === "cloudflare" && (
              <label className="flex items-center gap-2 text-sm cursor-pointer">
                <input
                  type="checkbox"
                  checked={proxied}
                  onChange={(e) => setProxied(e.target.checked)}
                />
                <span>{t("ddns.records.proxiedLabel")}</span>
              </label>
            )}
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                checked={verifyNS}
                onChange={(e) => setVerifyNS(e.target.checked)}
              />
              <span>{t("ddns.records.verifyNSLabel")}</span>
            </label>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("settings.secrets.cancel")}
          </Button>
          <Button
            onClick={handleSubmit}
            disabled={
              previewPending ||
              !provider ||
              !source ||
              !zone.trim() ||
              !name.trim()
            }
          >
            {previewPending && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>
              {previewPending
                ? t("ddns.records.previewing")
                : t("ddns.records.previewBtn")}
            </span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DDNSDeleteRecordDialogProps {
  record: DNSRecordDTO | null;
  onClose: () => void;
  previewPending: boolean;
  onPreviewDelete: (record: DNSRecordDTO, deleteRemote: boolean) => void;
}

export function DDNSDeleteRecordDialog({
  record,
  onClose,
  previewPending,
  onPreviewDelete,
}: DDNSDeleteRecordDialogProps) {
  const { t } = useTranslation();
  const [deleteRemote, setDeleteRemote] = useState(false);

  useEffect(() => {
    if (record) setDeleteRemote(false);
  }, [record]);

  return (
    <Dialog open={record !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("ddns.records.deleteTitle")}</DialogTitle>
          <DialogDescription>{t("ddns.records.deleteDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-1">
          <div className="rounded-lg border border-border/70 bg-secondary/20 p-3 font-mono text-xs">
            {record?.name} ({record?.type})
          </div>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input
              type="checkbox"
              checked={deleteRemote}
              onChange={(e) => setDeleteRemote(e.target.checked)}
            />
            <span>{t("ddns.records.deleteRemoteLabel")}</span>
          </label>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("settings.secrets.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={previewPending}
            onClick={() => record && onPreviewDelete(record, deleteRemote)}
          >
            {previewPending && <Loader2 className="w-4 h-4 animate-spin" />}
            <span>{t("ddns.records.previewDeleteBtn")}</span>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DDNSPlanPreviewDialogProps {
  preview: PlanPreview | null;
  planDrifted: boolean;
  manualActions: ManualAction[];
  canRepreview: boolean;
  previewPending: boolean;
  applyPending: boolean;
  locale: string;
  onClose: () => void;
  onRepreview: () => void;
  onApply: (planId: string) => void;
}

export function DDNSPlanPreviewDialog({
  preview,
  planDrifted,
  manualActions,
  canRepreview,
  previewPending,
  applyPending,
  locale,
  onClose,
  onRepreview,
  onApply,
}: DDNSPlanPreviewDialogProps) {
  const { t } = useTranslation();

  return (
    <Dialog open={preview !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("ddns.plan.title")}</DialogTitle>
          <DialogDescription>{t("ddns.plan.description")}</DialogDescription>
        </DialogHeader>

        {preview && (
          <div className="space-y-4">
            {preview.desired_ip && (
              <div className="flex items-center justify-between text-xs rounded-lg border border-border/70 bg-secondary/20 px-3 py-2">
                <span className="text-muted-foreground">
                  {t("ddns.plan.desiredIP")}
                </span>
                <span className="font-mono font-semibold">
                  {preview.desired_ip}
                </span>
              </div>
            )}

            {preview.overwrite_existing && preview.existing_remote && (
              <div
                role="alert"
                className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 flex items-start gap-2.5 text-xs text-amber-700 dark:text-amber-300"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold">
                    {t("ddns.plan.overwriteTitle")}
                  </div>
                  <div>
                    {t("ddns.plan.overwriteBody", {
                      oldIP: preview.existing_remote.value,
                      newIP: preview.desired_ip,
                    })}
                  </div>
                </div>
              </div>
            )}

            {(preview.plan.warns ?? []).length > 0 && (
              <div className="space-y-1.5">
                {(preview.plan.warns ?? []).map((w, idx) => (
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
                className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-2"
              >
                <div className="font-semibold">
                  {t("ddns.plan.driftedTitle")}
                </div>
                <p>{t("ddns.plan.driftedBody")}</p>
              </div>
            )}

            {manualActions.length > 0 && (
              <div
                role="alert"
                className="rounded-xl border border-rose-500/50 bg-rose-500/10 p-3.5 text-xs text-rose-600 dark:text-rose-400 space-y-1.5"
              >
                <div className="font-semibold">
                  {t("ddns.plan.manualActionTitle")}
                </div>
                {manualActions.map((m, i) => (
                  <div key={i}>{m.reason}</div>
                ))}
              </div>
            )}

            {/* Change steps */}
            <div className="space-y-2">
              {preview.plan.changes.map((ch, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-border/70 p-3 space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold break-all">
                      {ch.target}
                    </span>
                    <Badge variant="outline" className={opBadgeClass(ch.op)}>
                      {t(`ddns.plan.ops.${ch.op}`, { defaultValue: ch.op })}
                    </Badge>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
                    <div className="rounded bg-secondary/40 px-2 py-1">
                      <span className="text-muted-foreground mr-1">
                        {t("ddns.plan.before")}:
                      </span>
                      {ch.before && typeof ch.before.value === "string"
                        ? ch.before.value
                        : "-"}
                    </div>
                    <div className="rounded bg-secondary/40 px-2 py-1">
                      <span className="text-muted-foreground mr-1">
                        {t("ddns.plan.after")}:
                      </span>
                      {ch.after && typeof ch.after.value === "string"
                        ? ch.after.value
                        : "-"}
                    </div>
                  </div>
                </div>
              ))}
            </div>

            <div className="text-[11px] text-muted-foreground font-mono">
              {t("ddns.plan.expiresAt")}:{" "}
              {formatTimestamp(preview.expires_at, locale)}
            </div>
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("ddns.plan.cancel")}
          </Button>
          {planDrifted && canRepreview ? (
            <Button onClick={onRepreview} disabled={previewPending}>
              {previewPending && <Loader2 className="w-4 h-4 animate-spin" />}
              <span>{t("ddns.plan.repreview")}</span>
            </Button>
          ) : (
            <Button
              onClick={() => preview && onApply(preview.plan_id)}
              disabled={applyPending || !preview}
            >
              {applyPending ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <CheckCircle2 className="w-4 h-4" />
              )}
              <span>
                {applyPending
                  ? t("ddns.plan.applying")
                  : t("ddns.plan.confirmApply")}
              </span>
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
