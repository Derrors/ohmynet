import * as React from "react";
import { useTranslation } from "react-i18next";
import { Pin, RotateCcw, X } from "lucide-react";
import { isValidIP, normalizeIP } from "@/lib/device-ip";
import type {
  DeviceCreateInput,
  DeviceDTO,
  DeviceKind,
  DeviceUpdateInput,
} from "@/lib/api/traffic-types";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export interface DeviceFormInitialDraft {
  name?: string;
  kind?: DeviceKind;
  ips?: string[];
}

const MAC_ADDR_RE = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;

function normalizeMACInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!MAC_ADDR_RE.test(trimmed)) return null;
  return trimmed.replace(/-/g, ":").toLowerCase();
}

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

interface DeviceFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: DeviceDTO | null;
  initialDraft?: DeviceFormInitialDraft | null;
  allowedKinds: string[];
  isSaving: boolean;
  submitError: string;
  onClearSubmitError: () => void;
  onCreate: (payload: DeviceCreateInput) => void;
  onUpdate: (id: string, body: DeviceUpdateInput) => void;
}

export function DeviceFormDialog({
  open,
  onOpenChange,
  editing,
  initialDraft,
  allowedKinds,
  isSaving,
  submitError,
  onClearSubmitError,
  onCreate,
  onUpdate,
}: DeviceFormDialogProps) {
  const { t } = useTranslation();

  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<DeviceKind>("client");
  const [mac, setMac] = React.useState("");
  const [aliasMacs, setAliasMacs] = React.useState<string[]>([]);
  const [aliasMacDraft, setAliasMacDraft] = React.useState("");
  const [hostname, setHostname] = React.useState("");
  const [vendor, setVendor] = React.useState("");
  const [model, setModel] = React.useState("");
  const [resetHostnameAuto, setResetHostnameAuto] = React.useState(false);
  const [resetVendorAuto, setResetVendorAuto] = React.useState(false);
  const [resetModelAuto, setResetModelAuto] = React.useState(false);
  const [ips, setIps] = React.useState<string[]>([]);
  const [ipDraft, setIpDraft] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [localError, setLocalError] = React.useState("");

  const editingId = editing?.id ?? null;
  const editingRef = React.useRef(editing);
  editingRef.current = editing;
  const initialDraftRef = React.useRef(initialDraft);
  initialDraftRef.current = initialDraft;
  const wasOpenRef = React.useRef(false);
  const prevEditingIdRef = React.useRef<string | null>(null);

  React.useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      prevEditingIdRef.current = null;
      return;
    }
    if (wasOpenRef.current && prevEditingIdRef.current === editingId) {
      return;
    }
    wasOpenRef.current = true;
    prevEditingIdRef.current = editingId;
    const currentEditing = editingRef.current;
    const draft = initialDraftRef.current;
    setLocalError("");
    setResetHostnameAuto(false);
    setResetVendorAuto(false);
    setResetModelAuto(false);
    setAliasMacDraft("");
    setIpDraft("");
    if (currentEditing) {
      setName(currentEditing.name);
      setKind(currentEditing.kind || "client");
      setMac(currentEditing.mac || "");
      setAliasMacs(
        Array.isArray(currentEditing.alias_macs)
          ? [...currentEditing.alias_macs]
          : [],
      );
      setHostname(currentEditing.hostname || "");
      setVendor(currentEditing.vendor || "");
      setModel(currentEditing.model || "");
      setIps(Array.isArray(currentEditing.ips) ? [...currentEditing.ips] : []);
      setNotes(currentEditing.notes || "");
    } else {
      setName(draft?.name ?? "");
      setKind(draft?.kind ?? "client");
      setMac("");
      setAliasMacs([]);
      setHostname("");
      setVendor("");
      setModel("");
      setIps(Array.isArray(draft?.ips) ? [...draft.ips] : []);
      setNotes("");
    }
  }, [open, editingId]);

  const handleAddIp = () => {
    const raw = ipDraft.trim();
    if (!raw) return;
    if (!isValidIP(raw)) {
      setLocalError(t("devicesPage.invalidIp"));
      return;
    }
    const normalized = normalizeIP(raw);
    if (ips.some((existing) => normalizeIP(existing) === normalized)) {
      setLocalError(t("devicesPage.duplicateIp"));
      return;
    }
    setIps((prev) => [...prev, normalized]);
    setIpDraft("");
    setLocalError("");
  };

  const handleRemoveIp = (target: string) => {
    setIps((prev) => prev.filter((item) => item !== target));
  };

  const handlePinDiscoveredIp = (rawIp: string) => {
    const normalized = normalizeIP(rawIp);
    if (!normalized) return;
    if (ips.some((existing) => normalizeIP(existing) === normalized)) return;
    setIps((prev) => [...prev, normalized]);
  };

  const handleAddAliasMac = () => {
    const raw = aliasMacDraft.trim();
    if (!raw) return;
    const normalized = normalizeMACInput(raw);
    if (!normalized) {
      setLocalError(t("devicesPage.invalidMac"));
      return;
    }
    const primaryNorm = normalizeMACInput(mac);
    if (
      normalized === primaryNorm ||
      aliasMacs.some((existing) => existing.toLowerCase() === normalized)
    ) {
      setLocalError(t("devicesPage.duplicateAliasMac"));
      return;
    }
    setAliasMacs((prev) => [...prev, normalized]);
    setAliasMacDraft("");
    setLocalError("");
  };

  const handleRemoveAliasMac = (target: string) => {
    setAliasMacs((prev) => prev.filter((item) => item !== target));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setLocalError(t("devicesPage.requiredName"));
      return;
    }

    const finalIps = [...ips];
    const pendingIp = ipDraft.trim();
    if (pendingIp) {
      if (!isValidIP(pendingIp)) {
        setLocalError(t("devicesPage.invalidIp"));
        return;
      }
      const norm = normalizeIP(pendingIp);
      if (!finalIps.some((existing) => normalizeIP(existing) === norm)) {
        finalIps.push(norm);
      }
    }

    const finalAliasMacs = [...aliasMacs];
    const pendingAliasMac = aliasMacDraft.trim();
    if (editing && pendingAliasMac) {
      const normMac = normalizeMACInput(pendingAliasMac);
      if (!normMac) {
        setLocalError(t("devicesPage.invalidMac"));
        return;
      }
      const primaryNorm = normalizeMACInput(mac);
      if (
        normMac !== primaryNorm &&
        !finalAliasMacs.some((existing) => existing.toLowerCase() === normMac)
      ) {
        finalAliasMacs.push(normMac);
      }
    }

    setLocalError("");
    onClearSubmitError();
    const trimmedHostname = hostname.trim();
    const trimmedVendor = vendor.trim();
    const trimmedModel = model.trim();

    if (editing) {
      const updateBody: DeviceUpdateInput = {
        mac: mac.trim(),
        ips: finalIps,
        notes: notes.trim(),
      };
      if (trimmedName !== (editing.name || "").trim()) {
        updateBody.name = trimmedName;
      }
      if (kind !== editing.kind) {
        updateBody.kind = kind;
      }
      if (resetHostnameAuto) {
        updateBody.reset_hostname_auto = true;
      } else if (trimmedHostname !== (editing.hostname || "").trim()) {
        updateBody.hostname = trimmedHostname;
      }
      if (resetVendorAuto) {
        updateBody.reset_vendor_auto = true;
      } else if (trimmedVendor !== (editing.vendor || "").trim()) {
        updateBody.vendor = trimmedVendor;
      }
      if (resetModelAuto) {
        updateBody.reset_model_auto = true;
      } else if (trimmedModel !== (editing.model || "").trim()) {
        updateBody.model = trimmedModel;
      }
      const origAliasMacs = Array.isArray(editing.alias_macs)
        ? editing.alias_macs
        : [];
      if (!sameStringList(finalAliasMacs, origAliasMacs)) {
        updateBody.alias_macs = finalAliasMacs;
      }
      onUpdate(editing.id, updateBody);
    } else {
      onCreate({
        name: trimmedName,
        kind,
        mac: mac.trim(),
        ips: finalIps,
        notes: notes.trim(),
        hostname: trimmedHostname,
        vendor: trimmedVendor,
        model: trimmedModel,
      });
    }
  };

  const displayError = localError || submitError;
  const discoveredIPs = editing?.discovered_ips ?? [];
  const renderSourceBadge = (src?: string) => {
    if (!editing || !src) return null;
    return (
      <Badge
        variant="outline"
        className="text-[10px] font-normal px-1.5 py-0 h-4"
      >
        {t(`devicesPage.fieldSources.${src}`, { defaultValue: src })}
      </Badge>
    );
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("devicesPage.editTitle")
                : t("devicesPage.createTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("devicesPage.description")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            <div className="space-y-1.5">
              <Label htmlFor="device-name">{t("devicesPage.name")}</Label>
              <Input
                id="device-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("devicesPage.namePlaceholder")}
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>{t("devicesPage.kind")}</Label>
                <Select
                  value={kind}
                  onValueChange={(v) => setKind(v as DeviceKind)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {allowedKinds.map((k) => (
                      <SelectItem key={k} value={k}>
                        {t(`devicesPage.kinds.${k}`, { defaultValue: k })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="device-mac">{t("devicesPage.mac")}</Label>
                <Input
                  id="device-mac"
                  value={mac}
                  onChange={(e) => setMac(e.target.value)}
                  placeholder={t("devicesPage.macPlaceholder")}
                  className="font-mono text-sm"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="device-vendor">
                      {t("devicesPage.vendor")}
                    </Label>
                    {renderSourceBadge(editing?.vendor_source)}
                  </div>
                  {editing?.vendor_source === "manual" && (
                    <button
                      type="button"
                      onClick={() => setResetVendorAuto((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      {resetVendorAuto
                        ? t("devicesPage.cancelResetAuto")
                        : t("devicesPage.restoreAutoShort")}
                    </button>
                  )}
                </div>
                <Input
                  id="device-vendor"
                  value={vendor}
                  onChange={(e) => setVendor(e.target.value)}
                  disabled={resetVendorAuto}
                  placeholder={
                    resetVendorAuto
                      ? t("devicesPage.willRestoreAutoHint")
                      : t("devicesPage.vendorPlaceholder")
                  }
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="device-model">
                      {t("devicesPage.model")}
                    </Label>
                    {renderSourceBadge(editing?.model_source)}
                  </div>
                  {editing?.model_source === "manual" && (
                    <button
                      type="button"
                      onClick={() => setResetModelAuto((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      {resetModelAuto
                        ? t("devicesPage.cancelResetAuto")
                        : t("devicesPage.restoreAutoShort")}
                    </button>
                  )}
                </div>
                <Input
                  id="device-model"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  disabled={resetModelAuto}
                  placeholder={
                    resetModelAuto
                      ? t("devicesPage.willRestoreAutoHint")
                      : t("devicesPage.modelPlaceholder")
                  }
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Label htmlFor="device-hostname">
                    {t("devicesPage.hostname")}
                  </Label>
                  {renderSourceBadge(editing?.hostname_source)}
                </div>
                {editing?.hostname_source === "manual" && (
                  <button
                    type="button"
                    onClick={() => setResetHostnameAuto((v) => !v)}
                    className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    {resetHostnameAuto
                      ? t("devicesPage.cancelResetAuto")
                      : t("devicesPage.restoreAutoShort")}
                  </button>
                )}
              </div>
              <Input
                id="device-hostname"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                disabled={resetHostnameAuto}
                placeholder={
                  resetHostnameAuto
                    ? t("devicesPage.willRestoreAutoHint")
                    : t("devicesPage.hostnamePlaceholder")
                }
                className="font-mono text-sm"
              />
              <p className="text-[11px] text-muted-foreground">
                {t("devicesPage.hostnameHint")}
              </p>
            </div>

            {editing && (
              <div className="space-y-1.5">
                <Label htmlFor="device-alias-mac-input">
                  {t("devicesPage.aliasMacs")}
                </Label>
                <div className="flex gap-2">
                  <Input
                    id="device-alias-mac-input"
                    value={aliasMacDraft}
                    onChange={(e) => setAliasMacDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddAliasMac();
                      }
                    }}
                    placeholder={t("devicesPage.aliasMacsPlaceholder")}
                    className="font-mono text-sm"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={handleAddAliasMac}
                  >
                    {t("devicesPage.addAliasMac")}
                  </Button>
                </div>
                {aliasMacs.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {aliasMacs.map((amac) => (
                      <Badge
                        key={amac}
                        variant="secondary"
                        className="font-mono text-xs gap-1 pr-1"
                      >
                        {amac}
                        <button
                          type="button"
                          onClick={() => handleRemoveAliasMac(amac)}
                          className="rounded-full p-0.5 hover:bg-muted-foreground/20 cursor-pointer"
                          aria-label={t("devicesPage.detail.removeAliasMac", {
                            mac: amac,
                          })}
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="device-ip-input">{t("devicesPage.ips")}</Label>
              <div className="flex gap-2">
                <Input
                  id="device-ip-input"
                  value={ipDraft}
                  onChange={(e) => setIpDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleAddIp();
                    }
                  }}
                  placeholder={t("devicesPage.ipsPlaceholder")}
                  className="font-mono text-sm"
                />
                <Button
                  type="button"
                  variant="secondary"
                  onClick={handleAddIp}
                >
                  {t("devicesPage.addIp")}
                </Button>
              </div>
              {ips.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {ips.map((ip) => (
                    <Badge
                      key={ip}
                      variant="secondary"
                      className="font-mono text-xs gap-1 pr-1"
                    >
                      {ip}
                      <button
                        type="button"
                        onClick={() => handleRemoveIp(ip)}
                        className="rounded-full p-0.5 hover:bg-muted-foreground/20 cursor-pointer"
                        aria-label={`Remove ${ip}`}
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
              )}
            </div>

            {editing && discoveredIPs.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-border/60 bg-muted/30 p-3">
                <div className="text-xs font-medium text-muted-foreground">
                  {t("devicesPage.detail.discoveredIps")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {discoveredIPs.map((dip) => {
                    const norm = normalizeIP(dip.ip);
                    const pinned = ips.some(
                      (existing) => normalizeIP(existing) === norm,
                    );
                    return (
                      <div
                        key={dip.ip}
                        className="inline-flex items-center gap-1 rounded-md border border-border/60 bg-background px-2 py-0.5 text-xs"
                      >
                        <span className="font-mono">{dip.ip}</span>
                        {dip.sources.length > 0 && (
                          <span className="text-[10px] text-muted-foreground">
                            ({dip.sources.join(", ")})
                          </span>
                        )}
                        {pinned ? (
                          <span className="text-[10px] text-muted-foreground ml-0.5">
                            {t("devicesPage.pinnedIpBadge")}
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => handlePinDiscoveredIp(dip.ip)}
                            className="inline-flex items-center gap-0.5 text-[10px] text-primary hover:underline ml-0.5 cursor-pointer"
                            title={t("devicesPage.pinDiscoveredIpTitle")}
                          >
                            <Pin className="w-2.5 h-2.5" />
                            {t("devicesPage.pinDiscoveredIp")}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="device-notes">{t("devicesPage.notes")}</Label>
              <Input
                id="device-notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder={t("devicesPage.notesPlaceholder")}
              />
            </div>

            {displayError && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                {displayError}
              </div>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={isSaving}
            >
              {t("devicesPage.cancel")}
            </Button>
            <Button type="submit" disabled={isSaving}>
              {isSaving ? t("devicesPage.saving") : t("devicesPage.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

interface DeviceMergeDialogProps {
  merging: DeviceDTO | null;
  confirmedDevices: DeviceDTO[];
  isPending: boolean;
  onClose: () => void;
  onConfirm: (sourceId: string, targetId: string) => void;
}

export function DeviceMergeDialog({
  merging,
  confirmedDevices,
  isPending,
  onClose,
  onConfirm,
}: DeviceMergeDialogProps) {
  const { t } = useTranslation();
  const [mergeTargetId, setMergeTargetId] = React.useState("");
  const mergingId = merging?.id ?? null;
  const confirmedDevicesRef = React.useRef(confirmedDevices);
  confirmedDevicesRef.current = confirmedDevices;
  const prevMergingIdRef = React.useRef<string | null>(null);

  // 仅在弹窗打开或切换源设备时初始化默认目标；背景刷新更新候选数组时不重置用户已选目标
  React.useEffect(() => {
    if (mergingId === prevMergingIdRef.current) return;
    prevMergingIdRef.current = mergingId;
    setMergeTargetId(mergingId ? (confirmedDevicesRef.current[0]?.id ?? "") : "");
  }, [mergingId]);

  // 候选列表刷新时保留仍存在的已选目标；若已选目标消失则置空并要求显式重选，绝不静默改选首项
  React.useEffect(() => {
    if (!mergingId) return;
    setMergeTargetId((prev) => {
      if (!prev) return prev;
      return confirmedDevices.some((d) => d.id === prev) ? prev : "";
    });
  }, [mergingId, confirmedDevices]);

  return (
    <Dialog
      open={Boolean(merging)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("devicesPage.pending.mergeTitle")}</DialogTitle>
          <DialogDescription>
            {t("devicesPage.pending.mergeDesc", {
              name: merging?.name ?? "",
            })}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2 py-2">
          <Label>{t("devicesPage.pending.mergeTarget")}</Label>
          <Select value={mergeTargetId} onValueChange={setMergeTargetId}>
            <SelectTrigger>
              <SelectValue
                placeholder={t("devicesPage.pending.mergeTargetPlaceholder")}
              />
            </SelectTrigger>
            <SelectContent>
              {confirmedDevices.map((d) => (
                <SelectItem key={d.id} value={d.id}>
                  {d.name} {d.mac ? `(${d.mac})` : ""}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("devicesPage.cancel")}
          </Button>
          <Button
            disabled={!mergeTargetId || isPending}
            onClick={() => {
              if (merging && mergeTargetId) {
                onConfirm(merging.id, mergeTargetId);
              }
            }}
          >
            {t("devicesPage.pending.mergeConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface DeviceIgnoreDialogProps {
  ignoring: DeviceDTO | null;
  isPending: boolean;
  onClose: () => void;
  onConfirm: (id: string, note: string) => void;
}

export function DeviceIgnoreDialog({
  ignoring,
  isPending,
  onClose,
  onConfirm,
}: DeviceIgnoreDialogProps) {
  const { t } = useTranslation();
  const [ignoreNote, setIgnoreNote] = React.useState("");
  const ignoringId = ignoring?.id ?? null;

  React.useEffect(() => {
    setIgnoreNote("");
  }, [ignoringId]);

  return (
    <Dialog
      open={Boolean(ignoring)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("devicesPage.pending.ignoreTitle")}</DialogTitle>
          <DialogDescription>
            {t("devicesPage.pending.ignoreDesc", {
              mac: ignoring?.mac ?? "",
            })}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2 py-2">
          <Label htmlFor="ignore-note">{t("devicesPage.notes")}</Label>
          <Input
            id="ignore-note"
            value={ignoreNote}
            onChange={(e) => setIgnoreNote(e.target.value)}
            placeholder={t("devicesPage.pending.ignoreNotePlaceholder")}
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("devicesPage.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={isPending}
            onClick={() => {
              if (ignoring) {
                onConfirm(ignoring.id, ignoreNote.trim());
              }
            }}
          >
            {t("devicesPage.pending.ignoreConfirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface DeviceDeleteAlertDialogProps {
  deleting: DeviceDTO | null;
  onClose: () => void;
  onConfirm: (id: string) => void;
}

export function DeviceDeleteAlertDialog({
  deleting,
  onClose,
  onConfirm,
}: DeviceDeleteAlertDialogProps) {
  const { t } = useTranslation();

  return (
    <AlertDialog
      open={Boolean(deleting)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("devicesPage.deleteTitle")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t("devicesPage.deleteDesc", { name: deleting?.name ?? "" })}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("devicesPage.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            onClick={() => deleting && onConfirm(deleting.id)}
          >
            {t("devicesPage.deleteConfirm")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
