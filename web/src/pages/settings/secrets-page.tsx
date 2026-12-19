import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { secretsApi, type SecretMetadata } from "@/lib/api/secrets-api";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { healthQueryOptions } from "@/lib/queries/health-queries";
import {
  invalidateSecretsQuery,
  secretsQueryOptions,
} from "@/lib/queries/secrets-queries";
import { formatTimestamp } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const SECRET_KINDS = [
  "generic",
  "mihomo",
  "cloudflare",
  "aliyun",
  "dnspod",
  "maxmind",
  "geoip",
  "basic_auth",
  "frp",
  "proxy",
  "device",
  "agent",
  "acme_account",
  "tls_key",
] as const;

const SYSTEM_MANAGED_KINDS = new Set<string>([
  "agent",
  "acme_account",
  "tls_key",
]);
const USER_SELECTABLE_KINDS = SECRET_KINDS.filter(
  (k) => !SYSTEM_MANAGED_KINDS.has(k),
);

export function SecretsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const isAdmin = user?.role === "admin";

  const healthQuery = useQuery(healthQueryOptions({ retry: 1 }));
  const keyMismatch = Boolean(healthQuery.data?.data?.secrets_key_mismatch);

  const secretsQuery = useQuery(secretsQueryOptions());

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<SecretMetadata | null>(null);
  const [deleting, setDeleting] = React.useState<SecretMetadata | null>(null);

  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState("generic");
  const [description, setDescription] = React.useState("");
  const [value, setValue] = React.useState("");
  const [basicUser, setBasicUser] = React.useState("");
  const [basicPass, setBasicPass] = React.useState("");
  const [formError, setFormError] = React.useState("");

  const openCreate = () => {
    setEditing(null);
    setName("");
    setKind("generic");
    setDescription("");
    setValue("");
    setBasicUser("");
    setBasicPass("");
    setFormError("");
    setDialogOpen(true);
  };

  const openEdit = (item: SecretMetadata) => {
    setEditing(item);
    setName(item.name);
    setKind(item.kind || "generic");
    setDescription(item.description);
    // 明文仅写不读，编辑时始终清空，留空表示不修改。
    setValue("");
    setBasicUser("");
    setBasicPass("");
    setFormError("");
    setDialogOpen(true);
  };

  const createMutation = useMutation({
    mutationFn: secretsApi.createSecret,
    onSuccess: () => {
      void invalidateSecretsQuery(queryClient);
      toast.success(t("settings.secrets.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      body,
    }: {
      id: string;
      body: {
        name?: string;
        kind?: string;
        description?: string;
        value?: string;
      };
    }) => secretsApi.updateSecret(id, body),
    onSuccess: () => {
      void invalidateSecretsQuery(queryClient);
      toast.success(t("settings.secrets.updatedToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => secretsApi.deleteSecret(id),
    onSuccess: () => {
      void invalidateSecretsQuery(queryClient);
      toast.success(t("settings.secrets.deletedToast"));
      setDeleting(null);
    },
    onError: (err) => {
      toast.error(formatApiError(t, err));
    },
  });

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const trimmedName = name.trim();
    const isBasicAuth = kind.trim() === "basic_auth";

    let finalValue = value;
    if (isBasicAuth) {
      const trimmedUser = basicUser.trim();
      const hasAnyBasicInput = trimmedUser !== "" || basicPass !== "";
      if (!editing || hasAnyBasicInput) {
        if (!trimmedUser || !basicPass) {
          setFormError(t("settings.secrets.basicAuthRequired"));
          return;
        }
        finalValue = JSON.stringify({
          username: trimmedUser,
          password: basicPass,
        });
      } else {
        finalValue = "";
      }
    }

    if (!editing) {
      if (!trimmedName || !finalValue) {
        setFormError(t("settings.secrets.requiredCreate"));
        return;
      }
      createMutation.mutate({
        name: trimmedName,
        kind: kind.trim(),
        description: description.trim(),
        value: finalValue,
      });
      return;
    }

    if (!trimmedName) {
      setFormError(t("settings.secrets.requiredName"));
      return;
    }
    const editingSystemManaged = SYSTEM_MANAGED_KINDS.has(editing.kind);
    const payload: {
      name?: string;
      kind?: string;
      description?: string;
      value?: string;
    } = {
      name: trimmedName,
      description: description.trim(),
    };
    if (!editingSystemManaged) {
      payload.kind = kind.trim();
      if (finalValue !== "" && !keyMismatch) {
        payload.value = finalValue;
      }
    }
    updateMutation.mutate({ id: editing.id, body: payload });
  };

  const saving = createMutation.isPending || updateMutation.isPending;
  const isEditingSystemManaged = Boolean(
    editing && SYSTEM_MANAGED_KINDS.has(editing.kind),
  );
  const selectableKinds = isEditingSystemManaged
    ? SECRET_KINDS
    : USER_SELECTABLE_KINDS;
  const items = secretsQuery.data?.items ?? [];

  return (
    <div className="space-y-4">
      {keyMismatch && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-destructive/40 bg-destructive/10 p-4 text-destructive"
        >
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="space-y-1 text-sm">
            <p className="font-semibold">
              {t("settings.secrets.keyMismatchTitle")}
            </p>
            <p className="text-destructive/90 leading-relaxed">
              {t("settings.secrets.keyMismatchBody")}
            </p>
          </div>
        </div>
      )}

      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="w-5 h-5 text-primary" />
              {t("settings.secrets.title")}
            </CardTitle>
            <CardDescription className="mt-1">
              {t("settings.secrets.description")}
            </CardDescription>
          </div>
          {isAdmin && (
            <Button
              onClick={openCreate}
              disabled={keyMismatch}
              className="shrink-0"
            >
              <Plus className="w-4 h-4" />
              {t("settings.secrets.create")}
            </Button>
          )}
        </CardHeader>

        <CardContent>
          {secretsQuery.isPending ? (
            <div className="py-12 flex items-center justify-center text-muted-foreground gap-2">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{t("app.loading")}</span>
            </div>
          ) : items.length === 0 ? (
            <div className="py-12 text-center text-sm text-muted-foreground border border-dashed border-border rounded-xl">
              {t("settings.secrets.empty")}
            </div>
          ) : (
            <>
              {/* 桌面端表格视图 */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("settings.secrets.name")}</TableHead>
                      <TableHead>{t("settings.secrets.kind")}</TableHead>
                      <TableHead>
                        {t("settings.secrets.descriptionLabel")}
                      </TableHead>
                      <TableHead>{t("settings.secrets.keyVersion")}</TableHead>
                      <TableHead>{t("settings.secrets.updatedAt")}</TableHead>
                      {isAdmin && (
                        <TableHead className="text-right">
                          {t("settings.secrets.actions")}
                        </TableHead>
                      )}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell className="font-medium font-mono">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span>{item.name}</span>
                            {item.system_owner && (
                              <Badge
                                variant="outline"
                                title={item.system_owner}
                              >
                                {t("settings.secrets.systemGenerated")}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          {item.kind ? (
                            <Badge variant="secondary">{item.kind}</Badge>
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </TableCell>
                        <TableCell className="max-w-xs truncate text-muted-foreground">
                          {item.description || "-"}
                        </TableCell>
                        <TableCell className="font-mono tabular-nums">
                          v{item.key_version}
                        </TableCell>
                        <TableCell className="text-muted-foreground tabular-nums">
                          {formatTimestamp(item.updated, locale)}
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                onClick={() => openEdit(item)}
                                aria-label={t("settings.secrets.edit")}
                              >
                                <Pencil className="w-4 h-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon-sm"
                                className="text-destructive hover:text-destructive"
                                onClick={() => setDeleting(item)}
                                aria-label={t("settings.secrets.deleteConfirm")}
                              >
                                <Trash2 className="w-4 h-4" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              {/* 移动端卡片列表（390px 宽度无需横向滚动即可直接操作） */}
              <div className="md:hidden space-y-3">
                {items.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-xl border border-border/60 bg-secondary/20 p-4 space-y-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-medium font-mono text-sm truncate">
                          {item.name}
                        </p>
                        <div className="flex items-center gap-2 mt-1 flex-wrap">
                          {item.kind && (
                            <Badge variant="secondary">{item.kind}</Badge>
                          )}
                          {item.system_owner && (
                            <Badge variant="outline" title={item.system_owner}>
                              {t("settings.secrets.systemGenerated")}
                            </Badge>
                          )}
                          <span className="text-xs font-mono text-muted-foreground tabular-nums">
                            v{item.key_version}
                          </span>
                        </div>
                      </div>
                      {isAdmin && (
                        <div className="flex items-center gap-1 shrink-0">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => openEdit(item)}
                            aria-label={t("settings.secrets.edit")}
                          >
                            <Pencil className="w-4 h-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setDeleting(item)}
                            aria-label={t("settings.secrets.deleteConfirm")}
                          >
                            <Trash2 className="w-4 h-4" />
                          </Button>
                        </div>
                      )}
                    </div>
                    {item.description && (
                      <p className="text-xs text-muted-foreground break-words">
                        {item.description}
                      </p>
                    )}
                    <p className="text-[11px] text-muted-foreground/80 font-mono tabular-nums">
                      {formatTimestamp(item.updated, locale)}
                    </p>
                  </div>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editing
                ? t("settings.secrets.edit")
                : t("settings.secrets.create")}
            </DialogTitle>
            <DialogDescription>
              {t("settings.secrets.description")}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleSave} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="secret-name">{t("settings.secrets.name")}</Label>
              <Input
                id="secret-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("settings.secrets.namePlaceholder")}
                required
                disabled={saving}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="secret-kind">{t("settings.secrets.kind")}</Label>
              <Select
                value={kind || "generic"}
                onValueChange={setKind}
                disabled={saving || isEditingSystemManaged}
              >
                <SelectTrigger id="secret-kind">
                  <SelectValue
                    placeholder={t("settings.secrets.kindPlaceholder")}
                  />
                </SelectTrigger>
                <SelectContent>
                  {selectableKinds.map((k) => (
                    <SelectItem key={k} value={k}>
                      {t(`settings.secrets.kinds.${k}`)} ({k})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {isEditingSystemManaged && (
                <p className="text-[11px] text-amber-700 dark:text-amber-300">
                  {t("settings.secrets.systemManagedHint")}
                </p>
              )}
            </div>

            <div className="space-y-2">
              <Label htmlFor="secret-desc">
                {t("settings.secrets.descriptionLabel")}
              </Label>
              <Input
                id="secret-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder={t("settings.secrets.descriptionPlaceholder")}
                disabled={saving}
              />
            </div>

            {kind === "basic_auth" ? (
              <div className="space-y-3 rounded-lg border border-border/60 bg-muted/30 p-3">
                <div className="space-y-1.5">
                  <Label htmlFor="secret-basic-user">
                    {t("settings.secrets.basicAuthUsername")}
                  </Label>
                  <Input
                    id="secret-basic-user"
                    value={basicUser}
                    onChange={(e) => setBasicUser(e.target.value)}
                    placeholder={t(
                      "settings.secrets.basicAuthUsernamePlaceholder",
                    )}
                    autoComplete="off"
                    required={!editing}
                    disabled={saving || keyMismatch}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="secret-basic-pass">
                    {t("settings.secrets.basicAuthPassword")}
                  </Label>
                  <Input
                    id="secret-basic-pass"
                    type="password"
                    autoComplete="new-password"
                    value={basicPass}
                    onChange={(e) => setBasicPass(e.target.value)}
                    placeholder={
                      editing
                        ? t("settings.secrets.valueEditPlaceholder")
                        : t("settings.secrets.basicAuthPasswordPlaceholder")
                    }
                    required={!editing}
                    disabled={saving || keyMismatch}
                  />
                </div>
                <p className="text-[11px] text-muted-foreground">
                  {t("settings.secrets.basicAuthBcryptHint")}
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                <Label htmlFor="secret-value">
                  {t("settings.secrets.value")}
                </Label>
                <Input
                  id="secret-value"
                  type="password"
                  autoComplete="new-password"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  placeholder={
                    isEditingSystemManaged
                      ? t("settings.secrets.systemManagedValueBlocked")
                      : keyMismatch
                        ? t("settings.secrets.valueBlockedPlaceholder")
                        : editing
                          ? t("settings.secrets.valueEditPlaceholder")
                          : t("settings.secrets.valueCreatePlaceholder")
                  }
                  required={!editing}
                  disabled={saving || keyMismatch || isEditingSystemManaged}
                />
              </div>
            )}

            {formError && (
              <p role="alert" className="text-sm text-destructive">
                {formError}
              </p>
            )}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={saving}
              >
                {t("settings.secrets.cancel")}
              </Button>
              <Button type="submit" disabled={saving || (!editing && keyMismatch)}>
                {saving && <Loader2 className="w-4 h-4 animate-spin" />}
                {saving
                  ? t("settings.secrets.saving")
                  : t("settings.secrets.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("settings.secrets.deleteTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("settings.secrets.deleteDescription", {
                name: deleting?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t("settings.secrets.cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              onClick={() => {
                if (deleting) {
                  deleteMutation.mutate(deleting.id);
                }
              }}
            >
              {t("settings.secrets.deleteConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
