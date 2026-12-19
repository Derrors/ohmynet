import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Loader2, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { APIError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  m3aApi,
  type ACMEAccountDTO,
  type ACMEAccountInput,
  type ACMECAType,
} from "@/lib/m3a-api";
import { formatTimestamp } from "@/lib/utils";
import { AdminOnlyGuard } from "@/components/common/admin-only-guard";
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

export function ACMESettingsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";
  const isAdmin = user?.role === "admin";

  const accountsQuery = useQuery({
    queryKey: ["acme", "accounts"],
    queryFn: () => m3aApi.listACMEAccounts(),
    enabled: isAdmin,
  });

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [ca, setCA] = React.useState<ACMECAType>("letsencrypt");
  const [directoryUrl, setDirectoryUrl] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [caBundle, setCABundle] = React.useState("");
  const [formError, setFormError] = React.useState("");
  const [deleting, setDeleting] = React.useState<ACMEAccountDTO | null>(null);

  const openCreate = () => {
    setCA("letsencrypt");
    setDirectoryUrl("");
    setEmail("");
    setCABundle("");
    setFormError("");
    setDialogOpen(true);
  };

  const createMutation = useMutation({
    mutationFn: (body: ACMEAccountInput) => m3aApi.createACMEAccount(body),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "accounts"] });
      toast.success(t("settings.acme.createdToast"));
      setDialogOpen(false);
    },
    onError: (err) => {
      setFormError(err instanceof APIError ? err.message : String(err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => m3aApi.deleteACMEAccount(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["acme", "accounts"] });
      toast.success(t("settings.acme.deletedToast"));
      setDeleting(null);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    if (ca === "custom" && !directoryUrl.trim()) {
      setFormError(t("settings.acme.directoryUrlRequired"));
      return;
    }
    const payload: ACMEAccountInput = {
      ca,
      email: email.trim() || undefined,
    };
    if (ca === "custom") {
      payload.directory_url = directoryUrl.trim();
      if (caBundle.trim()) {
        payload.ca_bundle = caBundle.trim();
      }
    }
    createMutation.mutate(payload);
  };

  if (!isAdmin) {
    return <AdminOnlyGuard />;
  }

  const accounts = accountsQuery.data?.items ?? [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-primary" />
              {t("settings.acme.title")}
            </CardTitle>
            <CardDescription className="mt-1">
              {t("settings.acme.description")}
            </CardDescription>
          </div>
          <Button onClick={openCreate} size="sm" className="shrink-0 gap-1.5">
            <Plus className="w-4 h-4" />
            {t("settings.acme.create")}
          </Button>
        </CardHeader>

        <CardContent>
          {accountsQuery.isLoading ? (
            <div className="py-10 flex items-center justify-center gap-2 text-muted-foreground text-sm">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{t("app.loading")}</span>
            </div>
          ) : accounts.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              {t("settings.acme.empty")}
            </div>
          ) : (
            <div className="rounded-lg border border-border/60 overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("settings.acme.ca")}</TableHead>
                    <TableHead>{t("settings.acme.directoryUrl")}</TableHead>
                    <TableHead>{t("settings.acme.email")}</TableHead>
                    <TableHead>{t("settings.acme.created")}</TableHead>
                    <TableHead className="text-right">
                      {t("settings.acme.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {accounts.map((acc) => (
                    <TableRow key={acc.id}>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <Badge variant="secondary">
                            {t(`settings.acme.caOptions.${acc.ca}`)}
                          </Badge>
                          {acc.has_ca_bundle && (
                            <Badge variant="outline" className="text-[10px]">
                              PEM
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs break-all max-w-xs">
                        {acc.directory_url}
                      </TableCell>
                      <TableCell className="text-xs">
                        {acc.email || "—"}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {formatTimestamp(acc.created, locale)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-8 w-8 text-destructive hover:text-destructive"
                          onClick={() => setDeleting(acc)}
                          aria-label={t("settings.acme.delete")}
                        >
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleSubmit} className="space-y-4">
            <DialogHeader>
              <DialogTitle>{t("settings.acme.create")}</DialogTitle>
              <DialogDescription>
                {t("settings.acme.createDesc")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="acme-ca">{t("settings.acme.ca")}</Label>
                <Select
                  value={ca}
                  onValueChange={(v) => setCA(v as ACMECAType)}
                >
                  <SelectTrigger id="acme-ca">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="letsencrypt">
                      {t("settings.acme.caOptions.letsencrypt")}
                    </SelectItem>
                    <SelectItem value="letsencrypt_staging">
                      {t("settings.acme.caOptions.letsencrypt_staging")}
                    </SelectItem>
                    <SelectItem value="custom">
                      {t("settings.acme.caOptions.custom")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {ca === "custom" && (
                <>
                  <div className="space-y-1.5">
                    <Label htmlFor="acme-directory-url">
                      {t("settings.acme.directoryUrl")}
                    </Label>
                    <Input
                      id="acme-directory-url"
                      value={directoryUrl}
                      onChange={(e) => setDirectoryUrl(e.target.value)}
                      placeholder="https://127.0.0.1:14000/dir"
                      className="font-mono text-sm"
                      required
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="acme-ca-bundle">
                      {t("settings.acme.caBundle")}
                    </Label>
                    <textarea
                      id="acme-ca-bundle"
                      value={caBundle}
                      onChange={(e) => setCABundle(e.target.value)}
                      rows={4}
                      placeholder="-----BEGIN CERTIFICATE-----&#10;..."
                      className="flex w-full rounded-md border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    />
                    <p className="text-[11px] text-muted-foreground">
                      {t("settings.acme.caBundleHint")}
                    </p>
                  </div>
                </>
              )}

              <div className="space-y-1.5">
                <Label htmlFor="acme-email">{t("settings.acme.email")}</Label>
                <Input
                  id="acme-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ops@example.com"
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("settings.acme.emailHint")}
                </p>
              </div>

              {formError && (
                <p role="alert" className="text-xs text-destructive">
                  {formError}
                </p>
              )}
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
                disabled={createMutation.isPending}
              >
                {t("settings.acme.cancel")}
              </Button>
              <Button type="submit" disabled={createMutation.isPending}>
                {createMutation.isPending && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />
                )}
                {t("settings.acme.save")}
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
              {t("settings.acme.deleteTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("settings.acme.deleteDesc", {
                url: deleting?.directory_url ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("settings.acme.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                if (deleting) {
                  deleteMutation.mutate(deleting.id);
                }
              }}
            >
              {t("settings.acme.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ACMESettingsPage;
