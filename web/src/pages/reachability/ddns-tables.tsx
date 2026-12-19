import { useTranslation } from "react-i18next";
import {
  Info,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type { DNSProviderDTO, DNSRecordDTO, IPSourceDTO } from "@/lib/ddns-api";
import { OwnedByBadge } from "@/components/reachability/owned-by-badge";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export interface DDNSRecordsTabProps {
  records: DNSRecordDTO[];
  isPending: boolean;
  isAdmin: boolean;
  hasProvidersAndSources: boolean;
  locale: string;
  syncingRecID: string | null;
  onCreate: () => void;
  onEdit: (record: DNSRecordDTO) => void;
  onDelete: (record: DNSRecordDTO) => void;
  onToggle: (id: string, enabled: boolean) => void;
  onSync: (id: string) => void;
}

export function DDNSRecordsTab({
  records,
  isPending,
  isAdmin,
  hasProvidersAndSources,
  locale,
  syncingRecID,
  onCreate,
  onEdit,
  onDelete,
  onToggle,
  onSync,
}: DDNSRecordsTabProps) {
  const { t } = useTranslation();

  return (
    <Card>
      <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <CardTitle>{t("ddns.records.title")}</CardTitle>
          <CardDescription className="mt-1">
            {t("ddns.records.description")}
          </CardDescription>
        </div>
        {isAdmin && (
          <Button
            onClick={onCreate}
            disabled={!hasProvidersAndSources}
            className="w-full sm:w-auto"
          >
            <Plus className="w-4 h-4" />
            <span>{t("ddns.records.create")}</span>
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {isAdmin && !hasProvidersAndSources && (
          <div className="rounded-xl border border-primary/30 bg-primary/5 p-3.5 text-xs text-muted-foreground flex items-center gap-2">
            <Info className="w-4 h-4 text-primary shrink-0" />
            <span>{t("ddns.records.noProvidersHint")}</span>
          </div>
        )}

        {isPending ? (
          <div className="flex justify-center py-10">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : records.length === 0 ? (
          <div className="text-center py-10 text-sm text-muted-foreground">
            {t("ddns.records.empty")}
          </div>
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("ddns.records.domain")}</TableHead>
                    <TableHead>{t("ddns.records.provider")}</TableHead>
                    <TableHead>{t("ddns.records.source")}</TableHead>
                    <TableHead>{t("ddns.records.currentIP")}</TableHead>
                    <TableHead>{t("ddns.records.lastSync")}</TableHead>
                    <TableHead>{t("ddns.records.status")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("ddns.records.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {records.map((r) => {
                    const isOwned = Boolean(r.owned_by);
                    return (
                      <TableRow key={r.id}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className="font-mono">
                              {r.type}
                            </Badge>
                            <div>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-sm font-medium">
                                  {r.name}
                                </span>
                                {isOwned && (
                                  <OwnedByBadge
                                    ownedBy={r.owned_by}
                                    targetLabel={r.name}
                                  />
                                )}
                              </div>
                              <div className="text-xs text-muted-foreground">
                                TTL {r.ttl}s
                                {r.proxied ? " · Proxied" : ""}
                              </div>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell className="text-sm">
                          {r.provider_name || r.provider}
                        </TableCell>
                        <TableCell className="text-sm">
                          {r.source_name || r.source}
                        </TableCell>
                        <TableCell className="font-mono text-xs break-all max-w-[180px]">
                          {r.last_ip || "-"}
                        </TableCell>
                        <TableCell className="font-mono text-xs tabular-nums">
                          {formatTimestamp(r.last_sync, locale)}
                        </TableCell>
                        <TableCell>
                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <Badge
                                variant={r.enabled ? "outline" : "secondary"}
                                className={
                                  r.enabled
                                    ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                                    : ""
                                }
                              >
                                {r.enabled
                                  ? t("ddns.records.enabled")
                                  : t("ddns.records.disabled")}
                              </Badge>
                              {r.last_error ? (
                                <Badge variant="destructive">
                                  {t("ddns.records.statusError")}
                                </Badge>
                              ) : r.last_sync ? (
                                <Badge variant="secondary">
                                  {t("ddns.records.statusOK")}
                                </Badge>
                              ) : (
                                <Badge variant="secondary">
                                  {t("ddns.records.statusPending")}
                                </Badge>
                              )}
                            </div>
                            {r.last_error && (
                              <p className="text-[11px] text-rose-500 max-w-[220px] truncate">
                                {r.last_error}
                              </p>
                            )}
                          </div>
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="sm"
                                disabled={isOwned}
                                onClick={() => onToggle(r.id, !r.enabled)}
                              >
                                {r.enabled
                                  ? t("ddns.records.actionDisable")
                                  : t("ddns.records.actionEnable")}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                title={t("ddns.records.syncNow")}
                                disabled={isOwned || syncingRecID === r.id}
                                onClick={() => onSync(r.id)}
                              >
                                {syncingRecID === r.id ? (
                                  <Loader2 className="w-4 h-4 animate-spin" />
                                ) : (
                                  <RefreshCw className="w-4 h-4" />
                                )}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                disabled={isOwned}
                                onClick={() => onEdit(r)}
                              >
                                <Pencil className="w-4 h-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="text-rose-500 hover:text-rose-600"
                                disabled={isOwned}
                                onClick={() => onDelete(r)}
                              >
                                <Trash2 className="w-4 h-4" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>

            {/* Mobile card list (390px) */}
            <div className="md:hidden space-y-3">
              {records.map((r) => {
                const isOwned = Boolean(r.owned_by);
                return (
                  <div
                    key={r.id}
                    className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono">
                            {r.type}
                          </Badge>
                          <span className="font-mono text-sm font-semibold truncate">
                            {r.name}
                          </span>
                          {isOwned && (
                            <OwnedByBadge
                              ownedBy={r.owned_by}
                              targetLabel={r.name}
                            />
                          )}
                        </div>
                        <div className="text-xs text-muted-foreground mt-1">
                          {r.provider_name || r.provider} ·{" "}
                          {r.source_name || r.source}
                        </div>
                      </div>
                      <Badge
                        variant={r.enabled ? "outline" : "secondary"}
                        className={
                          r.enabled
                            ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30 shrink-0"
                            : "shrink-0"
                        }
                      >
                        {r.enabled
                          ? t("ddns.records.enabled")
                          : t("ddns.records.disabled")}
                      </Badge>
                    </div>
                    <div className="font-mono text-xs break-all">
                      {r.last_ip || "-"}
                    </div>
                    <div className="text-[11px] text-muted-foreground font-mono">
                      {formatTimestamp(r.last_sync, locale)}
                    </div>
                    {r.last_error && (
                      <div className="text-xs text-rose-500 break-words">
                        {r.last_error}
                      </div>
                    )}
                    {isAdmin && (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isOwned || syncingRecID === r.id}
                          onClick={() => onSync(r.id)}
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          {t("ddns.records.syncNow")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isOwned}
                          onClick={() => onToggle(r.id, !r.enabled)}
                        >
                          {r.enabled
                            ? t("ddns.records.actionDisable")
                            : t("ddns.records.actionEnable")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isOwned}
                          onClick={() => onEdit(r)}
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          className="text-rose-500"
                          disabled={isOwned}
                          onClick={() => onDelete(r)}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

export interface DDNSSourcesTabProps {
  sources: IPSourceDTO[];
  isPending: boolean;
  isAdmin: boolean;
  onCreate: () => void;
  onEdit: (source: IPSourceDTO) => void;
  onDelete: (source: IPSourceDTO) => void;
}

export function DDNSSourcesTab({
  sources,
  isPending,
  isAdmin,
  onCreate,
  onEdit,
  onDelete,
}: DDNSSourcesTabProps) {
  const { t } = useTranslation();

  return (
    <Card>
      <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <CardTitle>{t("ddns.sources.title")}</CardTitle>
          <CardDescription className="mt-1">
            {t("ddns.sources.description")}
          </CardDescription>
        </div>
        {isAdmin && (
          <Button onClick={onCreate} className="w-full sm:w-auto">
            <Plus className="w-4 h-4" />
            <span>{t("ddns.sources.create")}</span>
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {isPending ? (
          <div className="flex justify-center py-10">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : sources.length === 0 ? (
          <div className="text-center py-10 text-sm text-muted-foreground">
            {t("ddns.sources.empty")}
          </div>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("ddns.sources.name")}</TableHead>
                    <TableHead>{t("ddns.sources.kind")}</TableHead>
                    <TableHead>{t("ddns.sources.family")}</TableHead>
                    <TableHead>{t("ddns.sources.params")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("ddns.sources.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sources.map((s) => {
                    const isOwned = Boolean(s.owned_by);
                    return (
                      <TableRow key={s.id}>
                        <TableCell className="font-medium">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span>{s.name}</span>
                            {isOwned && <OwnedByBadge ownedBy={s.owned_by} />}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">{s.kind}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          IPv{s.family}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground max-w-[260px] truncate">
                          {JSON.stringify(s.params ?? {})}
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="icon"
                                disabled={isOwned}
                                onClick={() => onEdit(s)}
                              >
                                <Pencil className="w-4 h-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="text-rose-500 hover:text-rose-600"
                                disabled={isOwned}
                                onClick={() => onDelete(s)}
                              >
                                <Trash2 className="w-4 h-4" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>

            {/* Mobile card list */}
            <div className="md:hidden space-y-3">
              {sources.map((s) => {
                const isOwned = Boolean(s.owned_by);
                return (
                  <div
                    key={s.id}
                    className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-sm">{s.name}</span>
                        {isOwned && <OwnedByBadge ownedBy={s.owned_by} />}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="secondary">{s.kind}</Badge>
                        <Badge variant="outline">IPv{s.family}</Badge>
                      </div>
                    </div>
                    <div className="font-mono text-xs text-muted-foreground break-all">
                      {JSON.stringify(s.params ?? {})}
                    </div>
                    {isAdmin && (
                      <div className="flex items-center gap-2 pt-1">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isOwned}
                          onClick={() => onEdit(s)}
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          className="text-rose-500"
                          disabled={isOwned}
                          onClick={() => onDelete(s)}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </Button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

export interface DDNSProvidersTabProps {
  providers: DNSProviderDTO[];
  isPending: boolean;
  isAdmin: boolean;
  validatingProvID: string | null;
  onCreate: () => void;
  onEdit: (provider: DNSProviderDTO) => void;
  onDelete: (provider: DNSProviderDTO) => void;
  onValidate: (id: string) => void;
}

export function DDNSProvidersTab({
  providers,
  isPending,
  isAdmin,
  validatingProvID,
  onCreate,
  onEdit,
  onDelete,
  onValidate,
}: DDNSProvidersTabProps) {
  const { t } = useTranslation();

  return (
    <Card>
      <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <CardTitle>{t("ddns.providers.title")}</CardTitle>
          <CardDescription className="mt-1">
            {t("ddns.providers.description")}
          </CardDescription>
        </div>
        {isAdmin && (
          <Button onClick={onCreate} className="w-full sm:w-auto">
            <Plus className="w-4 h-4" />
            <span>{t("ddns.providers.create")}</span>
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {isPending ? (
          <div className="flex justify-center py-10">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : providers.length === 0 ? (
          <div className="text-center py-10 text-sm text-muted-foreground">
            {t("ddns.providers.empty")}
          </div>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("ddns.providers.name")}</TableHead>
                    <TableHead>{t("ddns.providers.type")}</TableHead>
                    <TableHead>{t("ddns.providers.credential")}</TableHead>
                    <TableHead>{t("ddns.providers.enabled")}</TableHead>
                    {isAdmin && (
                      <TableHead className="text-right">
                        {t("ddns.providers.actions")}
                      </TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {providers.map((p) => (
                    <TableRow key={p.id}>
                      <TableCell className="font-medium">{p.name}</TableCell>
                      <TableCell>
                        <Badge variant="secondary">{p.type}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {p.credential_name || p.credential || "-"}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={p.enabled ? "outline" : "secondary"}
                          className={
                            p.enabled
                              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                              : ""
                          }
                        >
                          {p.enabled
                            ? t("ddns.records.enabled")
                            : t("ddns.records.disabled")}
                        </Badge>
                      </TableCell>
                      {isAdmin && (
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={validatingProvID === p.id}
                              onClick={() => onValidate(p.id)}
                            >
                              {validatingProvID === p.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : (
                                <ShieldCheck className="w-3.5 h-3.5" />
                              )}
                              <span>{t("ddns.providers.validate")}</span>
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => onEdit(p)}
                            >
                              <Pencil className="w-4 h-4" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="text-rose-500 hover:text-rose-600"
                              aria-label={t("ddns.providers.deleteTitle")}
                              onClick={() => onDelete(p)}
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

            {/* Mobile card list */}
            <div className="md:hidden space-y-3">
              {providers.map((p) => (
                <div
                  key={p.id}
                  className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm">{p.name}</span>
                    <Badge variant="secondary">{p.type}</Badge>
                  </div>
                  <div className="text-xs font-mono text-muted-foreground">
                    {p.credential_name || p.credential || "-"}
                  </div>
                  {isAdmin && (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={validatingProvID === p.id}
                        onClick={() => onValidate(p.id)}
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        {t("ddns.providers.validate")}
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => onEdit(p)}
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="text-rose-500"
                        aria-label={t("ddns.providers.deleteTitle")}
                        onClick={() => onDelete(p)}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
