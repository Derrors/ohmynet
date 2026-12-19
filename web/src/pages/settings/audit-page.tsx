import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  ChevronLeft,
  ChevronRight,
  Loader2,
  RotateCcw,
  ScrollText,
  Search,
} from "lucide-react";
import { systemApi } from "@/lib/api/system-api";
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
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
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
import { auditActionToI18nKey, KNOWN_ACTION_GROUPS } from "./audit-actions";

const ALL_ACTION_VALUE = "__all__";
const PER_PAGE = 15;

// 将 YYYY-MM-DD 转为浏览器本地时区当天起止时间的 RFC3339 字符串，避免跨时区偏差。
function localDateToRFC3339(
  dateStr: string,
  endOfDay: boolean,
): string | undefined {
  if (!dateStr) return undefined;
  const parts = dateStr.split("-").map(Number);
  if (parts.length !== 3 || parts.some((n) => Number.isNaN(n))) {
    return undefined;
  }
  const [year, month, day] = parts;
  const d = endOfDay
    ? new Date(year, month - 1, day, 23, 59, 59, 999)
    : new Date(year, month - 1, day, 0, 0, 0, 0);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

export function AuditPage() {
  const { t, i18n } = useTranslation();
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";

  const [draftAction, setDraftAction] = React.useState(ALL_ACTION_VALUE);
  const [draftActor, setDraftActor] = React.useState("");
  const [draftFrom, setDraftFrom] = React.useState("");
  const [draftTo, setDraftTo] = React.useState("");

  const [filters, setFilters] = React.useState({
    page: 1,
    action: "",
    actor: "",
    from: "",
    to: "",
  });

  const auditQuery = useQuery({
    queryKey: ["audit", filters],
    queryFn: () =>
      systemApi.queryAudit({
        page: filters.page,
        perPage: PER_PAGE,
        action: filters.action || undefined,
        actor: filters.actor || undefined,
        from: localDateToRFC3339(filters.from, false),
        to: localDateToRFC3339(filters.to, true),
      }),
  });

  const handleApply = (e: React.FormEvent) => {
    e.preventDefault();
    setFilters({
      page: 1,
      action: draftAction === ALL_ACTION_VALUE ? "" : draftAction,
      actor: draftActor.trim(),
      from: draftFrom,
      to: draftTo,
    });
  };

  const handleReset = () => {
    setDraftAction(ALL_ACTION_VALUE);
    setDraftActor("");
    setDraftFrom("");
    setDraftTo("");
    setFilters({ page: 1, action: "", actor: "", from: "", to: "" });
  };

  const formatActionLabel = React.useCallback(
    (action: string) =>
      t(`settings.audit.actions.${auditActionToI18nKey(action)}`, {
        defaultValue: action,
      }),
    [t],
  );

  const pageData = auditQuery.data;
  const items = pageData?.items ?? [];
  const totalPages = Math.max(1, pageData?.totalPages ?? 1);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ScrollText className="w-5 h-5 text-primary" />
          {t("settings.audit.title")}
        </CardTitle>
        <CardDescription>{t("settings.audit.description")}</CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        <form
          onSubmit={handleApply}
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3"
        >
          <Select value={draftAction} onValueChange={setDraftAction}>
            <SelectTrigger aria-label={t("settings.audit.filterAction")}>
              <SelectValue placeholder={t("settings.audit.allActions")} />
            </SelectTrigger>
            <SelectContent className="max-h-80">
              <SelectItem value={ALL_ACTION_VALUE}>
                {t("settings.audit.allActions")}
              </SelectItem>
              {KNOWN_ACTION_GROUPS.map((group) => (
                <SelectGroup key={group.group}>
                  <SelectLabel>
                    {t(`settings.audit.actionGroups.${group.group}`)}
                  </SelectLabel>
                  {group.actions.map((act) => (
                    <SelectItem key={act} value={act}>
                      <span>{formatActionLabel(act)}</span>
                      <span className="ml-2 font-mono text-[10px] text-muted-foreground">
                        {act}
                      </span>
                    </SelectItem>
                  ))}
                </SelectGroup>
              ))}
            </SelectContent>
          </Select>

          <Input
            value={draftActor}
            onChange={(e) => setDraftActor(e.target.value)}
            placeholder={t("settings.audit.filterActor")}
            aria-label={t("settings.audit.filterActor")}
          />

          <Input
            type="date"
            value={draftFrom}
            onChange={(e) => setDraftFrom(e.target.value)}
            aria-label={t("settings.audit.fromDate")}
          />

          <Input
            type="date"
            value={draftTo}
            onChange={(e) => setDraftTo(e.target.value)}
            aria-label={t("settings.audit.toDate")}
          />

          <div className="flex items-center gap-2">
            <Button type="submit" className="flex-1">
              <Search className="w-4 h-4" />
              {t("settings.audit.search")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon"
              onClick={handleReset}
              aria-label={t("settings.audit.reset")}
            >
              <RotateCcw className="w-4 h-4" />
            </Button>
          </div>
        </form>

        {auditQuery.isPending ? (
          <div className="py-12 flex items-center justify-center text-muted-foreground gap-2">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>{t("app.loading")}</span>
          </div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-sm text-muted-foreground border border-dashed border-border rounded-xl">
            {t("settings.audit.empty")}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("settings.audit.time")}</TableHead>
                <TableHead>{t("settings.audit.action")}</TableHead>
                <TableHead>{t("settings.audit.actor")}</TableHead>
                <TableHead>{t("settings.audit.target")}</TableHead>
                <TableHead>{t("settings.audit.result")}</TableHead>
                <TableHead>{t("settings.audit.ip")}</TableHead>
                <TableHead>{t("settings.audit.detail")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((entry) => {
                const label = formatActionLabel(entry.action);
                return (
                  <TableRow key={entry.id}>
                    <TableCell className="font-mono text-xs tabular-nums text-muted-foreground">
                      {formatTimestamp(entry.time, locale)}
                    </TableCell>
                    <TableCell>
                      <div className="text-xs font-medium">{label}</div>
                      {label !== entry.action && (
                        <div className="font-mono text-[11px] text-muted-foreground">
                          {entry.action}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {entry.actor}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground max-w-[160px] truncate">
                      {entry.target || "-"}
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          entry.result === "ok" ? "secondary" : "destructive"
                        }
                        className={
                          entry.result === "ok"
                            ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                            : ""
                        }
                      >
                        {entry.result}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {entry.ip || "-"}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground max-w-[260px] truncate">
                      {entry.detail && Object.keys(entry.detail).length > 0
                        ? JSON.stringify(entry.detail)
                        : "-"}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}

        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2 border-t border-border/40">
          <p className="text-xs text-muted-foreground tabular-nums">
            {t("settings.audit.pageSummary", {
              page: pageData?.page ?? filters.page,
              totalPages,
              totalItems: pageData?.totalItems ?? 0,
            })}
          </p>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={filters.page <= 1}
              onClick={() =>
                setFilters((f) => ({ ...f, page: Math.max(1, f.page - 1) }))
              }
            >
              <ChevronLeft className="w-4 h-4" />
              {t("settings.audit.prev")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={filters.page >= totalPages}
              onClick={() =>
                setFilters((f) => ({
                  ...f,
                  page: Math.min(totalPages, f.page + 1),
                }))
              }
            >
              {t("settings.audit.next")}
              <ChevronRight className="w-4 h-4" />
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
