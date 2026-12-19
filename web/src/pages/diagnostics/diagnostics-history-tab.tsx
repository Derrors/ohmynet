import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { ChevronLeft, ChevronRight, Loader2 } from "lucide-react";
import { netdiagApi, type NetdiagReportRecord } from "@/lib/api/netdiag-api";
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
import { natBadgeClass } from "./diagnostics-helpers";

interface DiagnosticsHistoryTabProps {
  page: number;
  onPageChange: (nextPage: number) => void;
  locale: string;
  onSelectReport: (report: NetdiagReportRecord) => void;
}

export function DiagnosticsHistoryTab({
  page,
  onPageChange,
  locale,
  onSelectReport,
}: DiagnosticsHistoryTabProps) {
  const { t } = useTranslation();

  const reportsQuery = useQuery({
    queryKey: ["netdiag", "reports", page],
    queryFn: () => netdiagApi.reports(page, 15),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("diagnostics.history.title")}</CardTitle>
        <CardDescription>
          {t("diagnostics.history.description")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {reportsQuery.isPending ? (
          <div className="flex items-center justify-center py-10">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : !reportsQuery.data || reportsQuery.data.items.length === 0 ? (
          <div className="text-center py-10 text-sm text-muted-foreground">
            {t("diagnostics.history.empty")}
          </div>
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("diagnostics.history.time")}</TableHead>
                    <TableHead>{t("diagnostics.history.trigger")}</TableHead>
                    <TableHead>{t("diagnostics.history.natType")}</TableHead>
                    <TableHead>{t("diagnostics.history.publicIPv4")}</TableHead>
                    <TableHead>{t("diagnostics.history.ipv6")}</TableHead>
                    <TableHead>{t("diagnostics.history.duration")}</TableHead>
                    <TableHead className="text-right">
                      {t("settings.secrets.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {reportsQuery.data.items.map((item) => (
                    <TableRow key={item.id}>
                      <TableCell className="font-mono text-xs tabular-nums">
                        {formatTimestamp(item.created, locale)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">
                          {item.trigger === "manual"
                            ? t("diagnostics.history.triggerManual")
                            : t("diagnostics.history.triggerScheduled")}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={natBadgeClass(item.nat_type)}
                        >
                          {t(`diagnostics.nat.${item.nat_type}`, {
                            defaultValue: item.nat_type,
                          })}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {item.has_public_ipv4 ? (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30">
                            {t("diagnostics.cards.hasPublicV4")}
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            {t("diagnostics.cards.noPublicV4")}
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        {item.has_ipv6 ? (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30">
                            {t("diagnostics.cards.ipv6Ready")}
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">
                            {t("diagnostics.cards.ipv6None")}
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">
                        {item.duration_ms} ms
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => onSelectReport(item)}
                        >
                          {t("diagnostics.history.view")}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>

            {/* Mobile card list */}
            <div className="md:hidden space-y-3">
              {reportsQuery.data.items.map((item) => (
                <div
                  key={item.id}
                  className="rounded-xl border border-border/70 bg-secondary/20 p-3.5 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-muted-foreground">
                      {formatTimestamp(item.created, locale)}
                    </span>
                    <Badge variant="secondary">
                      {item.trigger === "manual"
                        ? t("diagnostics.history.triggerManual")
                        : t("diagnostics.history.triggerScheduled")}
                    </Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      variant="outline"
                      className={natBadgeClass(item.nat_type)}
                    >
                      {t(`diagnostics.nat.${item.nat_type}`, {
                        defaultValue: item.nat_type,
                      })}
                    </Badge>
                    <Badge variant="outline">
                      {item.has_public_ipv4
                        ? t("diagnostics.cards.hasPublicV4")
                        : t("diagnostics.cards.noPublicV4")}
                    </Badge>
                    <Badge variant="outline">
                      {item.has_ipv6
                        ? t("diagnostics.cards.ipv6Ready")
                        : t("diagnostics.cards.ipv6None")}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-xs font-mono text-muted-foreground">
                      {item.duration_ms} ms
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => onSelectReport(item)}
                    >
                      {t("diagnostics.history.view")}
                    </Button>
                  </div>
                </div>
              ))}
            </div>

            {/* Pagination */}
            <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2">
              <span className="text-xs text-muted-foreground">
                {t("settings.audit.pageSummary", {
                  page: reportsQuery.data.page,
                  totalPages: Math.max(reportsQuery.data.total_pages, 1),
                  totalItems: reportsQuery.data.total_items,
                })}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page <= 1}
                  onClick={() => onPageChange(Math.max(1, page - 1))}
                >
                  <ChevronLeft className="w-4 h-4" />
                  {t("settings.audit.prev")}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page >= reportsQuery.data.total_pages}
                  onClick={() => onPageChange(page + 1)}
                >
                  {t("settings.audit.next")}
                  <ChevronRight className="w-4 h-4" />
                </Button>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
