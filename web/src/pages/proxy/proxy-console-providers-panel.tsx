import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { HeartPulse, Loader2, RefreshCw } from "lucide-react";
import {
  healthCheckConsoleProvider,
  listConsoleProviders,
  refreshConsoleProvider,
} from "@/lib/api/proxy-console-api";
import { formatApiError } from "@/lib/format-api-error";
import { cn, formatTimestamp } from "@/lib/utils";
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

interface ProxyConsoleProvidersPanelProps {
  instanceId: string;
  isAdmin: boolean;
  locale: string;
}

export function ProxyConsoleProvidersPanel({
  instanceId,
  isAdmin,
  locale,
}: ProxyConsoleProvidersPanelProps) {
  const { t } = useTranslation();
  const qc = useQueryClient();

  const providersQuery = useQuery({
    queryKey: ["proxy", "console", "providers", instanceId],
    queryFn: () => listConsoleProviders(instanceId),
    enabled: Boolean(instanceId),
  });

  const refreshProviderMut = useMutation({
    mutationFn: (name: string) => refreshConsoleProvider(instanceId, name),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "providers", instanceId],
      });
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.providers.refreshSuccess", {
          name: res.name,
          oldCount: res.old_count,
          newCount: res.new_count,
        }),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const healthCheckProviderMut = useMutation({
    mutationFn: (name: string) => healthCheckConsoleProvider(instanceId, name),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "providers", instanceId],
      });
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.providers.healthCheckSuccess", { name: res.name }),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2 pb-3">
        <div>
          <CardTitle className="text-base">
            {t("proxy.console.providers.title")}
          </CardTitle>
          <CardDescription>{t("proxy.console.providers.desc")}</CardDescription>
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={() => void providersQuery.refetch()}
          disabled={providersQuery.isFetching}
          className="gap-1.5"
        >
          <RefreshCw
            className={cn(
              "w-4 h-4",
              providersQuery.isFetching && "animate-spin",
            )}
          />
          {t("common.refresh")}
        </Button>
      </CardHeader>
      <CardContent>
        {providersQuery.isLoading ? (
          <div className="py-10 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span className="text-sm">{t("app.loading")}</span>
          </div>
        ) : providersQuery.error ? (
          <div className="py-8 text-center text-sm text-destructive">
            {formatApiError(t, providersQuery.error)}
          </div>
        ) : (providersQuery.data ?? []).length === 0 ? (
          <div className="py-10 text-center text-sm text-muted-foreground">
            {t("proxy.console.providers.empty")}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("proxy.console.providers.name")}</TableHead>
                  <TableHead>{t("proxy.console.providers.type")}</TableHead>
                  <TableHead>
                    {t("proxy.console.providers.nodeCount")}
                  </TableHead>
                  <TableHead>
                    {t("proxy.console.providers.updatedAt")}
                  </TableHead>
                  {isAdmin && (
                    <TableHead className="text-right">
                      {t("common.actions")}
                    </TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {(providersQuery.data ?? []).map((prov) => (
                  <TableRow key={prov.name}>
                    <TableCell className="font-medium">{prov.name}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-xs">
                        {prov.vehicle_type || "—"}
                      </Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{prov.count}</TableCell>
                    <TableCell className="text-xs text-muted-foreground font-mono">
                      {prov.updated_at
                        ? formatTimestamp(prov.updated_at, locale)
                        : "—"}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2.5 text-xs gap-1"
                            disabled={refreshProviderMut.isPending}
                            onClick={() => refreshProviderMut.mutate(prov.name)}
                          >
                            <RefreshCw className="w-3 h-3" />
                            {t("proxy.console.providers.refresh")}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2.5 text-xs gap-1"
                            disabled={healthCheckProviderMut.isPending}
                            onClick={() =>
                              healthCheckProviderMut.mutate(prov.name)
                            }
                          >
                            <HeartPulse className="w-3 h-3" />
                            {t("proxy.console.providers.healthCheck")}
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
