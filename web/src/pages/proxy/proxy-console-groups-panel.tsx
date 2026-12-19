import { useCallback, useEffect, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Check, Gauge, Loader2, RefreshCw, Search, Zap } from "lucide-react";
import {
  delayConsoleGroup,
  delayConsoleProxy,
  selectConsoleProxy,
  type ConsoleProxiesResponse,
  type ConsoleProxyItem,
} from "@/lib/api/proxy-console-api";
import { formatApiError } from "@/lib/format-api-error";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const BUILTIN_POLICIES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "PASS",
  "COMPATIBLE",
  "GLOBAL",
]);

function isSelectorType(type: string): boolean {
  return type.trim().toLowerCase() === "selector";
}

function delayBadgeClass(delay: number | undefined): string {
  if (delay === undefined || delay <= 0) {
    return "border-border text-muted-foreground";
  }
  if (delay < 150) {
    return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
  }
  if (delay < 400) {
    return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  return "border-destructive/40 bg-destructive/10 text-destructive";
}

interface ProxyConsoleGroupsPanelProps {
  instanceId: string;
  isAdmin: boolean;
  parsedTimeout: number;
  data: ConsoleProxiesResponse | undefined;
  isLoading: boolean;
  isFetching: boolean;
  error: unknown;
  onRefresh: () => void;
  search?: string;
  onSearchChange?: (next: string) => void;
}

export function ProxyConsoleGroupsPanel({
  instanceId,
  isAdmin,
  parsedTimeout,
  data,
  isLoading,
  isFetching,
  error,
  onRefresh,
  search,
  onSearchChange,
}: ProxyConsoleGroupsPanelProps) {
  const { t } = useTranslation();
  const qc = useQueryClient();

  const [localGroupSearch, setLocalGroupSearch] = useState("");
  const groupSearch = search ?? localGroupSearch;
  const setGroupSearch = onSearchChange ?? setLocalGroupSearch;
  const [localDelays, setLocalDelays] = useState<Record<string, number>>({});
  const [testingNode, setTestingNode] = useState<string | null>(null);
  const [testingGroup, setTestingGroup] = useState<string | null>(null);

  useEffect(() => {
    setLocalDelays({});
  }, [instanceId]);

  const selectProxyMut = useMutation({
    mutationFn: ({ group, member }: { group: string; member: string }) =>
      selectConsoleProxy(instanceId, group, member),
    onSuccess: (res) => {
      void qc.invalidateQueries({
        queryKey: ["proxy", "console", "proxies", instanceId],
      });
      toast.success(
        t("proxy.console.groups.switchSuccess", {
          group: res.group,
          now: res.now,
        }),
      );
    },
    onError: (err: unknown) => {
      toast.error(formatApiError(t, err));
    },
  });

  const handleTestProxy = useCallback(
    async (name: string) => {
      setTestingNode(name);
      try {
        const res = await delayConsoleProxy(instanceId, name, {
          timeout: parsedTimeout,
        });
        setLocalDelays((prev) => ({ ...prev, [name]: res.delay }));
        toast.success(
          t("proxy.console.groups.nodeDelayResult", {
            name: res.name,
            delay: res.delay,
          }),
        );
      } catch (err: unknown) {
        setLocalDelays((prev) => ({ ...prev, [name]: 0 }));
        toast.error(formatApiError(t, err));
      } finally {
        setTestingNode((prev) => (prev === name ? null : prev));
      }
    },
    [instanceId, parsedTimeout, t],
  );

  const handleTestGroup = useCallback(
    async (groupName: string) => {
      setTestingGroup(groupName);
      try {
        const res = await delayConsoleGroup(instanceId, groupName, {
          timeout: parsedTimeout,
        });
        setLocalDelays((prev) => ({ ...prev, ...(res.delays ?? {}) }));
        void qc.invalidateQueries({
          queryKey: ["proxy", "console", "proxies", instanceId],
        });
        toast.success(
          t("proxy.console.groups.groupDelayResult", {
            group: res.group,
            count: Object.keys(res.delays ?? {}).length,
          }),
        );
      } catch (err: unknown) {
        toast.error(formatApiError(t, err));
      } finally {
        setTestingGroup((prev) => (prev === groupName ? null : prev));
      }
    },
    [instanceId, parsedTimeout, qc, t],
  );

  const proxyMap = useMemo(() => data?.proxies ?? {}, [data?.proxies]);

  const filteredGroups = useMemo(() => {
    const groups = data?.groups ?? [];
    const q = groupSearch.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) =>
        g.name.toLowerCase().includes(q) ||
        (g.now ?? "").toLowerCase().includes(q) ||
        (g.all ?? []).some((m) => m.toLowerCase().includes(q)),
    );
  }, [groupSearch, data?.groups]);

  const getMemberDelay = (name: string): number | undefined => {
    if (name in localDelays) return localDelays[name];
    const item: ConsoleProxyItem | undefined = proxyMap[name];
    return item ? item.delay : undefined;
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="relative w-full sm:w-80">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={groupSearch}
            onChange={(e) => setGroupSearch(e.target.value)}
            placeholder={t("proxy.console.groups.searchPlaceholder")}
            className="pl-9 h-9"
          />
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={onRefresh}
          disabled={isFetching}
          className="gap-1.5"
        >
          <RefreshCw className={cn("w-4 h-4", isFetching && "animate-spin")} />
          {t("common.refresh")}
        </Button>
      </div>

      {isLoading ? (
        <Card>
          <CardContent className="py-12 flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span className="text-sm">{t("app.loading")}</span>
          </CardContent>
        </Card>
      ) : error ? (
        <Card>
          <CardContent className="py-8 text-center text-sm text-destructive">
            {formatApiError(t, error)}
          </CardContent>
        </Card>
      ) : filteredGroups.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center text-sm text-muted-foreground">
            {t("proxy.console.groups.empty")}
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {filteredGroups.map((group) => {
            const selectable = isAdmin && isSelectorType(group.type);
            const members = group.all ?? [];
            const isGroupTesting = testingGroup === group.name;
            return (
              <Card key={group.name}>
                <CardHeader className="pb-3">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <CardTitle className="text-base truncate">
                        {group.name}
                      </CardTitle>
                      <Badge variant="outline" className="text-xs">
                        {group.type}
                      </Badge>
                      {group.now && (
                        <Badge variant="default" className="text-xs gap-1">
                          <Check className="w-3 h-3" />
                          {group.now}
                        </Badge>
                      )}
                      <span className="text-xs text-muted-foreground tabular-nums">
                        {t("proxy.console.groups.memberCount", {
                          count: members.length,
                        })}
                      </span>
                    </div>
                    {isAdmin && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={isGroupTesting}
                        onClick={() => void handleTestGroup(group.name)}
                        className="gap-1.5 shrink-0"
                      >
                        {isGroupTesting ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Gauge className="w-3.5 h-3.5" />
                        )}
                        {t("proxy.console.groups.testGroup")}
                      </Button>
                    )}
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {members.map((memberName) => {
                      const info = proxyMap[memberName];
                      const isCurrent = group.now === memberName;
                      const delay = getMemberDelay(memberName);
                      const alive = info ? info.alive : true;
                      const isBuiltin = BUILTIN_POLICIES.has(memberName);
                      const isNodeTesting = testingNode === memberName;

                      return (
                        <div
                          key={`${group.name}:${memberName}`}
                          className={cn(
                            "flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors",
                            isCurrent
                              ? "border-primary bg-primary/5"
                              : "border-border/70 bg-card hover:bg-muted/40",
                          )}
                        >
                          <button
                            type="button"
                            disabled={!selectable || selectProxyMut.isPending}
                            onClick={() => {
                              if (selectable && !isCurrent) {
                                selectProxyMut.mutate({
                                  group: group.name,
                                  member: memberName,
                                });
                              }
                            }}
                            className={cn(
                              "flex items-center gap-2 min-w-0 flex-1 text-left",
                              selectable && !isCurrent
                                ? "cursor-pointer"
                                : "cursor-default",
                            )}
                            aria-label={t("proxy.console.groups.selectAria", {
                              group: group.name,
                              member: memberName,
                            })}
                          >
                            <span
                              className={cn(
                                "w-2 h-2 rounded-full shrink-0",
                                alive
                                  ? "bg-emerald-500"
                                  : "bg-muted-foreground/40",
                              )}
                              title={
                                alive
                                  ? t("proxy.console.groups.alive")
                                  : t("proxy.console.groups.dead")
                              }
                            />
                            <span className="truncate font-medium">
                              {memberName}
                            </span>
                            {info?.type && (
                              <span className="text-[10px] text-muted-foreground shrink-0 hidden sm:inline">
                                {info.type}
                              </span>
                            )}
                          </button>

                          <div className="flex items-center gap-1.5 shrink-0">
                            <Badge
                              variant="outline"
                              className={cn(
                                "text-[10px] px-1.5 py-0 h-5 tabular-nums",
                                delayBadgeClass(delay),
                              )}
                            >
                              {delay && delay > 0 ? `${delay} ms` : "--"}
                            </Badge>
                            {isAdmin && !isBuiltin && (
                              <Button
                                type="button"
                                size="icon"
                                variant="ghost"
                                className="h-6 w-6"
                                disabled={isNodeTesting}
                                title={t("proxy.console.groups.testNode")}
                                aria-label={t(
                                  "proxy.console.groups.testNodeAria",
                                  { name: memberName },
                                )}
                                onClick={() => void handleTestProxy(memberName)}
                              >
                                {isNodeTesting ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Zap className="w-3 h-3" />
                                )}
                              </Button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
