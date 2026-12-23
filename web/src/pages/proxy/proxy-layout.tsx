import { useEffect, useMemo } from "react";
import {
  Link,
  NavLink,
  Outlet,
  useLocation,
  useSearchParams,
} from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Layers,
  ListFilter,
  Loader2,
  QrCode,
  Rss,
  Server,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { mihomoInstancesQueryOptions } from "@/lib/queries/mihomo-queries";
import { getProxyInstanceStatus } from "@/lib/api/proxy-api";
import type { ProxyOutletContext } from "./proxy-context";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";

interface ProxyTab {
  id: string;
  to: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

const PROXY_TABS: ProxyTab[] = [
  { id: "takeover", to: "/proxy/takeover", icon: ShieldCheck },
  { id: "console", to: "/proxy/console", icon: Terminal },
  {
    id: "subscriptions",
    to: "/proxy/subscriptions",
    icon: QrCode,
    adminOnly: true,
  },
  { id: "sources", to: "/proxy/sources", icon: Rss },
  { id: "nodes", to: "/proxy/nodes", icon: Server },
  { id: "groups", to: "/proxy/groups", icon: Layers },
  { id: "rules", to: "/proxy/rules", icon: ListFilter },
];

function ProxyLayout() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();

  const instancesQuery = useQuery(mihomoInstancesQueryOptions());

  const instances = useMemo(
    () => instancesQuery.data?.items ?? [],
    [instancesQuery.data?.items],
  );

  const requestedId = searchParams.get("instance") ?? "";
  const selectedInstance = useMemo(() => {
    if (instances.length === 0) return null;
    const exact = instances.find((i) => i.id === requestedId);
    if (exact) return exact;
    return instances.find((i) => i.manage_config) ?? instances[0];
  }, [instances, requestedId]);

  const instanceId = selectedInstance?.id ?? "";

  useEffect(() => {
    if (instanceId && requestedId !== instanceId) {
      const next = new URLSearchParams(searchParams);
      next.set("instance", instanceId);
      setSearchParams(next, { replace: true });
    }
  }, [instanceId, requestedId, searchParams, setSearchParams]);

  const statusQuery = useQuery({
    queryKey: ["proxy", "status", instanceId],
    queryFn: () => getProxyInstanceStatus(instanceId),
    enabled: Boolean(instanceId),
  });

  const status = statusQuery.data ?? null;

  const handleSelectInstance = (nextId: string) => {
    const next = new URLSearchParams(searchParams);
    next.set("instance", nextId);
    setSearchParams(next, { replace: true });
  };

  const tabSuffix = instanceId
    ? `?instance=${encodeURIComponent(instanceId)}`
    : "";

  const headerMeta = useMemo(() => {
    const p = location.pathname;
    if (p.startsWith("/proxy/console")) {
      return {
        title: t("nav.proxySub.console"),
        description: t("proxy.console.runtimeNotice"),
      };
    }
    if (p.startsWith("/proxy/subscriptions")) {
      return {
        title: t("proxy.subscriptions.title"),
        description: t("proxy.subscriptions.desc"),
      };
    }
    if (p.startsWith("/proxy/sources")) {
      return {
        title: t("proxy.sources.title"),
        description: t("proxy.sources.subtitle"),
      };
    }
    if (p.startsWith("/proxy/nodes")) {
      return { title: t("nav.proxySub.nodes"), description: undefined };
    }
    if (p.startsWith("/proxy/groups")) {
      return {
        title: t("proxy.groups.title"),
        description: t("proxy.groups.subtitle"),
      };
    }
    if (p.startsWith("/proxy/rules")) {
      return { title: t("nav.proxySub.rules"), description: undefined };
    }
    return { title: t("proxy.title"), description: t("proxy.subtitle") };
  }, [location.pathname, t]);

  return (
    <div className="space-y-6">
      <PageHeader
        title={headerMeta.title}
        description={headerMeta.description}
        actions={
          <>
            {instances.length > 0 && (
              <Select value={instanceId} onValueChange={handleSelectInstance}>
                <SelectTrigger
                  className="w-[220px]"
                  aria-label={t("proxy.instanceSelector")}
                >
                  <SelectValue placeholder={t("proxy.selectInstance")} />
                </SelectTrigger>
                <SelectContent>
                  {instances.map((inst) => (
                    <SelectItem key={inst.id} value={inst.id}>
                      {inst.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            {status && (
              <div className="flex items-center gap-1.5">
                <Badge
                  variant={
                    status.proxy_mode === "full" ? "default" : "secondary"
                  }
                >
                  {status.proxy_mode === "full"
                    ? t("proxy.mode.full")
                    : t("proxy.mode.off")}
                </Badge>
                {status.has_pending_changes && (
                  <Badge
                    variant="outline"
                    className="border-amber-500 text-amber-600"
                  >
                    {t("proxy.status.pendingChanges")}
                  </Badge>
                )}
                {status.externally_modified && (
                  <Badge variant="destructive">
                    {t("proxy.status.externallyModified")}
                  </Badge>
                )}
              </div>
            )}
          </>
        }
      />

      <div className="overflow-x-auto pb-1 lg:hidden">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {PROXY_TABS.filter((tab) => !tab.adminOnly || isAdmin).map((tab) => {
            const Icon = tab.icon;
            return (
              <NavLink
                key={tab.id}
                to={`${tab.to}${tabSuffix}`}
                className={({ isActive }) =>
                  cn(
                    "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium whitespace-nowrap transition-all",
                    isActive
                      ? "bg-card text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{t(`nav.proxySub.${tab.id}`)}</span>
              </NavLink>
            );
          })}
        </div>
      </div>

      {instancesQuery.isLoading ? (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : instances.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
            <AlertTriangle className="w-8 h-8 text-amber-500" />
            <p className="text-sm text-muted-foreground max-w-md">
              {t("proxy.noInstances")}
            </p>
            {isAdmin && (
              <Button asChild variant="outline" size="sm">
                <Link to="/settings/mihomo">{t("proxy.goMihomoSettings")}</Link>
              </Button>
            )}
          </CardContent>
        </Card>
      ) : (
        <Outlet
          context={
            {
              instanceId,
              instances,
              selectedInstance,
              status,
              statusLoading: statusQuery.isLoading,
              refetchStatus: () => {
                void statusQuery.refetch();
              },
              isAdmin,
            } satisfies ProxyOutletContext
          }
        />
      )}
    </div>
  );
}

export default ProxyLayout;
