import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  CheckCircle2,
  Clock,
  GitCommitHorizontal,
  Globe,
  Route,
  Tag,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function OverviewPage() {
  const { t } = useTranslation();

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
    retry: 1,
  });

  const info = healthQuery.data?.data;
  const isHealthy = healthQuery.isSuccess;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          {t("overview.title")}
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          {t("overview.description")}
        </p>
      </div>

      {/* Top KPI Cards - neko-master style 4-column stat grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="py-5 gap-3 hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.controlPlaneStatus")}
            </CardDescription>
            {isHealthy ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-500" />
            ) : (
              <XCircle className="w-4 h-4 text-rose-500" />
            )}
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold flex items-center gap-2">
              {healthQuery.isPending
                ? t("app.loading")
                : isHealthy
                  ? t("overview.healthy")
                  : t("overview.unavailable")}
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              {healthQuery.data?.message || "-"}
            </p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3 hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.version")}
            </CardDescription>
            <Tag className="w-4 h-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono tabular-nums truncate">
              {info?.version ?? "-"}
            </div>
            <p className="text-xs text-muted-foreground mt-1">ohmynet</p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3 hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.commit")}
            </CardDescription>
            <GitCommitHorizontal className="w-4 h-4 text-[#7b61ff]" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono tabular-nums truncate">
              {info?.commit ?? "-"}
            </div>
            <p className="text-xs text-muted-foreground mt-1">Git revision</p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3 hover-lift">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("overview.buildTime")}
            </CardDescription>
            <Clock className="w-4 h-4 text-[#00c7ff]" />
          </CardHeader>
          <CardContent>
            <div className="text-base font-semibold font-mono tabular-nums truncate mt-1">
              {info?.build_time ?? "-"}
            </div>
            <p className="text-xs text-muted-foreground mt-1">UTC build</p>
          </CardContent>
        </Card>
      </div>

      {/* Stage Notice */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <CardTitle>{t("overview.stageNoticeTitle")}</CardTitle>
            <Badge variant="secondary">{t("placeholder.badge")}</Badge>
          </div>
          <CardDescription>{t("overview.stageNoticeBody")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-xl border border-border/60 bg-secondary/30 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-medium text-sm">
                <Globe className="w-4 h-4 text-primary" />
                {t("overview.pillars.reachability")}
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.reachabilityDesc")}
              </p>
            </div>
            <div className="rounded-xl border border-border/60 bg-secondary/30 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-medium text-sm">
                <Activity className="w-4 h-4 text-[#7b61ff]" />
                {t("overview.pillars.traffic")}
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.trafficDesc")}
              </p>
            </div>
            <div className="rounded-xl border border-border/60 bg-secondary/30 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-medium text-sm">
                <Route className="w-4 h-4 text-[#00d084]" />
                {t("overview.pillars.proxy")}
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {t("overview.pillars.proxyDesc")}
              </p>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
