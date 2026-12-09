import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  GitCommitHorizontal,
  Globe,
  HeartPulse,
  Route,
  Tag,
  XCircle,
} from "lucide-react";
import { api, getSystemDNSStatus } from "@/lib/api";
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

export function OverviewPage() {
  const { t, i18n } = useTranslation();
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
    retry: 1,
  });

  const netdiagQuery = useQuery({
    queryKey: ["netdiag", "latest"],
    queryFn: () => api.netdiagLatest(),
    retry: 1,
  });

  const info = healthQuery.data?.data;
  const isHealthy = healthQuery.isSuccess;
  const latestReport = netdiagQuery.data?.report ?? null;
  const profile = latestReport?.profile ?? null;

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

      {/* Top KPI Cards */}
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

      {/* M1 Network Environment Summary Card */}
      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <HeartPulse className="w-4 h-4 text-primary" />
              <CardTitle>{t("overview.networkSummary.title")}</CardTitle>
            </div>
            <CardDescription className="mt-1">
              {profile
                ? t("overview.networkSummary.lastChecked", {
                    time: formatTimestamp(profile.generated_at, locale),
                  })
                : t("overview.networkSummary.description")}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" asChild>
              <Link to="/diagnostics">
                {t("overview.networkSummary.goDiagnostics")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </Button>
            <Button variant="outline" size="sm" asChild>
              <Link to="/reachability">
                {t("overview.networkSummary.goDDNS")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {!profile ? (
            <div className="rounded-xl border border-dashed border-border/80 bg-secondary/20 p-5 text-center space-y-1.5">
              <div className="text-sm font-medium">
                {t("overview.networkSummary.noReport")}
              </div>
              <p className="text-xs text-muted-foreground max-w-lg mx-auto">
                {t("overview.networkSummary.noReportHint")}
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.egress")}
                  </div>
                  <div className="text-sm font-mono font-semibold truncate">
                    {profile.egress.interface || "-"}
                  </div>
                  <div className="text-xs font-mono text-muted-foreground truncate">
                    {profile.egress.ipv4 || "-"}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.natType")}
                  </div>
                  <div className="text-sm font-semibold">
                    {t(`diagnostics.nat.${profile.nat.type}`, {
                      defaultValue: profile.nat.type,
                    })}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {profile.nat.has_public_ipv4
                      ? t("diagnostics.cards.hasPublicV4")
                      : t("diagnostics.cards.noPublicV4")}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("overview.networkSummary.publicIPv6")}
                  </div>
                  <div className="text-sm font-semibold">
                    {profile.ipv6.available
                      ? t("diagnostics.cards.ipv6Ready")
                      : t("diagnostics.cards.ipv6None")}
                  </div>
                  <div className="text-xs font-mono text-muted-foreground truncate">
                    {profile.ipv6.prefix || "-"}
                  </div>
                </div>

                <div className="rounded-xl border border-border/60 bg-secondary/20 p-3.5 space-y-1">
                  <div className="text-xs text-muted-foreground">
                    {t("diagnostics.cards.tunDns")}
                  </div>
                  <div className="text-sm font-semibold">
                    {profile.recommendations.length > 0
                      ? t("overview.networkSummary.warningsCount", {
                          count: profile.recommendations.length,
                        })
                      : t("overview.networkSummary.allClear")}
                  </div>
                  <div className="text-xs text-muted-foreground truncate">
                    {(() => {
                      const status = getSystemDNSStatus(profile.dns);
                      if (status === "hijacked") {
                        return t("diagnostics.cards.dnsHijacked");
                      }
                      if (status === "failed") {
                        return t("diagnostics.cards.dnsFailed");
                      }
                      return t("diagnostics.cards.dnsClean");
                    })()}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted-foreground mr-1">
                  {t("overview.networkSummary.availablePaths")}:
                </span>
                {profile.exposure_paths.map((ep) => (
                  <Badge
                    key={ep.path}
                    variant={ep.available ? "outline" : "secondary"}
                    className={
                      ep.available
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                        : "opacity-65"
                    }
                  >
                    {t(`diagnostics.paths.names.${ep.path}`, {
                      defaultValue: ep.path,
                    })}{" "}
                    ·{" "}
                    {ep.available
                      ? t("diagnostics.paths.available")
                      : t("diagnostics.paths.unavailable")}
                  </Badge>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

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
