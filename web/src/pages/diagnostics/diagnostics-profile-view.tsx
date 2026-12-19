import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Network,
  Router,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { getSystemDNSStatus, type NetdiagProfile } from "@/lib/api/netdiag-api";
import { cn, formatTimestamp } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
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
import { InboundReachabilitySection } from "./inbound-reachability-section";
import { natBadgeClass, severityBadgeClass } from "./diagnostics-helpers";

export function DiagnosticsProfileView({
  profile,
  locale,
  isAdmin,
}: {
  profile: NetdiagProfile;
  locale: string;
  isAdmin: boolean;
}) {
  const { t } = useTranslation();
  const dnsStatus = getSystemDNSStatus(profile.dns);

  return (
    <div className="space-y-6">
      {/* Top 4 summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="py-5 gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("diagnostics.cards.egress")}
            </CardDescription>
            <Network className="w-4 h-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-xl font-bold font-mono truncate">
              {profile.egress.interface || "-"}
            </div>
            <p className="text-xs text-muted-foreground font-mono mt-1 truncate">
              {profile.egress.ipv4 || "-"}
            </p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("diagnostics.cards.nat")}
            </CardDescription>
            <Router className="w-4 h-4 text-[#7b61ff]" />
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2 flex-wrap">
              <Badge
                variant="outline"
                className={cn(
                  "text-sm px-2.5 py-0.5",
                  natBadgeClass(profile.nat.type),
                )}
              >
                {t(`diagnostics.nat.${profile.nat.type}`, {
                  defaultValue: profile.nat.type,
                })}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground font-mono mt-1.5 truncate">
              {profile.public_ipv4.status === "ok"
                ? profile.public_ipv4.ip
                : t(`diagnostics.echoStatus.${profile.public_ipv4.status}`)}
            </p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("diagnostics.cards.ipv6")}
            </CardDescription>
            <Globe className="w-4 h-4 text-[#00c7ff]" />
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-lg font-bold">
                {profile.ipv6.available
                  ? t("diagnostics.cards.ipv6Ready")
                  : t("diagnostics.cards.ipv6None")}
              </span>
              {profile.ipv6.prefix_changed && (
                <Badge className="bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30">
                  {t("diagnostics.cards.prefixChanged")}
                </Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground font-mono mt-1 truncate">
              {profile.ipv6.prefix || "-"}
            </p>
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardDescription className="text-xs font-medium uppercase tracking-wider">
              {t("diagnostics.cards.tunDns")}
            </CardDescription>
            {profile.tun.hijacks_multicast ||
            dnsStatus === "hijacked" ||
            dnsStatus === "failed" ? (
              <ShieldAlert className="w-4 h-4 text-amber-500" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-500" />
            )}
          </CardHeader>
          <CardContent className="space-y-1">
            <div className="text-xs font-medium">
              {profile.tun.present &&
              (profile.tun.hijacks_unicast || profile.tun.hijacks_multicast)
                ? t("diagnostics.cards.tunDetected")
                : t("diagnostics.cards.tunClean")}
            </div>
            <div
              className={cn(
                "text-xs",
                dnsStatus === "failed"
                  ? "text-amber-600 dark:text-amber-400"
                  : "text-muted-foreground",
              )}
              title={dnsStatus === "failed" ? profile.dns.system_error : undefined}
            >
              {dnsStatus === "hijacked"
                ? t("diagnostics.cards.dnsHijacked")
                : dnsStatus === "failed"
                  ? t("diagnostics.cards.dnsFailed")
                  : t("diagnostics.cards.dnsClean")}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Exposure Paths */}
      <Card>
        <CardHeader>
          <CardTitle>{t("diagnostics.paths.title")}</CardTitle>
          <CardDescription>{t("diagnostics.paths.description")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {profile.exposure_paths.map((ep) => (
              <div
                key={ep.path}
                className={cn(
                  "rounded-xl border p-4 space-y-2",
                  ep.available
                    ? "border-emerald-500/30 bg-emerald-500/5"
                    : "border-border/60 bg-secondary/20",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm">
                    {t(`diagnostics.paths.names.${ep.path}`, {
                      defaultValue: ep.path,
                    })}
                  </span>
                  {ep.available ? (
                    <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30">
                      <CheckCircle2 className="w-3.5 h-3.5 mr-1" />
                      {t("diagnostics.paths.available")}
                    </Badge>
                  ) : (
                    <Badge variant="secondary">
                      <XCircle className="w-3.5 h-3.5 mr-1" />
                      {t("diagnostics.paths.unavailable")}
                    </Badge>
                  )}
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  {t(`diagnostics.paths.reasons.${ep.reason_code}`, {
                    defaultValue: ep.reason,
                  })}
                </p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Inbound Reachability */}
      <InboundReachabilitySection
        inbound={profile.inbound}
        isAdmin={isAdmin}
        locale={locale}
      />

      {/* Recommendations */}
      <Card>
        <CardHeader>
          <CardTitle>{t("diagnostics.recommendations.title")}</CardTitle>
          <CardDescription>
            {t("diagnostics.recommendations.description")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {profile.recommendations.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("diagnostics.recommendations.none")}
            </p>
          ) : (
            <div className="space-y-3">
              {profile.recommendations.map((rec, idx) => (
                <div
                  key={`${rec.code}-${idx}`}
                  className="rounded-xl border border-border/70 bg-secondary/20 p-4 flex flex-col sm:flex-row sm:items-start gap-3"
                >
                  <Badge
                    variant="outline"
                    className={cn(
                      "w-fit shrink-0 uppercase text-[10px]",
                      severityBadgeClass(rec.severity),
                    )}
                  >
                    {rec.severity}
                  </Badge>
                  <div className="space-y-1 min-w-0">
                    <div className="text-sm font-semibold">
                      {t(`diagnostics.recommendations.items.${rec.code}.title`, {
                        ...rec.params,
                        defaultValue: rec.code,
                      })}
                    </div>
                    <p className="text-xs text-muted-foreground leading-relaxed">
                      {t(`diagnostics.recommendations.items.${rec.code}.body`, {
                        ...rec.params,
                        defaultValue: "",
                      })}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Egress + Router + DNS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {t("diagnostics.details.egressRouter")}
            </CardTitle>
            <CardDescription className="font-mono text-xs">
              {formatTimestamp(profile.generated_at, locale)} ·{" "}
              {profile.duration_ms} ms
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-sm">
            <DetailRow
              label={t("diagnostics.details.interface")}
              value={`${profile.egress.interface || "-"} (${profile.egress.ipv4 || "-"})`}
              mono
            />
            <DetailRow
              label={t("diagnostics.details.gatewayV4")}
              value={profile.egress.gateway_v4 || "-"}
              mono
            />
            <DetailRow
              label={t("diagnostics.details.gatewayV6")}
              value={profile.egress.gateway_v6 || "-"}
              mono
            />
            <DetailRow
              label={t("diagnostics.details.routerModel")}
              value={
                profile.router.discovered
                  ? [profile.router.manufacturer, profile.router.model_name]
                      .filter(Boolean)
                      .join(" ") ||
                    profile.router.friendly_name ||
                    "UPnP IGD"
                  : t("diagnostics.details.upnpNotFound")
              }
            />
            {profile.router.discovered &&
              profile.router.is_default_gateway === false && (
                <div className="flex items-center justify-end gap-2">
                  <Badge
                    variant="outline"
                    className="bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30"
                  >
                    <AlertTriangle className="w-3 h-3 mr-1" />
                    {t("diagnostics.details.notDefaultGateway")}
                  </Badge>
                </div>
              )}
            <DetailRow
              label={t("diagnostics.details.wanIP")}
              value={profile.router.wan_ipv4 || "-"}
              mono
            />
            <DetailRow
              label={t("diagnostics.details.connStatus")}
              value={
                [
                  profile.router.connection_status,
                  profile.router.connection_type,
                ]
                  .filter(Boolean)
                  .join(" / ") || "-"
              }
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {t("diagnostics.details.dnsTitle")}
            </CardTitle>
            <CardDescription>
              {t("diagnostics.details.probeHost")}:{" "}
              <span className="font-mono">{profile.dns.probe_host}</span>
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-sm">
            <DetailRow
              label={t("diagnostics.details.systemDNS")}
              value={
                profile.dns.system_ips?.join(", ") ||
                profile.dns.system_error ||
                "-"
              }
              mono
            />
            <DetailRow
              label={t("diagnostics.details.customDNS")}
              value={
                profile.dns.custom_ips?.join(", ") ||
                profile.dns.custom_error ||
                "-"
              }
              mono
            />
            <DetailRow
              label={t("diagnostics.details.tunInterfaces")}
              value={profile.tun.interfaces?.join(", ") || "-"}
              mono
            />
            <DetailRow
              label={t("diagnostics.details.policyRules")}
              value={String(profile.tun.policy_rule_count)}
              mono
            />
          </CardContent>
        </Card>
      </div>

      {/* TUN Kernel Route Checks */}
      {profile.tun.route_checks && profile.tun.route_checks.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              {t("diagnostics.details.tunTitle")}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("diagnostics.details.target")}</TableHead>
                    <TableHead>{t("diagnostics.details.kind")}</TableHead>
                    <TableHead>{t("diagnostics.details.unboundDev")}</TableHead>
                    <TableHead>{t("diagnostics.details.boundDev")}</TableHead>
                    <TableHead>{t("diagnostics.details.status")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {profile.tun.route_checks.map((rc) => (
                    <TableRow key={rc.target}>
                      <TableCell className="font-mono text-xs">
                        {rc.target}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">{rc.kind}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {rc.unbound_dev || "-"}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {rc.bound_dev || "-"}
                      </TableCell>
                      <TableCell className="text-xs">
                        {rc.hijacked_when_unbound
                          ? t("diagnostics.details.hijackedRestored")
                          : t("diagnostics.details.directPhysical")}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <div className="md:hidden space-y-2.5">
              {profile.tun.route_checks.map((rc) => (
                <div
                  key={rc.target}
                  className="rounded-lg border border-border/60 p-3 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold">{rc.target}</span>
                    <Badge variant="secondary">{rc.kind}</Badge>
                  </div>
                  <div className="font-mono text-muted-foreground">
                    {rc.unbound_dev || "-"} → {rc.bound_dev || "-"}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Echo breakdown + IPv6 addresses */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-base">
                {t("diagnostics.details.echoTitle")} (IPv4)
              </CardTitle>
              <Badge
                variant="outline"
                className={
                  profile.public_ipv4.status === "ok"
                    ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                    : "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30"
                }
              >
                {t(`diagnostics.echoStatus.${profile.public_ipv4.status}`)}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-2">
            {(profile.public_ipv4.results ?? []).map((r) => (
              <div
                key={r.source}
                className="rounded-lg border border-border/60 px-3 py-2 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono truncate min-w-0">{r.source}</span>
                  <span className="text-muted-foreground tabular-nums shrink-0">
                    {r.latency_ms}ms
                  </span>
                </div>
                <div
                  className={cn(
                    "font-mono break-all",
                    r.error ? "text-rose-500" : "font-medium",
                  )}
                >
                  {r.ip || r.error || "-"}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-base">
                {t("diagnostics.details.ipv6Title")}
              </CardTitle>
              {profile.ipv6.available && (
                <Badge
                  variant="outline"
                  className={
                    profile.ipv6.egress_matches_local
                      ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30"
                      : "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30"
                  }
                >
                  {profile.ipv6.egress_matches_local
                    ? t("diagnostics.cards.egressMatch")
                    : t("diagnostics.cards.egressMismatch")}
                </Badge>
              )}
            </div>
            {profile.ipv6.prefix && (
              <CardDescription className="font-mono text-xs">
                {t("diagnostics.details.prefix")}: {profile.ipv6.prefix}
              </CardDescription>
            )}
          </CardHeader>
          <CardContent className="space-y-2">
            {(profile.ipv6.addresses ?? []).length === 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("diagnostics.cards.ipv6None")}
              </p>
            ) : (
              (profile.ipv6.addresses ?? []).map((addr) => (
                <div
                  key={addr.address}
                  className="rounded-lg border border-border/60 px-3 py-2 text-xs space-y-1.5"
                >
                  <div className="font-mono break-all font-medium">
                    {addr.address}/{addr.prefix_len}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {addr.selected && (
                      <Badge className="bg-primary/15 text-primary border-primary/30 text-[10px]">
                        {t("diagnostics.details.selected")}
                      </Badge>
                    )}
                    {addr.temporary ? (
                      <Badge variant="secondary" className="text-[10px]">
                        {t("diagnostics.details.temporary")}
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="text-[10px]">
                        {t("diagnostics.details.stable")}
                      </Badge>
                    )}
                    {addr.deprecated && (
                      <Badge variant="destructive" className="text-[10px]">
                        {t("diagnostics.details.deprecated")}
                      </Badge>
                    )}
                    {addr.ula && (
                      <Badge variant="secondary" className="text-[10px]">
                        {t("diagnostics.details.ula")}
                      </Badge>
                    )}
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function DetailRow({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-3 py-1 border-b border-border/40 last:border-0">
      <span className="text-xs text-muted-foreground shrink-0">{label}</span>
      <span
        className={cn(
          "text-xs text-right break-all",
          mono && "font-mono tabular-nums",
        )}
      >
        {value}
      </span>
    </div>
  );
}
