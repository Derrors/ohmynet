import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Globe,
  History,
  Info,
  Loader2,
  Network,
  Play,
  Router,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  api,
  APIError,
  getSystemDNSStatus,
  type NetdiagProfile,
  type NetdiagReportRecord,
  type NetdiagSettings,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { InboundReachabilitySection } from "./inbound-reachability-section";

type DiagTab = "profile" | "history" | "settings";

function natBadgeClass(natType: string): string {
  switch (natType) {
    case "public":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "double_nat":
    case "cgnat":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function severityBadgeClass(sev: string): string {
  switch (sev) {
    case "action":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    case "warn":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-primary/15 text-primary border-primary/30";
  }
}

export function DiagnosticsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const [tab, setTab] = useState<DiagTab>("profile");
  const [historyPage, setHistoryPage] = useState(1);
  const [selectedReport, setSelectedReport] =
    useState<NetdiagReportRecord | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);

  // Settings form state
  const [echoV4Text, setEchoV4Text] = useState("");
  const [echoV6Text, setEchoV6Text] = useState("");
  const [dnsText, setDnsText] = useState("");
  const [intervalMin, setIntervalMin] = useState("30");
  const [linkEnabled, setLinkEnabled] = useState(false);
  const [linkProxyURL, setLinkProxyURL] = useState("");
  const [linkWindowRounds, setLinkWindowRounds] = useState("6");
  const [linkNotify, setLinkNotify] = useState(true);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownSec]);

  const latestQuery = useQuery({
    queryKey: ["netdiag", "latest"],
    queryFn: () => api.netdiagLatest(),
  });

  const reportsQuery = useQuery({
    queryKey: ["netdiag", "reports", historyPage],
    queryFn: () => api.netdiagReports(historyPage, 15),
    enabled: tab === "history",
  });

  const settingsQuery = useQuery({
    queryKey: ["netdiag", "settings"],
    queryFn: () => api.netdiagGetSettings(),
  });

  useEffect(() => {
    const st = settingsQuery.data?.settings;
    if (!st) return;
    setEchoV4Text(st.echo_sources_v4.join("\n"));
    setEchoV6Text(st.echo_sources_v6.join("\n"));
    setDnsText(st.dns_upstreams.join("\n"));
    setIntervalMin(String(st.interval_minutes));
    setLinkEnabled(Boolean(st.link?.enabled));
    setLinkProxyURL(st.link?.proxy_url ?? "");
    setLinkWindowRounds(String(st.link?.window_rounds ?? 6));
    setLinkNotify(st.link?.notify ?? true);
  }, [settingsQuery.data]);

  const runMutation = useMutation({
    mutationFn: () => api.netdiagRun(),
    onSuccess: () => {
      toast.success(t("diagnostics.runSuccess"));
      void queryClient.invalidateQueries({ queryKey: ["netdiag"] });
    },
    onError: (err) => {
      if (err instanceof APIError && err.status === 429 && err.retryAfter) {
        setCooldownSec(err.retryAfter);
      }
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const saveSettingsMutation = useMutation({
    mutationFn: (body: NetdiagSettings) => api.netdiagPutSettings(body),
    onSuccess: () => {
      toast.success(t("diagnostics.settings.savedToast"));
      void queryClient.invalidateQueries({ queryKey: ["netdiag", "settings"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const handleSaveSettings = () => {
    const splitLines = (text: string) =>
      text
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
    const interval = Number.parseInt(intervalMin, 10);
    const rounds = Number.parseInt(linkWindowRounds, 10);
    saveSettingsMutation.mutate({
      echo_sources_v4: splitLines(echoV4Text),
      echo_sources_v6: splitLines(echoV6Text),
      dns_upstreams: splitLines(dnsText),
      interval_minutes: Number.isFinite(interval) ? interval : 30,
      link: {
        enabled: linkEnabled,
        proxy_url: linkProxyURL.trim(),
        window_rounds: Number.isFinite(rounds) ? rounds : 6,
        notify: linkNotify,
      },
    });
  };

  const latestReport = latestQuery.data?.report ?? null;
  const profile = latestReport?.profile ?? null;
  const settingsWarnings = settingsQuery.data?.warnings ?? [];
  const hasDraftPlaintextHTTP =
    echoV4Text.toLowerCase().includes("http://") ||
    echoV6Text.toLowerCase().includes("http://");

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            {t("diagnostics.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("diagnostics.description")}
          </p>
        </div>
        {isAdmin && (
          <Button
            onClick={() => runMutation.mutate()}
            disabled={runMutation.isPending || cooldownSec > 0}
            className="w-full sm:w-auto"
          >
            {runMutation.isPending ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4" />
            )}
            <span>
              {runMutation.isPending
                ? t("diagnostics.running")
                : cooldownSec > 0
                  ? t("diagnostics.cooldownWait", { seconds: cooldownSec })
                  : t("diagnostics.runNow")}
            </span>
          </Button>
        )}
      </div>

      {/* Sub-navigation tabs */}
      <div className="overflow-x-auto pb-1">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {(
            [
              { id: "profile", icon: Activity },
              { id: "history", icon: History },
              { id: "settings", icon: Settings2 },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium whitespace-nowrap transition-all cursor-pointer",
                  active
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{t(`diagnostics.tabs.${item.id}`)}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab 1: Profile */}
      {tab === "profile" && (
        <>
          {latestQuery.isPending ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="w-6 h-6 animate-spin text-primary" />
            </div>
          ) : !profile ? (
            <Card>
              <CardContent className="py-12 text-center space-y-3">
                <Activity className="w-10 h-10 text-muted-foreground mx-auto opacity-60" />
                <h3 className="text-base font-semibold">
                  {t("diagnostics.emptyTitle")}
                </h3>
                <p className="text-sm text-muted-foreground max-w-md mx-auto">
                  {t("diagnostics.emptyDesc")}
                </p>
              </CardContent>
            </Card>
          ) : (
            <ProfileView profile={profile} locale={locale} isAdmin={isAdmin} />
          )}
        </>
      )}

      {/* Tab 2: History */}
      {tab === "history" && (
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
                        <TableHead>
                          {t("diagnostics.history.trigger")}
                        </TableHead>
                        <TableHead>
                          {t("diagnostics.history.natType")}
                        </TableHead>
                        <TableHead>
                          {t("diagnostics.history.publicIPv4")}
                        </TableHead>
                        <TableHead>{t("diagnostics.history.ipv6")}</TableHead>
                        <TableHead>
                          {t("diagnostics.history.duration")}
                        </TableHead>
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
                              onClick={() => setSelectedReport(item)}
                            >
                              {t("diagnostics.history.view")}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>

                {/* Mobile card list (390px friendly) */}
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
                          onClick={() => setSelectedReport(item)}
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
                      disabled={historyPage <= 1}
                      onClick={() => setHistoryPage((p) => Math.max(1, p - 1))}
                    >
                      <ChevronLeft className="w-4 h-4" />
                      {t("settings.audit.prev")}
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={historyPage >= reportsQuery.data.total_pages}
                      onClick={() => setHistoryPage((p) => p + 1)}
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
      )}

      {/* Tab 3: Settings */}
      {tab === "settings" && (
        <Card>
          <CardHeader>
            <CardTitle>{t("diagnostics.settings.title")}</CardTitle>
            <CardDescription>
              {t("diagnostics.settings.description")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            {/* Required privacy notice about third-party echo services */}
            <div
              role="note"
              className="rounded-xl border border-primary/30 bg-primary/5 p-4 flex items-start gap-3"
            >
              <Info className="w-5 h-5 text-primary shrink-0 mt-0.5" />
              <div className="space-y-1 text-sm">
                <div className="font-semibold">
                  {t("diagnostics.settings.privacyNoticeTitle")}
                </div>
                <p className="text-muted-foreground leading-relaxed">
                  {t("diagnostics.settings.privacyNoticeBody")}
                </p>
              </div>
            </div>

            {(() => {
              const alertMsgs: string[] = [];
              const hasPlaintext =
                hasDraftPlaintextHTTP ||
                settingsWarnings.some((w) =>
                  w.endsWith("_uses_plaintext_http"),
                );
              const hasEchoSanitized = settingsWarnings.some(
                (w) =>
                  w.endsWith("_invalid_stripped") ||
                  w.endsWith("_defaults_filled"),
              );
              const hasOtherFallback = settingsWarnings.some(
                (w) =>
                  !w.endsWith("_uses_plaintext_http") &&
                  !w.endsWith("_invalid_stripped") &&
                  !w.endsWith("_defaults_filled"),
              );
              if (hasPlaintext) {
                alertMsgs.push(t("diagnostics.settings.plaintextWarning"));
              }
              if (hasEchoSanitized) {
                alertMsgs.push(
                  t("diagnostics.settings.echoSourcesSanitizedWarning"),
                );
              }
              if (hasOtherFallback) {
                alertMsgs.push(t("diagnostics.settings.fallbackWarning"));
              }
              if (alertMsgs.length === 0) return null;
              return (
                <div
                  role="alert"
                  className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 flex items-start gap-3 text-sm text-amber-700 dark:text-amber-300"
                >
                  <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    {alertMsgs.map((msg) => (
                      <div key={msg}>{msg}</div>
                    ))}
                  </div>
                </div>
              );
            })()}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="diag-echo-v4">
                  {t("diagnostics.settings.echoV4Label")}
                </Label>
                <textarea
                  id="diag-echo-v4"
                  rows={5}
                  value={echoV4Text}
                  disabled={!isAdmin}
                  onChange={(e) => setEchoV4Text(e.target.value)}
                  className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="diag-echo-v6">
                  {t("diagnostics.settings.echoV6Label")}
                </Label>
                <textarea
                  id="diag-echo-v6"
                  rows={5}
                  value={echoV6Text}
                  disabled={!isAdmin}
                  onChange={(e) => setEchoV6Text(e.target.value)}
                  className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="diag-dns-upstreams">
                  {t("diagnostics.settings.dnsLabel")}
                </Label>
                <textarea
                  id="diag-dns-upstreams"
                  rows={4}
                  value={dnsText}
                  disabled={!isAdmin}
                  onChange={(e) => setDnsText(e.target.value)}
                  className="w-full rounded-lg border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="diag-interval">
                  {t("diagnostics.settings.intervalLabel")}
                </Label>
                <Input
                  id="diag-interval"
                  type="number"
                  min={10}
                  max={1440}
                  value={intervalMin}
                  disabled={!isAdmin}
                  onChange={(e) => setIntervalMin(e.target.value)}
                />
              </div>
            </div>

            {/* M6a 链路诊断设置 */}
            <div className="rounded-lg border border-border/70 p-4 space-y-4">
              <div>
                <h3 className="text-sm font-semibold">
                  {t("linkDiag.settings.title")}
                </h3>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {t("linkDiag.settings.desc")}
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="diag-link-proxy-url">
                    {t("linkDiag.settings.proxyUrl")}
                  </Label>
                  <Input
                    id="diag-link-proxy-url"
                    type="text"
                    placeholder="http://127.0.0.1:7890"
                    value={linkProxyURL}
                    disabled={!isAdmin}
                    onChange={(e) => setLinkProxyURL(e.target.value)}
                    className="font-mono text-xs"
                  />
                  <p className="text-xs text-muted-foreground">
                    {isAdmin
                      ? t("linkDiag.settings.proxyUrlHint")
                      : t("linkDiag.settings.proxyUrlHidden")}
                  </p>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="diag-link-window-rounds">
                    {t("linkDiag.settings.windowRounds")}
                  </Label>
                  <Input
                    id="diag-link-window-rounds"
                    type="number"
                    min={3}
                    max={20}
                    value={linkWindowRounds}
                    disabled={!isAdmin}
                    onChange={(e) => setLinkWindowRounds(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("linkDiag.settings.windowRoundsHint")}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-6">
                <div className="flex items-center gap-2.5">
                  <Switch
                    id="diag-link-enabled"
                    checked={linkEnabled}
                    disabled={!isAdmin}
                    onCheckedChange={setLinkEnabled}
                  />
                  <Label htmlFor="diag-link-enabled" className="text-sm">
                    {t("linkDiag.settings.enabled")}
                  </Label>
                </div>
                <div className="flex items-center gap-2.5">
                  <Switch
                    id="diag-link-notify"
                    checked={linkNotify}
                    disabled={!isAdmin}
                    onCheckedChange={setLinkNotify}
                  />
                  <Label htmlFor="diag-link-notify" className="text-sm">
                    {t("linkDiag.settings.notify")}
                  </Label>
                </div>
              </div>
            </div>

            {isAdmin ? (
              <div className="flex justify-end">
                <Button
                  onClick={handleSaveSettings}
                  disabled={saveSettingsMutation.isPending}
                >
                  {saveSettingsMutation.isPending && (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  )}
                  <span>
                    {saveSettingsMutation.isPending
                      ? t("diagnostics.settings.saving")
                      : t("diagnostics.settings.save")}
                  </span>
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                {t("diagnostics.settings.adminOnly")}
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* History detail modal */}
      <Dialog
        open={selectedReport !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedReport(null);
        }}
      >
        <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t("diagnostics.history.detailTitle")}</DialogTitle>
            <DialogDescription>
              {selectedReport
                ? `${formatTimestamp(selectedReport.created, locale)} · ${selectedReport.duration_ms} ms`
                : ""}
            </DialogDescription>
          </DialogHeader>
          {selectedReport?.profile && (
            <ProfileView
              profile={selectedReport.profile}
              locale={locale}
              isAdmin={false}
            />
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

function ProfileView({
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
          <CardDescription>
            {t("diagnostics.paths.description")}
          </CardDescription>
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

      {/* Inbound Reachability (M3c) */}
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
                      .join(" ") || profile.router.friendly_name || "UPnP IGD"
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
