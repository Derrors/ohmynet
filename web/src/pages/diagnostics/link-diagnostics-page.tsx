import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  Loader2,
  Pencil,
  Play,
  Plus,
  Settings2,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  type FrpServerStatus,
  type LinkDiagnosis,
  type LinkHourlyPoint,
  type LinkPathStatus,
  type LinkProbePath,
  type LinkSamplePoint,
  type LinkTarget,
  type LinkTargetKind,
  type LinkTargetRegion,
  type LinkTargetSpec,
  type LinkTargetStatus,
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
  DialogFooter,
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

type TimeRangeKey = "1h" | "24h" | "7d" | "30d";

const TIME_RANGES: { key: TimeRangeKey; hours: number }[] = [
  { key: "1h", hours: 1 },
  { key: "24h", hours: 24 },
  { key: "7d", hours: 24 * 7 },
  { key: "30d", hours: 24 * 30 },
];

interface TargetFormState {
  id?: string;
  name: string;
  kind: LinkTargetKind;
  address: string;
  query_name: string;
  direct: boolean;
  proxy: boolean;
  region: LinkTargetRegion;
  frp_server: string;
  allow_ssh_port: boolean;
  enabled: boolean;
  interval_sec: string;
}

const EMPTY_FORM: TargetFormState = {
  name: "",
  kind: "https",
  address: "",
  query_name: "example.com",
  direct: true,
  proxy: false,
  region: "intl",
  frp_server: "",
  allow_ssh_port: false,
  enabled: true,
  interval_sec: "300",
};

function pathDotClass(state: LinkPathStatus["state"]): string {
  switch (state) {
    case "ok":
      return "bg-emerald-500";
    case "degraded":
    case "proxy_error":
      return "bg-amber-500";
    case "down":
      return "bg-rose-500";
    default:
      return "bg-muted-foreground/50";
  }
}

function diagnosisTone(diag: LinkDiagnosis): {
  border: string;
  bg: string;
  icon: typeof CheckCircle2;
  iconClass: string;
} {
  if (diag.code === "healthy" || diag.code === "intl_direct_restricted") {
    return {
      border: "border-emerald-500/35",
      bg: "bg-emerald-500/5",
      icon: CheckCircle2,
      iconClass: "text-emerald-600 dark:text-emerald-400",
    };
  }
  if (diag.code === "no_data") {
    return {
      border: "border-border",
      bg: "bg-muted/30",
      icon: Info,
      iconClass: "text-muted-foreground",
    };
  }
  if (diag.code === "local_egress_down" || diag.code === "vps_failure") {
    return {
      border: "border-rose-500/40",
      bg: "bg-rose-500/5",
      icon: XCircle,
      iconClass: "text-rose-600 dark:text-rose-400",
    };
  }
  return {
    border: "border-amber-500/40",
    bg: "bg-amber-500/5",
    icon: AlertTriangle,
    iconClass: "text-amber-600 dark:text-amber-400",
  };
}

function frpBadgeClass(state: string): string {
  switch (state) {
    case "running":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "error":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    case "starting":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function formatShortTime(iso: string, range: TimeRangeKey): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (range === "1h" || range === "24h") {
    return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:00`;
}

function isPort22Address(kind: LinkTargetKind, address: string): boolean {
  const trimmed = address.trim();
  if (kind === "tcp") {
    return /:22$/.test(trimmed);
  }
  if (kind === "https") {
    try {
      return new URL(trimmed).port === "22";
    } catch {
      return false;
    }
  }
  return false;
}

function PathStatusCell({
  status,
  t,
}: {
  status?: LinkPathStatus;
  t: (k: string, opts?: Record<string, unknown>) => string;
}) {
  if (!status) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  const stateLabel = t(`linkDiag.pathState.${status.state}`, {
    defaultValue: status.state,
  });
  const latest = status.latest;
  const lossPct = Math.round((status.loss_rate || 0) * 100);

  return (
    <div className="space-y-0.5 min-w-[130px]">
      <div className="flex items-center gap-1.5 text-xs font-medium">
        <span
          className={cn(
            "inline-block w-2 h-2 rounded-full shrink-0",
            pathDotClass(status.state),
          )}
        />
        <span>{stateLabel}</span>
        {latest && latest.ok && (
          <span className="font-mono text-muted-foreground">
            {latest.total_ms.toFixed(1)} ms
          </span>
        )}
      </div>
      {status.state !== "unconfigured" && status.window_count > 0 && (
        <div className="text-[11px] text-muted-foreground font-mono">
          {t("linkDiag.table.lossRate", { pct: lossPct })} · {status.window_ok}/
          {status.window_count}
          {latest && !latest.ok && latest.error_category
            ? ` · ${t(`linkDiag.errorCat.${latest.error_category}`, { defaultValue: latest.error_category })}`
            : ""}
        </div>
      )}
    </div>
  );
}

interface RawChartDatum {
  label: string;
  at: string;
  ok: boolean;
  total_ms: number;
  dns_ms: number;
  connect_ms: number;
  tls_ms: number;
  ttfb_ms: number;
  http_status: number;
  error_category: string;
}

function CustomLatencyDot(props: {
  cx?: number;
  cy?: number;
  payload?: RawChartDatum;
}) {
  const { cx, cy, payload } = props;
  if (cx === undefined || cy === undefined || !payload) return null;
  if (!payload.ok) {
    return (
      <circle
        cx={cx}
        cy={cy}
        r={4.5}
        fill="#e11d48"
        stroke="#ffffff"
        strokeWidth={1.5}
      />
    );
  }
  return <circle cx={cx} cy={cy} r={2.5} fill="#10b981" />;
}

export function LinkDiagnosticsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [detailPath, setDetailPath] = useState<LinkProbePath>("direct");
  const [rangeKey, setRangeKey] = useState<TimeRangeKey>("24h");

  // Target CRUD dialog state
  const [targetDialogOpen, setTargetDialogOpen] = useState(false);
  const [form, setForm] = useState<TargetFormState>(EMPTY_FORM);

  // Quick link settings dialog state
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [draftProxyUrl, setDraftProxyUrl] = useState("");
  const [draftWindowRounds, setDraftWindowRounds] = useState("6");
  const [draftNotify, setDraftNotify] = useState(true);

  const statusQuery = useQuery({
    queryKey: ["netdiag", "link", "status"],
    queryFn: () => api.netdiagLinkStatus(),
    refetchInterval: 30_000,
  });

  const settingsQuery = useQuery({
    queryKey: ["netdiag", "settings"],
    queryFn: () => api.netdiagGetSettings(),
  });

  const status = statusQuery.data;
  const targets = useMemo(() => status?.targets ?? [], [status?.targets]);
  const icmpCap = status?.icmp_capability ?? { available: false };
  const frpServers: FrpServerStatus[] = status?.frp_servers ?? [];

  const selectedEntry: LinkTargetStatus | null = useMemo(
    () => targets.find((x) => x.target.id === selectedTargetId) ?? null,
    [targets, selectedTargetId],
  );

  const activeDetailPath: LinkProbePath = useMemo(() => {
    if (!selectedEntry) return "direct";
    const allowed = selectedEntry.target.paths;
    if (allowed.includes(detailPath)) return detailPath;
    return allowed[0] ?? "direct";
  }, [selectedEntry, detailPath]);

  const samplesQuery = useQuery({
    queryKey: [
      "netdiag",
      "link",
      "samples",
      selectedEntry?.target.id,
      activeDetailPath,
      rangeKey,
    ],
    enabled: Boolean(selectedEntry),
    queryFn: () => {
      const hours = TIME_RANGES.find((r) => r.key === rangeKey)?.hours ?? 24;
      const to = new Date();
      const from = new Date(to.getTime() - hours * 3600 * 1000);
      return api.netdiagLinkSamples({
        target: selectedEntry!.target.id,
        path: activeDetailPath,
        from: from.toISOString(),
        to: to.toISOString(),
      });
    },
  });

  const invalidateLink = () => {
    void queryClient.invalidateQueries({ queryKey: ["netdiag", "link"] });
    void queryClient.invalidateQueries({ queryKey: ["netdiag", "settings"] });
  };

  const toggleEnabledMutation = useMutation({
    mutationFn: async (nextEnabled: boolean) => {
      const cur =
        settingsQuery.data?.settings ?? (await api.netdiagGetSettings()).settings;
      const link = cur.link ?? {
        enabled: false,
        proxy_url: "",
        window_rounds: 6,
        notify: true,
      };
      return api.netdiagPutSettings({
        ...cur,
        link: { ...link, enabled: nextEnabled },
      });
    },
    onSuccess: (_res, nextEnabled) => {
      toast.success(
        nextEnabled
          ? t("linkDiag.toast.enabled")
          : t("linkDiag.toast.disabled"),
      );
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const saveLinkSettingsMutation = useMutation({
    mutationFn: async () => {
      const cur =
        settingsQuery.data?.settings ?? (await api.netdiagGetSettings()).settings;
      const rounds = Number.parseInt(draftWindowRounds, 10);
      return api.netdiagPutSettings({
        ...cur,
        link: {
          enabled: cur.link?.enabled ?? status?.enabled ?? false,
          proxy_url: draftProxyUrl.trim(),
          window_rounds: Number.isFinite(rounds) ? rounds : 6,
          notify: draftNotify,
        },
      });
    },
    onSuccess: () => {
      toast.success(t("linkDiag.toast.settingsSaved"));
      setSettingsOpen(false);
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const applyRecommendedMutation = useMutation({
    mutationFn: () => api.netdiagLinkApplyRecommended(),
    onSuccess: (res) => {
      toast.success(t("linkDiag.toast.recommendedApplied", { count: res.added }));
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const runMutation = useMutation({
    mutationFn: (targetIds?: string[]) => api.netdiagLinkRun(targetIds),
    onSuccess: (res) => {
      toast.success(
        t("linkDiag.toast.runDone", {
          executed: res.executed.length,
          cached: res.cached.length,
        }),
      );
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const saveTargetMutation = useMutation({
    mutationFn: () => {
      const paths: LinkProbePath[] = [];
      if (form.direct) paths.push("direct");
      if (form.proxy && form.kind === "https") paths.push("proxy");
      const interval = Number.parseInt(form.interval_sec, 10);
      const spec: LinkTargetSpec = {
        name: form.name.trim(),
        kind: form.kind,
        address: form.address.trim(),
        query_name: form.kind === "dns" ? form.query_name.trim() : "",
        paths,
        region: form.region,
        frp_server: form.frp_server.trim(),
        allow_ssh_port: form.allow_ssh_port,
        enabled: form.enabled,
        interval_sec: Number.isFinite(interval) ? interval : 300,
      };
      if (form.id) {
        return api.netdiagLinkUpdateTarget(form.id, spec);
      }
      return api.netdiagLinkCreateTarget(spec);
    },
    onSuccess: () => {
      toast.success(
        form.id ? t("linkDiag.toast.targetUpdated") : t("linkDiag.toast.targetCreated"),
      );
      setTargetDialogOpen(false);
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const deleteTargetMutation = useMutation({
    mutationFn: (id: string) => api.netdiagLinkDeleteTarget(id),
    onSuccess: (_res, id) => {
      if (selectedTargetId === id) setSelectedTargetId(null);
      toast.success(t("linkDiag.toast.targetDeleted"));
      invalidateLink();
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : String(err));
    },
  });

  const openCreateDialog = () => {
    setForm(EMPTY_FORM);
    setTargetDialogOpen(true);
  };

  const openEditDialog = (target: LinkTarget) => {
    setForm({
      id: target.id,
      name: target.name,
      kind: target.kind,
      address: target.address,
      query_name: target.query_name || "example.com",
      direct: target.paths.includes("direct"),
      proxy: target.paths.includes("proxy") && target.kind === "https",
      region: target.region,
      frp_server: target.frp_server || "",
      allow_ssh_port: Boolean(target.allow_ssh_port),
      enabled: target.enabled,
      interval_sec: String(target.interval_sec || 300),
    });
    setTargetDialogOpen(true);
  };

  const openSettingsDialog = () => {
    const link = settingsQuery.data?.settings?.link;
    setDraftProxyUrl(link?.proxy_url ?? "");
    setDraftWindowRounds(String(link?.window_rounds ?? status?.window_rounds ?? 6));
    setDraftNotify(link?.notify ?? true);
    setSettingsOpen(true);
  };

  const rawPoints: RawChartDatum[] = useMemo(() => {
    const list: LinkSamplePoint[] = samplesQuery.data?.raw ?? [];
    return list.map((s) => ({
      label: formatShortTime(s.at, rangeKey),
      at: s.at,
      ok: s.ok,
      total_ms: s.total_ms,
      dns_ms: s.dns_ms,
      connect_ms: s.connect_ms,
      tls_ms: s.tls_ms,
      ttfb_ms: s.ttfb_ms,
      http_status: s.http_status,
      error_category: s.error_category || "",
    }));
  }, [samplesQuery.data, rangeKey]);

  const hourlyPoints: (LinkHourlyPoint & { label: string })[] = useMemo(() => {
    const list: LinkHourlyPoint[] = samplesQuery.data?.hourly ?? [];
    return list.map((h) => ({
      ...h,
      label: formatShortTime(h.hour, rangeKey),
    }));
  }, [samplesQuery.data, rangeKey]);

  const stageBarData = useMemo(() => {
    if (samplesQuery.data?.resolution === "raw") {
      return rawPoints.slice(-20);
    }
    const latest =
      activeDetailPath === "proxy"
        ? selectedEntry?.proxy?.latest
        : selectedEntry?.direct?.latest;
    if (!latest) return [];
    return [
      {
        label: formatShortTime(latest.at, "1h"),
        at: latest.at,
        ok: latest.ok,
        total_ms: latest.total_ms,
        dns_ms: latest.dns_ms,
        connect_ms: latest.connect_ms,
        tls_ms: latest.tls_ms,
        ttfb_ms: latest.ttfb_ms,
        http_status: latest.http_status,
        error_category: latest.error_category || "",
      },
    ];
  }, [samplesQuery.data, rawPoints, selectedEntry, activeDetailPath]);

  const diag = status?.diagnosis;
  const tone = diag ? diagnosisTone(diag) : null;
  const DiagIcon = tone?.icon ?? Info;
  const diagTitleKey = diag
    ? diag.code === "intl_direct_restricted" && diag.proxy_uncompared
      ? "linkDiag.diagnosis.intl_direct_restricted_uncompared.title"
      : `linkDiag.diagnosis.${diag.code}.title`
    : "linkDiag.diagnosis.no_data.title";
  const diagDescKey = diag
    ? diag.code === "intl_direct_restricted" && diag.proxy_uncompared
      ? "linkDiag.diagnosis.intl_direct_restricted_uncompared.desc"
      : `linkDiag.diagnosis.${diag.code}.desc`
    : "linkDiag.diagnosis.no_data.desc";

  const showPort22Warning = isPort22Address(form.kind, form.address);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            {t("linkDiag.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("linkDiag.description")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {status && (
            <div className="flex items-center gap-2 rounded-lg border border-border px-3 py-1.5 bg-card">
              <Switch
                id="link-global-switch"
                checked={status.enabled}
                disabled={!isAdmin || toggleEnabledMutation.isPending}
                onCheckedChange={(checked) =>
                  toggleEnabledMutation.mutate(checked)
                }
              />
              <Label htmlFor="link-global-switch" className="text-xs font-medium">
                {status.enabled
                  ? t("linkDiag.actions.enabled")
                  : t("linkDiag.actions.disabled")}
              </Label>
            </div>
          )}

          {isAdmin && (
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => applyRecommendedMutation.mutate()}
                disabled={applyRecommendedMutation.isPending}
              >
                <Sparkles className="w-4 h-4" />
                <span>{t("linkDiag.actions.recommended")}</span>
              </Button>
              <Button variant="outline" size="sm" onClick={openCreateDialog}>
                <Plus className="w-4 h-4" />
                <span>{t("linkDiag.actions.addTarget")}</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={openSettingsDialog}
              >
                <Settings2 className="w-4 h-4" />
                <span>{t("linkDiag.actions.settings")}</span>
              </Button>
              <Button
                size="sm"
                onClick={() => runMutation.mutate(undefined)}
                disabled={
                  runMutation.isPending || !status?.enabled || targets.length === 0
                }
                title={
                  !status?.enabled ? t("linkDiag.actions.enableFirst") : undefined
                }
              >
                {runMutation.isPending ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Play className="w-4 h-4" />
                )}
                <span>{t("linkDiag.actions.runNow")}</span>
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Top diagnosis banner (S2: localized via code + rule + proxy_uncompared) */}
      {diag && tone && (
        <Card className={cn("border", tone.border, tone.bg)}>
          <CardHeader className="pb-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <DiagIcon className={cn("w-5 h-5 shrink-0", tone.iconClass)} />
                <CardTitle className="text-base">{t(diagTitleKey)}</CardTitle>
                {diag.rule > 0 && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    D8 #{diag.rule}
                  </Badge>
                )}
                {!diag.alert && diag.code === "intl_direct_restricted" && (
                  <Badge variant="secondary" className="text-[11px]">
                    {t("linkDiag.diagnosis.noAlert")}
                  </Badge>
                )}
              </div>
              {diag.since && (
                <span className="text-xs text-muted-foreground">
                  {t("linkDiag.diagnosis.since")}:{" "}
                  {formatTimestamp(diag.since, locale)}
                </span>
              )}
            </div>
            <CardDescription className="text-sm text-foreground/80 mt-1">
              {t(diagDescKey)}
            </CardDescription>
          </CardHeader>
          {(diag.evidence.length > 0 ||
            (diag.affected_frp && diag.affected_frp.length > 0)) && (
            <CardContent className="pt-0 space-y-2">
              {diag.evidence.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {diag.evidence.map((ev, idx) => (
                    <Badge
                      key={idx}
                      variant="outline"
                      className="font-mono text-[11px] bg-background/70"
                    >
                      {ev}
                    </Badge>
                  ))}
                </div>
              )}
              {diag.affected_frp && diag.affected_frp.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-muted-foreground font-medium">
                    {t("linkDiag.diagnosis.affectedFrp")}:
                  </span>
                  {diag.affected_frp.map((fs) => (
                    <Badge
                      key={fs.id}
                      variant="outline"
                      className={frpBadgeClass(fs.state)}
                    >
                      frpc {fs.name}: {fs.state}
                      {fs.last_error ? ` (${fs.last_error})` : ""}
                    </Badge>
                  ))}
                </div>
              )}
            </CardContent>
          )}
        </Card>
      )}

      {/* ICMP host capability banner when unavailable (D6) */}
      {status && !icmpCap.available && (
        <div
          role="note"
          className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/40 px-3.5 py-2.5 text-xs text-muted-foreground"
        >
          <Info className="w-4 h-4 shrink-0 mt-0.5 text-primary" />
          <div>
            <span className="font-medium text-foreground">
              {t("linkDiag.icmp.unavailableTitle")}:{" "}
            </span>
            <span>
              {t("linkDiag.icmp.unavailableReason", {
                reason: icmpCap.reason || "net.ipv4.ping_group_range",
              })}
            </span>
          </div>
        </div>
      )}

      {/* Targets Table */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">
                {t("linkDiag.table.title")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("linkDiag.table.subtitle", {
                  count: targets.length,
                  window: status?.window_rounds ?? 6,
                })}
              </CardDescription>
            </div>
            {status && !status.proxy_configured && (
              <Badge variant="outline" className="text-xs">
                {t("linkDiag.table.proxyNotConfigured")}
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {statusQuery.isLoading ? (
            <div className="py-10 flex items-center justify-center text-sm text-muted-foreground gap-2">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{t("linkDiag.loading")}</span>
            </div>
          ) : targets.length === 0 ? (
            <div className="py-10 text-center space-y-3">
              <p className="text-sm text-muted-foreground">
                {t("linkDiag.table.empty")}
              </p>
              {isAdmin && (
                <div className="flex items-center justify-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => applyRecommendedMutation.mutate()}
                    disabled={applyRecommendedMutation.isPending}
                  >
                    <Sparkles className="w-4 h-4" />
                    <span>{t("linkDiag.actions.recommended")}</span>
                  </Button>
                  <Button size="sm" onClick={openCreateDialog}>
                    <Plus className="w-4 h-4" />
                    <span>{t("linkDiag.actions.addTarget")}</span>
                  </Button>
                </div>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("linkDiag.table.target")}</TableHead>
                    <TableHead>{t("linkDiag.table.direct")}</TableHead>
                    <TableHead>{t("linkDiag.table.proxy")}</TableHead>
                    <TableHead>{t("linkDiag.table.frp")}</TableHead>
                    <TableHead>{t("linkDiag.table.interval")}</TableHead>
                    <TableHead className="text-right">
                      {t("linkDiag.table.actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {targets.map((entry) => {
                    const isSelected = selectedTargetId === entry.target.id;
                    return (
                      <TableRow
                        key={entry.target.id}
                        className={cn(
                          "cursor-pointer",
                          isSelected && "bg-muted/50",
                          !entry.target.enabled && "opacity-60",
                        )}
                        onClick={() => {
                          if (isSelected) {
                            setSelectedTargetId(null);
                          } else {
                            setSelectedTargetId(entry.target.id);
                            setDetailPath(entry.target.paths[0] ?? "direct");
                          }
                        }}
                      >
                        <TableCell>
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-1.5 font-medium text-sm">
                              {isSelected ? (
                                <ChevronUp className="w-3.5 h-3.5 text-muted-foreground" />
                              ) : (
                                <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" />
                              )}
                              <span>{entry.target.name}</span>
                              <Badge
                                variant="secondary"
                                className="text-[10px] uppercase"
                              >
                                {entry.target.kind}
                              </Badge>
                              <Badge variant="outline" className="text-[10px]">
                                {t(`linkDiag.region.${entry.target.region}`, {
                                  defaultValue: entry.target.region,
                                })}
                              </Badge>
                              {!entry.target.enabled && (
                                <Badge variant="outline" className="text-[10px]">
                                  {t("linkDiag.table.targetDisabled")}
                                </Badge>
                              )}
                            </div>
                            {isAdmin && entry.target.address && (
                              <div className="text-xs font-mono text-muted-foreground pl-5 truncate max-w-[260px]">
                                {entry.target.address}
                              </div>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <PathStatusCell status={entry.direct} t={t} />
                        </TableCell>
                        <TableCell>
                          <PathStatusCell status={entry.proxy} t={t} />
                        </TableCell>
                        <TableCell>
                          {entry.frp_status ? (
                            <Badge
                              variant="outline"
                              className={cn(
                                "text-[11px]",
                                frpBadgeClass(entry.frp_status.state),
                              )}
                              title={entry.frp_status.last_error || undefined}
                            >
                              {entry.frp_status.name}: {entry.frp_status.state}
                            </Badge>
                          ) : (
                            <span className="text-xs text-muted-foreground">
                              —
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {entry.target.interval_sec}s
                        </TableCell>
                        <TableCell
                          className="text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {isAdmin && (
                            <div className="inline-flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                disabled={
                                  runMutation.isPending ||
                                  !status?.enabled ||
                                  !entry.target.enabled
                                }
                                onClick={() =>
                                  runMutation.mutate([entry.target.id])
                                }
                                aria-label={t("linkDiag.actions.probeTarget")}
                              >
                                <Play className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                onClick={() => openEditDialog(entry.target)}
                                aria-label={t("linkDiag.actions.editTarget")}
                              >
                                <Pencil className="w-3.5 h-3.5" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-rose-500 hover:text-rose-600"
                                disabled={deleteTargetMutation.isPending}
                                onClick={() =>
                                  deleteTargetMutation.mutate(entry.target.id)
                                }
                                aria-label={t("linkDiag.actions.deleteTarget")}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </Button>
                            </div>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Target detail charts (Recharts time-series + 4-stage latency breakdown) */}
      {selectedEntry && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
              <div>
                <CardTitle className="text-base">
                  {t("linkDiag.detail.title", {
                    name: selectedEntry.target.name,
                  })}
                </CardTitle>
                <CardDescription className="text-xs">
                  {samplesQuery.data?.resolution === "hourly"
                    ? t("linkDiag.detail.hourlyHint")
                    : t("linkDiag.detail.rawHint")}
                  {samplesQuery.data?.truncated
                    ? ` · ${t("linkDiag.detail.truncated")}`
                    : ""}
                </CardDescription>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {selectedEntry.target.paths.length > 1 && (
                  <div className="inline-flex rounded-lg border border-border p-0.5 bg-muted/50">
                    {selectedEntry.target.paths.map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => setDetailPath(p)}
                        className={cn(
                          "px-2.5 py-1 text-xs rounded-md transition-colors",
                          activeDetailPath === p
                            ? "bg-card text-foreground font-medium shadow-xs"
                            : "text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {t(`linkDiag.path.${p}`)}
                      </button>
                    ))}
                  </div>
                )}

                <div className="inline-flex rounded-lg border border-border p-0.5 bg-muted/50">
                  {TIME_RANGES.map((r) => (
                    <button
                      key={r.key}
                      type="button"
                      onClick={() => setRangeKey(r.key)}
                      className={cn(
                        "px-2.5 py-1 text-xs rounded-md font-mono transition-colors",
                        rangeKey === r.key
                          ? "bg-card text-foreground font-medium shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {r.key}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </CardHeader>

          <CardContent className="space-y-6">
            {/* M1 proxy connect_ms explanation */}
            {activeDetailPath === "proxy" && (
              <div className="rounded-lg border border-primary/25 bg-primary/5 px-3 py-2 text-xs text-muted-foreground">
                {t("linkDiag.detail.proxyConnectNote")}
              </div>
            )}

            {samplesQuery.isLoading ? (
              <div className="h-56 flex items-center justify-center text-sm text-muted-foreground gap-2">
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>{t("linkDiag.loading")}</span>
              </div>
            ) : samplesQuery.data?.resolution === "hourly" ? (
              hourlyPoints.length === 0 ? (
                <p className="text-sm text-muted-foreground py-8 text-center">
                  {t("linkDiag.detail.noSamples")}
                </p>
              ) : (
                <div className="space-y-2">
                  <h3 className="text-sm font-medium">
                    {t("linkDiag.detail.hourlyLatencyChart")}
                  </h3>
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={hourlyPoints}>
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                        <YAxis tick={{ fontSize: 11 }} unit="ms" />
                        <Tooltip />
                        <Legend />
                        <Line
                          type="monotone"
                          dataKey="p50_ms"
                          name="p50 (ms)"
                          stroke="#10b981"
                          strokeWidth={2}
                          dot={false}
                        />
                        <Line
                          type="monotone"
                          dataKey="p95_ms"
                          name="p95 (ms)"
                          stroke="#f59e0b"
                          strokeWidth={2}
                          dot={false}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )
            ) : rawPoints.length === 0 ? (
              <p className="text-sm text-muted-foreground py-8 text-center">
                {t("linkDiag.detail.noSamples")}
              </p>
            ) : (
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                <div className="space-y-2">
                  <h3 className="text-sm font-medium">
                    {t("linkDiag.detail.latencyChart")}
                  </h3>
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={rawPoints}>
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                        <YAxis tick={{ fontSize: 11 }} unit="ms" />
                        <Tooltip />
                        <Line
                          type="monotone"
                          dataKey="total_ms"
                          name={t("linkDiag.detail.totalMs")}
                          stroke="#3b82f6"
                          strokeWidth={2}
                          dot={<CustomLatencyDot />}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="space-y-2">
                  <h3 className="text-sm font-medium">
                    {t("linkDiag.detail.stageChart")}
                  </h3>
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={stageBarData}>
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                        <YAxis tick={{ fontSize: 11 }} unit="ms" />
                        <Tooltip />
                        <Legend />
                        <Bar
                          dataKey="dns_ms"
                          stackId="stages"
                          name="DNS"
                          fill="#6366f1"
                        />
                        <Bar
                          dataKey="connect_ms"
                          stackId="stages"
                          name={
                            activeDetailPath === "proxy"
                              ? t("linkDiag.detail.stageProxyConnect")
                              : t("linkDiag.detail.stageConnect")
                          }
                          fill="#10b981"
                        />
                        <Bar
                          dataKey="tls_ms"
                          stackId="stages"
                          name="TLS"
                          fill="#f59e0b"
                        />
                        <Bar
                          dataKey="ttfb_ms"
                          stackId="stages"
                          name="TTFB"
                          fill="#ec4899"
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Create / Edit Target Dialog */}
      <Dialog open={targetDialogOpen} onOpenChange={setTargetDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {form.id
                ? t("linkDiag.dialog.editTitle")
                : t("linkDiag.dialog.createTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("linkDiag.dialog.desc")}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="link-target-name">
                  {t("linkDiag.dialog.name")}
                </Label>
                <Input
                  id="link-target-name"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="link-target-kind">
                  {t("linkDiag.dialog.kind")}
                </Label>
                <select
                  id="link-target-kind"
                  value={form.kind}
                  onChange={(e) => {
                    const nextKind = e.target.value as LinkTargetKind;
                    setForm({
                      ...form,
                      kind: nextKind,
                      proxy: nextKind === "https" ? form.proxy : false,
                      direct: nextKind === "https" ? form.direct : true,
                    });
                  }}
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="dns">DNS (UDP)</option>
                  <option value="tcp">TCP</option>
                  <option value="https">HTTPS (HEAD)</option>
                  <option value="icmp" disabled={!icmpCap.available}>
                    ICMP{" "}
                    {!icmpCap.available
                      ? `(${t("linkDiag.icmp.optionDisabled")})`
                      : ""}
                  </option>
                </select>
                {!icmpCap.available && (
                  <p className="text-[11px] text-muted-foreground">
                    {t("linkDiag.icmp.unavailableReason", {
                      reason: icmpCap.reason || "net.ipv4.ping_group_range",
                    })}
                  </p>
                )}
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="link-target-address">
                {t("linkDiag.dialog.address")}
              </Label>
              <Input
                id="link-target-address"
                className="font-mono text-xs"
                value={form.address}
                placeholder={
                  form.kind === "dns" || form.kind === "icmp"
                    ? "223.5.5.5"
                    : form.kind === "tcp"
                      ? "example.com:443"
                      : "https://www.baidu.com/"
                }
                onChange={(e) => setForm({ ...form, address: e.target.value })}
              />
            </div>

            {form.kind === "dns" && (
              <div className="space-y-1.5">
                <Label htmlFor="link-target-qname">
                  {t("linkDiag.dialog.queryName")}
                </Label>
                <Input
                  id="link-target-qname"
                  className="font-mono text-xs"
                  value={form.query_name}
                  onChange={(e) =>
                    setForm({ ...form, query_name: e.target.value })
                  }
                />
              </div>
            )}

            {showPort22Warning && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2 text-xs">
                <p className="font-medium text-amber-700 dark:text-amber-300">
                  {t("linkDiag.dialog.port22Warning")}
                </p>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.allow_ssh_port}
                    onChange={(e) =>
                      setForm({ ...form, allow_ssh_port: e.target.checked })
                    }
                  />
                  <span>{t("linkDiag.dialog.port22Confirm")}</span>
                </label>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="link-target-region">
                  {t("linkDiag.dialog.region")}
                </Label>
                <select
                  id="link-target-region"
                  value={form.region}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      region: e.target.value as LinkTargetRegion,
                    })
                  }
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="cn">{t("linkDiag.region.cn")}</option>
                  <option value="intl">{t("linkDiag.region.intl")}</option>
                  <option value="vps">{t("linkDiag.region.vps")}</option>
                  <option value="other">{t("linkDiag.region.other")}</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="link-target-interval">
                  {t("linkDiag.dialog.intervalSec")}
                </Label>
                <Input
                  id="link-target-interval"
                  type="number"
                  min={60}
                  max={86400}
                  value={form.interval_sec}
                  onChange={(e) =>
                    setForm({ ...form, interval_sec: e.target.value })
                  }
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label>{t("linkDiag.dialog.paths")}</Label>
              <div className="flex flex-wrap items-center gap-4 text-sm">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={form.direct}
                    onChange={(e) =>
                      setForm({ ...form, direct: e.target.checked })
                    }
                  />
                  <span>{t("linkDiag.path.direct")}</span>
                </label>
                <label
                  className={cn(
                    "flex items-center gap-2",
                    form.kind !== "https" && "opacity-50",
                  )}
                >
                  <input
                    type="checkbox"
                    checked={form.proxy && form.kind === "https"}
                    disabled={form.kind !== "https"}
                    onChange={(e) =>
                      setForm({ ...form, proxy: e.target.checked })
                    }
                  />
                  <span>{t("linkDiag.path.proxy")}</span>
                </label>
              </div>
              {form.kind !== "https" && (
                <p className="text-[11px] text-muted-foreground">
                  {t("linkDiag.dialog.proxyHttpsOnly")}
                </p>
              )}
            </div>

            {frpServers.length > 0 && (
              <div className="space-y-1.5">
                <Label htmlFor="link-target-frp">
                  {t("linkDiag.dialog.frpServer")}
                </Label>
                <select
                  id="link-target-frp"
                  value={form.frp_server}
                  onChange={(e) =>
                    setForm({ ...form, frp_server: e.target.value })
                  }
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="">{t("linkDiag.dialog.frpNone")}</option>
                  {frpServers.map((fs) => (
                    <option key={fs.id} value={fs.id}>
                      {fs.name} ({fs.state})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="flex items-center gap-2.5">
              <Switch
                id="link-target-enabled"
                checked={form.enabled}
                onCheckedChange={(checked) =>
                  setForm({ ...form, enabled: checked })
                }
              />
              <Label htmlFor="link-target-enabled" className="text-sm">
                {t("linkDiag.dialog.enabled")}
              </Label>
            </div>
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setTargetDialogOpen(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              onClick={() => saveTargetMutation.mutate()}
              disabled={saveTargetMutation.isPending}
            >
              {saveTargetMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>{t("common.save")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Link Settings Dialog */}
      <Dialog open={settingsOpen} onOpenChange={setSettingsOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t("linkDiag.settings.title")}</DialogTitle>
            <DialogDescription>{t("linkDiag.settings.desc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="modal-link-proxy-url">
                {t("linkDiag.settings.proxyUrl")}
              </Label>
              <Input
                id="modal-link-proxy-url"
                className="font-mono text-xs"
                placeholder="http://127.0.0.1:7890"
                value={draftProxyUrl}
                onChange={(e) => setDraftProxyUrl(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t("linkDiag.settings.proxyUrlHint")}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="modal-link-window">
                {t("linkDiag.settings.windowRounds")}
              </Label>
              <Input
                id="modal-link-window"
                type="number"
                min={3}
                max={20}
                value={draftWindowRounds}
                onChange={(e) => setDraftWindowRounds(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t("linkDiag.settings.windowRoundsHint")}
              </p>
            </div>
            <div className="flex items-center gap-2.5">
              <Switch
                id="modal-link-notify"
                checked={draftNotify}
                onCheckedChange={setDraftNotify}
              />
              <Label htmlFor="modal-link-notify" className="text-sm">
                {t("linkDiag.settings.notify")}
              </Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSettingsOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              onClick={() => saveLinkSettingsMutation.mutate()}
              disabled={saveLinkSettingsMutation.isPending}
            >
              {saveLinkSettingsMutation.isPending && (
                <Loader2 className="w-4 h-4 animate-spin" />
              )}
              <span>{t("common.save")}</span>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default LinkDiagnosticsPage;
