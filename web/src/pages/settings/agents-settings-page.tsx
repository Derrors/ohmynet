import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Eye,
  EyeOff,
  History,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  WifiOff,
} from "lucide-react";
import { toast } from "sonner";
import { api, APIError } from "@/lib/api";
import {
  agentApi,
  type AgentDTO,
  type AgentSnapshotMetadata,
  type FRPSAllowPort,
  type FRPSConfig,
  type FRPSPlanPreview,
} from "@/lib/agent-api";
import { useAuth } from "@/lib/auth";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const SECRET_NONE = "__none__";
const LOG_LEVELS = ["trace", "debug", "info", "warn", "error"] as const;

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatAllowPorts(ports?: FRPSAllowPort[]): string {
  if (!ports || ports.length === 0) return "";
  return ports
    .map((p) => {
      if (p.single && p.single > 0) return String(p.single);
      if (p.start && p.end) return `${p.start}-${p.end}`;
      return "";
    })
    .filter(Boolean)
    .join(", ");
}

function parseAllowPorts(raw: string): FRPSAllowPort[] | null {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const out: FRPSAllowPort[] = [];
  for (const part of trimmed.split(/[,\n]/)) {
    const tok = part.trim();
    if (!tok) continue;
    if (tok.includes("-")) {
      const [sStr, eStr] = tok.split("-").map((x) => x.trim());
      const start = Number(sStr);
      const end = Number(eStr);
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 1 ||
        end > 65535 ||
        start > end
      ) {
        return null;
      }
      out.push({ start, end });
    } else {
      const single = Number(tok);
      if (!Number.isInteger(single) || single < 1 || single > 65535) {
        return null;
      }
      out.push({ single });
    }
  }
  return out;
}

function shortenSPKI(spki: string): string {
  if (!spki) return "-";
  if (spki.length <= 26) return spki;
  return `${spki.slice(0, 18)}…${spki.slice(-8)}`;
}

function formatDiffValue(val: unknown): string {
  if (val === undefined || val === null) return "-";
  if (typeof val === "string") return val === "" ? "-" : val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  if (Array.isArray(val)) {
    if (val.length === 0) return "-";
    const formattedPorts = formatAllowPorts(val as FRPSAllowPort[]);
    if (formattedPorts) return formattedPorts;
    return JSON.stringify(val);
  }
  return JSON.stringify(val);
}

export function AgentsSettingsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language?.startsWith("en") ? "en-US" : "zh-CN";

  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [pairOpen, setPairOpen] = React.useState(false);
  const [rotateTarget, setRotateTarget] = React.useState<AgentDTO | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<AgentDTO | null>(null);
  const [deleteForce, setDeleteForce] = React.useState(false);
  const [deleteError, setDeleteError] = React.useState("");
  const [deleteRefs, setDeleteRefs] = React.useState<string[]>([]);
  const [activePreview, setActivePreview] =
    React.useState<FRPSPlanPreview | null>(null);

  // Pair form state
  const [pairName, setPairName] = React.useState("");
  const [pairURL, setPairURL] = React.useState("");
  const [pairSPKI, setPairSPKI] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [showPairCode, setShowPairCode] = React.useState(false);
  const [pairError, setPairError] = React.useState("");
  const [pairMismatch, setPairMismatch] = React.useState<{
    expected: string;
    actual: string;
  } | null>(null);

  // Desired frps config form state
  const [bindPort, setBindPort] = React.useState("7000");
  const [vhostHTTPPort, setVhostHTTPPort] = React.useState("0");
  const [vhostHTTPSPort, setVhostHTTPSPort] = React.useState("0");
  const [subdomainHost, setSubdomainHost] = React.useState("");
  const [tlsForce, setTlsForce] = React.useState(true);
  const [maxPoolCount, setMaxPoolCount] = React.useState("5");
  const [maxPortsPerClient, setMaxPortsPerClient] = React.useState("0");
  const [allowPortsText, setAllowPortsText] = React.useState("");
  const [logLevel, setLogLevel] = React.useState("info");
  const [authTokenSecretId, setAuthTokenSecretId] = React.useState(SECRET_NONE);
  const [cfgError, setCfgError] = React.useState("");
  const [cfgDirty, setCfgDirty] = React.useState(false);
  const hydratedAgentIdRef = React.useRef<string | null>(null);

  const agentsQuery = useQuery({
    queryKey: ["agents"],
    queryFn: () => agentApi.list(),
    refetchInterval: 30_000,
  });

  const secretsQuery = useQuery({
    queryKey: ["secrets"],
    queryFn: () => api.listSecrets(),
  });

  const agents = React.useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data],
  );
  const frpSecrets = React.useMemo(
    () => (secretsQuery.data?.items ?? []).filter((s) => s.kind === "frp"),
    [secretsQuery.data],
  );

  React.useEffect(() => {
    if (agents.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !agents.some((a) => a.id === selectedId)) {
      setSelectedId(agents[0].id);
    }
  }, [agents, selectedId]);

  const selectedAgent = React.useMemo(
    () => agents.find((a) => a.id === selectedId) ?? null,
    [agents, selectedId],
  );

  const snapshotsQuery = useQuery({
    queryKey: ["agent-snapshots", selectedId],
    queryFn: () => agentApi.listSnapshots(selectedId!),
    enabled: Boolean(selectedId),
  });

  React.useEffect(() => {
    if (!selectedAgent) {
      hydratedAgentIdRef.current = null;
      setCfgDirty(false);
      return;
    }
    const agentChanged = hydratedAgentIdRef.current !== selectedAgent.id;
    // 仅在切换 Agent 或用户尚未编辑时从服务端回填，避免 30s 轮询覆盖未保存修改
    if (!agentChanged && cfgDirty) {
      return;
    }
    hydratedAgentIdRef.current = selectedAgent.id;
    const cfg = selectedAgent.desired_frps_config?.config;
    setBindPort(String(cfg?.bind_port ?? 7000));
    setVhostHTTPPort(String(cfg?.vhost_http_port ?? 0));
    setVhostHTTPSPort(String(cfg?.vhost_https_port ?? 0));
    setSubdomainHost(cfg?.sub_domain_host ?? "");
    setTlsForce(cfg?.tls_force ?? true);
    setMaxPoolCount(String(cfg?.max_pool_count ?? 5));
    setMaxPortsPerClient(String(cfg?.max_ports_per_client ?? 0));
    setAllowPortsText(formatAllowPorts(cfg?.allow_ports));
    setLogLevel(cfg?.log_level || "info");
    setAuthTokenSecretId(
      selectedAgent.desired_frps_config?.auth_token_secret_id || SECRET_NONE,
    );
    setCfgError("");
    if (agentChanged) {
      setCfgDirty(false);
    }
  }, [selectedAgent, cfgDirty]);

  const invalidateAgents = () => {
    void queryClient.invalidateQueries({ queryKey: ["agents"] });
    if (selectedId) {
      void queryClient.invalidateQueries({
        queryKey: ["agent-snapshots", selectedId],
      });
    }
    void queryClient.invalidateQueries({ queryKey: ["tunnel", "servers"] });
  };

  const pairMutation = useMutation({
    mutationFn: () =>
      agentApi.pair({
        name: pairName.trim(),
        url: pairURL.trim(),
        spki_sha256: pairSPKI.trim(),
        pair_code: pairCode.trim(),
      }),
    onSuccess: (created) => {
      toast.success(t("agents.pairSuccess", { name: created.name }));
      setPairOpen(false);
      setPairName("");
      setPairURL("");
      setPairSPKI("");
      setPairCode("");
      setPairError("");
      setPairMismatch(null);
      setSelectedId(created.id);
      invalidateAgents();
    },
    onError: (err) => {
      if (
        err instanceof APIError &&
        err.data?.code === "fingerprint_mismatch" &&
        typeof err.data?.expected_spki === "string" &&
        typeof err.data?.actual_spki === "string"
      ) {
        setPairMismatch({
          expected: err.data.expected_spki,
          actual: err.data.actual_spki,
        });
        setPairError(t("agents.spkiMismatchTitle"));
        return;
      }
      setPairMismatch(null);
      setPairError(err instanceof APIError ? err.message : String(err));
    },
  });

  const pollMutation = useMutation({
    mutationFn: (id: string) => agentApi.poll(id),
    onSuccess: () => {
      toast.success(t("agents.pollSuccess"));
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const ackCAMutation = useMutation({
    mutationFn: (id: string) =>
      agentApi.update(id, { ack_frps_ca_changed: true }),
    onSuccess: () => {
      toast.success(t("agents.caChangedAcked"));
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const rotateMutation = useMutation({
    mutationFn: (id: string) => agentApi.rotateToken(id),
    onSuccess: () => {
      toast.success(t("agents.rotateSuccess"));
      setRotateTarget(null);
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const deleteMutation = useMutation({
    mutationFn: ({ id, force }: { id: string; force: boolean }) =>
      agentApi.remove(id, force),
    onSuccess: () => {
      toast.success(t("agents.unpairSuccess"));
      setDeleteTarget(null);
      setDeleteForce(false);
      setDeleteError("");
      setDeleteRefs([]);
      invalidateAgents();
    },
    onError: (err) => {
      if (err instanceof APIError) {
        setDeleteError(err.message);
        const refs = Array.isArray(err.data?.references)
          ? (err.data?.references as string[])
          : [];
        setDeleteRefs(refs);
      } else {
        setDeleteError(String(err));
      }
    },
  });

  const saveFRPSMutation = useMutation({
    mutationFn: ({
      id,
      config,
      secretId,
    }: {
      id: string;
      config: FRPSConfig;
      secretId: string;
    }) =>
      agentApi.saveFRPSConfig(id, {
        config,
        auth_token_secret_id: secretId,
      }),
    onSuccess: () => {
      setCfgDirty(false);
      toast.success(t("agents.frpsSaved"));
      invalidateAgents();
    },
    onError: (err) => {
      setCfgError(err instanceof APIError ? err.message : String(err));
    },
  });

  const previewMutation = useMutation({
    mutationFn: (id: string) => agentApi.previewFRPS(id),
    onSuccess: (preview) => {
      setActivePreview(preview);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const previewRevertMutation = useMutation({
    mutationFn: ({ id, snapId }: { id: string; snapId: string }) =>
      agentApi.previewRevert(id, snapId),
    onSuccess: (preview) => {
      setActivePreview(preview);
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
    },
  });

  const applyMutation = useMutation({
    mutationFn: ({ id, planId }: { id: string; planId: string }) =>
      agentApi.applyFRPS(id, planId),
    onSuccess: () => {
      setCfgDirty(false);
      toast.success(
        activePreview?.mode === "revert"
          ? t("agents.revertApplied")
          : t("agents.applySuccess"),
      );
      setActivePreview(null);
      invalidateAgents();
    },
    onError: (err) => {
      toast.error(err instanceof APIError ? err.message : String(err));
      invalidateAgents();
    },
  });

  const buildCurrentFRPSConfig = (): FRPSConfig | null => {
    setCfgError("");
    const bp = Number(bindPort);
    const hp = Number(vhostHTTPPort || 0);
    const hsp = Number(vhostHTTPSPort || 0);
    const pool = Number(maxPoolCount || 5);
    const maxP = Number(maxPortsPerClient || 0);
    if (!Number.isInteger(bp) || bp < 1 || bp > 65535) {
      setCfgError(t("agents.invalidBindPort"));
      return null;
    }
    if (
      !Number.isInteger(hp) ||
      hp < 0 ||
      hp > 65535 ||
      !Number.isInteger(hsp) ||
      hsp < 0 ||
      hsp > 65535
    ) {
      setCfgError(t("agents.invalidVhostPort"));
      return null;
    }
    const parsedAllow = parseAllowPorts(allowPortsText);
    if (parsedAllow === null) {
      setCfgError(t("agents.invalidAllowPorts"));
      return null;
    }
    if (authTokenSecretId === SECRET_NONE) {
      setCfgError(t("agents.authTokenRequired"));
      return null;
    }
    return {
      bind_port: bp,
      vhost_http_port: hp,
      vhost_https_port: hsp,
      sub_domain_host: subdomainHost.trim(),
      tls_force: tlsForce,
      max_pool_count: pool > 0 ? pool : 5,
      allow_ports: parsedAllow,
      max_ports_per_client: maxP >= 0 ? maxP : 0,
      log_level: logLevel,
    };
  };

  const handleSaveConfig = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAgent) return;
    const cfg = buildCurrentFRPSConfig();
    if (!cfg) return;
    saveFRPSMutation.mutate({
      id: selectedAgent.id,
      config: cfg,
      secretId: authTokenSecretId,
    });
  };

  const handleSaveAndPreview = async () => {
    if (!selectedAgent) return;
    const cfg = buildCurrentFRPSConfig();
    if (!cfg) return;
    try {
      await saveFRPSMutation.mutateAsync({
        id: selectedAgent.id,
        config: cfg,
        secretId: authTokenSecretId,
      });
      previewMutation.mutate(selectedAgent.id);
    } catch {
      // error already displayed in cfgError
    }
  };

  const renderStatusBadge = (ag: AgentDTO) => {
    switch (ag.status) {
      case "online":
        return (
          <Badge
            variant="outline"
            className="gap-1 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
          >
            <CheckCircle2 className="w-3 h-3" />
            {t("agents.status.online")}
          </Badge>
        );
      case "offline":
        return (
          <Badge
            variant="outline"
            className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30"
          >
            <WifiOff className="w-3 h-3" />
            {t("agents.status.offline")}
          </Badge>
        );
      case "fingerprint_mismatch":
        return (
          <Badge variant="destructive" className="gap-1">
            <ShieldAlert className="w-3 h-3" />
            {t("agents.status.fingerprint_mismatch")}
          </Badge>
        );
      case "auth_failed":
        return (
          <Badge variant="destructive" className="gap-1">
            <KeyRound className="w-3 h-3" />
            {t("agents.status.auth_failed")}
          </Badge>
        );
      default:
        return (
          <Badge variant="secondary">{t("agents.status.unknown")}</Badge>
        );
    }
  };

  const snapshots: AgentSnapshotMetadata[] = snapshotsQuery.data?.items ?? [];
  const hasAppliedFRPS = Boolean(
    selectedAgent?.desired_frps_config?.applied_config &&
      selectedAgent?.desired_frps_config?.applied_auth_token_secret_id,
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Cloud className="w-5 h-5 text-primary" />
            {t("agents.title")}
          </h2>
          <p className="text-sm text-muted-foreground mt-0.5">
            {t("agents.description")}
          </p>
        </div>
        {isAdmin && (
          <Button
            type="button"
            size="sm"
            onClick={() => {
              setPairError("");
              setPairMismatch(null);
              setPairOpen(true);
            }}
            className="gap-1.5 self-start sm:self-auto"
          >
            <Plus className="w-4 h-4" />
            {t("agents.pairButton")}
          </Button>
        )}
      </div>

      {/* Agent Cards List */}
      {agentsQuery.isLoading ? (
        <div className="py-12 flex justify-center">
          <Loader2 className="w-5 h-5 animate-spin text-primary" />
        </div>
      ) : agents.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center space-y-2">
            <p className="text-sm text-muted-foreground">
              {t("agents.empty")}
            </p>
            <p className="text-xs text-muted-foreground">
              {t("agents.emptyHint")}
            </p>
            {isAdmin && (
              <div className="pt-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    setPairError("");
                    setPairOpen(true);
                  }}
                >
                  <Plus className="w-4 h-4 mr-1" />
                  {t("agents.pairButton")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {agents.map((ag) => {
            const active = ag.id === selectedId;
            return (
              <Card
                key={ag.id}
                className={`cursor-pointer transition-all ${
                  active
                    ? "ring-2 ring-primary/60 border-primary/40"
                    : "hover:border-border"
                }`}
                onClick={() => setSelectedId(ag.id)}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle className="text-base truncate">
                          {ag.name}
                        </CardTitle>
                        {renderStatusBadge(ag)}
                        {ag.allow_private_probe_targets && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                          >
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("agents.privateProbeWarningBadge")}
                          </Badge>
                        )}
                        {ag.in_container && !ag.self_addr_configured && (
                          <Badge
                            variant="outline"
                            className="gap-1 text-[10px] bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                          >
                            <AlertTriangle className="w-2.5 h-2.5" />
                            {t("agents.missingSelfAddrBadge")}
                          </Badge>
                        )}
                      </div>
                      <CardDescription className="font-mono text-xs truncate">
                        {ag.url}
                      </CardDescription>
                    </div>
                    {isAdmin && (
                      <div
                        className="flex items-center gap-1 shrink-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => pollMutation.mutate(ag.id)}
                          disabled={pollMutation.isPending}
                          title={t("agents.pollNow")}
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setRotateTarget(ag)}
                          title={t("agents.rotateToken")}
                        >
                          <KeyRound className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setDeleteTarget(ag);
                            setDeleteForce(ag.status !== "online");
                            setDeleteError("");
                            setDeleteRefs([]);
                          }}
                          title={t("agents.unpair")}
                        >
                          <Trash2 className="w-3.5 h-3.5 text-destructive" />
                        </Button>
                      </div>
                    )}
                  </div>
                </CardHeader>
                <CardContent className="space-y-2 text-xs">
                  {ag.in_container && !ag.self_addr_configured && (
                    <div
                      role="alert"
                      className="flex items-start gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-900 dark:text-amber-200"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>{t("agents.missingSelfAddrNotice")}</span>
                    </div>
                  )}

                  {ag.frps_ca_changed_at && (
                    <div
                      role="alert"
                      className="flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-900 dark:text-amber-200"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        <span>{t("agents.caChangedNotice")}</span>
                      </div>
                      {isAdmin && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-6 px-2 text-[11px]"
                          onClick={() => ackCAMutation.mutate(ag.id)}
                          disabled={ackCAMutation.isPending}
                        >
                          {t("agents.acknowledge")}
                        </Button>
                      )}
                    </div>
                  )}

                  {ag.last_error && (
                    <div className="rounded-md bg-destructive/10 px-2.5 py-1.5 text-destructive font-mono break-all">
                      {ag.last_error}
                    </div>
                  )}

                  <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-muted-foreground">
                    <div>
                      <span>{t("agents.fingerprint")}: </span>
                      <span className="font-mono text-foreground">
                        {shortenSPKI(ag.spki_sha256)}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.version")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.version || "-"}
                        {ag.frp_version ? ` (frp ${ag.frp_version})` : ""}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.lastSeen")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.last_seen
                          ? formatTimestamp(ag.last_seen, locale)
                          : "-"}
                      </span>
                    </div>
                    <div>
                      <span>{t("agents.frpsStatusShort")}: </span>
                      <span className="font-mono text-foreground">
                        {ag.last_frps_status?.running
                          ? `${t("agents.running")} :${ag.last_frps_status.bind_port}`
                          : t("agents.notRunning")}
                      </span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Selected Agent Detail Panel */}
      {selectedAgent && (
        <div className="space-y-4">
          {/* 1. frps Desired Config & Reconciler */}
          <Card>
            <CardHeader>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-primary" />
                    {t("agents.frpsConfigTitle", { name: selectedAgent.name })}
                  </CardTitle>
                  <CardDescription>
                    {t("agents.frpsConfigDesc")}
                  </CardDescription>
                </div>
                {selectedAgent.desired_frps_config?.applied_version && (
                  <Badge variant="outline" className="font-mono text-xs self-start">
                    v{selectedAgent.desired_frps_config.applied_version}
                    {selectedAgent.desired_frps_config.last_applied_at
                      ? ` · ${formatTimestamp(selectedAgent.desired_frps_config.last_applied_at, locale)}`
                      : ""}
                  </Badge>
                )}
              </div>
            </CardHeader>
            <CardContent>
              {!hasAppliedFRPS && (
                <div className="mb-4 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-900 dark:text-sky-200">
                  {t("agents.notAppliedYetHint")}
                </div>
              )}

              <form onSubmit={handleSaveConfig} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-bind-port">
                      {t("agents.fields.bindPort")}
                    </Label>
                    <Input
                      id="agent-frps-bind-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={bindPort}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setBindPort(e.target.value);
                      }}
                      disabled={!isAdmin}
                      className="font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-http-port">
                      {t("agents.fields.vhostHTTPPort")}
                    </Label>
                    <Input
                      id="agent-frps-http-port"
                      type="number"
                      min={0}
                      max={65535}
                      value={vhostHTTPPort}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setVhostHTTPPort(e.target.value);
                      }}
                      disabled={!isAdmin}
                      className="font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-https-port">
                      {t("agents.fields.vhostHTTPSPort")}
                    </Label>
                    <Input
                      id="agent-frps-https-port"
                      type="number"
                      min={0}
                      max={65535}
                      value={vhostHTTPSPort}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setVhostHTTPSPort(e.target.value);
                      }}
                      disabled={!isAdmin}
                      className="font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-subdomain">
                      {t("agents.fields.subdomainHost")}
                    </Label>
                    <Input
                      id="agent-frps-subdomain"
                      value={subdomainHost}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setSubdomainHost(e.target.value);
                      }}
                      placeholder="frp.example.com"
                      disabled={!isAdmin}
                      className="font-mono text-sm"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("agents.fields.authToken")}</Label>
                    <Select
                      value={authTokenSecretId}
                      onValueChange={(v) => {
                        setCfgDirty(true);
                        setAuthTokenSecretId(v);
                      }}
                      disabled={!isAdmin}
                    >
                      <SelectTrigger aria-label={t("agents.fields.authToken")}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={SECRET_NONE}>
                          {t("agents.selectFrpSecret")}
                        </SelectItem>
                        {frpSecrets.map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("agents.fields.logLevel")}</Label>
                    <Select
                      value={logLevel}
                      onValueChange={(v) => {
                        setCfgDirty(true);
                        setLogLevel(v);
                      }}
                      disabled={!isAdmin}
                    >
                      <SelectTrigger aria-label={t("agents.fields.logLevel")}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {LOG_LEVELS.map((lvl) => (
                          <SelectItem key={lvl} value={lvl}>
                            {lvl}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-allow-ports">
                      {t("agents.fields.allowPorts")}
                    </Label>
                    <Input
                      id="agent-frps-allow-ports"
                      value={allowPortsText}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setAllowPortsText(e.target.value);
                      }}
                      placeholder="10000-20000, 8080"
                      disabled={!isAdmin}
                      className="font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-pool">
                      {t("agents.fields.maxPoolCount")}
                    </Label>
                    <Input
                      id="agent-frps-pool"
                      type="number"
                      min={1}
                      max={200}
                      value={maxPoolCount}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setMaxPoolCount(e.target.value);
                      }}
                      disabled={!isAdmin}
                      className="font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="agent-frps-max-ports">
                      {t("agents.fields.maxPortsPerClient")}
                    </Label>
                    <Input
                      id="agent-frps-max-ports"
                      type="number"
                      min={0}
                      max={1000}
                      value={maxPortsPerClient}
                      onChange={(e) => {
                        setCfgDirty(true);
                        setMaxPortsPerClient(e.target.value);
                      }}
                      disabled={!isAdmin}
                      className="font-mono"
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2.5">
                  <div className="space-y-0.5 pr-3">
                    <Label
                      htmlFor="agent-frps-tls-force"
                      className="text-sm font-medium cursor-pointer"
                    >
                      {t("agents.fields.tlsForce")}
                    </Label>
                    <p className="text-xs text-muted-foreground">
                      {t("agents.fields.tlsForceHint")}
                    </p>
                  </div>
                  <Switch
                    id="agent-frps-tls-force"
                    checked={tlsForce}
                    onCheckedChange={(checked) => {
                      setCfgDirty(true);
                      setTlsForce(checked);
                    }}
                    disabled={!isAdmin}
                  />
                </div>

                {cfgError && (
                  <p className="text-xs text-destructive" role="alert">
                    {cfgError}
                  </p>
                )}

                {isAdmin && (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="submit"
                      variant="outline"
                      size="sm"
                      disabled={saveFRPSMutation.isPending}
                      className="gap-1.5"
                    >
                      {saveFRPSMutation.isPending ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Save className="w-3.5 h-3.5" />
                      )}
                      {t("agents.saveConfig")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => void handleSaveAndPreview()}
                      disabled={
                        saveFRPSMutation.isPending || previewMutation.isPending
                      }
                      className="gap-1.5"
                    >
                      {previewMutation.isPending ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <ShieldCheck className="w-3.5 h-3.5" />
                      )}
                      {t("agents.previewAndApply")}
                    </Button>
                  </div>
                )}
              </form>
            </CardContent>
          </Card>

          {/* 2. Live frps Status & Stats */}
          <Card>
            <CardHeader>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Activity className="w-4 h-4 text-primary" />
                    {t("agents.liveStatusTitle")}
                  </CardTitle>
                  <CardDescription>
                    {t("agents.metricsScopeNote")}
                  </CardDescription>
                </div>
                {selectedAgent.last_frps_status && (
                  <Badge
                    variant={
                      selectedAgent.last_frps_status.running
                        ? "default"
                        : "secondary"
                    }
                  >
                    {selectedAgent.last_frps_status.running
                      ? t("agents.running")
                      : t("agents.notRunning")}
                  </Badge>
                )}
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {!selectedAgent.last_frps_status ? (
                <p className="text-xs text-muted-foreground">
                  {t("agents.noStatusYet")}
                </p>
              ) : (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                    <div className="rounded-lg border border-border/60 p-3">
                      <div className="text-muted-foreground">
                        {t("agents.stats.clients")}
                      </div>
                      <div className="text-lg font-bold font-mono mt-0.5">
                        {selectedAgent.last_frps_status.client_counts}
                      </div>
                    </div>
                    <div className="rounded-lg border border-border/60 p-3">
                      <div className="text-muted-foreground">
                        {t("agents.stats.connections")}
                      </div>
                      <div className="text-lg font-bold font-mono mt-0.5">
                        {selectedAgent.last_frps_status.cur_conns}
                      </div>
                    </div>
                    <div className="rounded-lg border border-border/60 p-3">
                      <div className="text-muted-foreground">
                        {t("agents.stats.trafficIn")}
                      </div>
                      <div className="text-lg font-bold font-mono mt-0.5">
                        {formatBytes(
                          selectedAgent.last_frps_status.today_traffic_in,
                        )}
                      </div>
                    </div>
                    <div className="rounded-lg border border-border/60 p-3">
                      <div className="text-muted-foreground">
                        {t("agents.stats.trafficOut")}
                      </div>
                      <div className="text-lg font-bold font-mono mt-0.5">
                        {formatBytes(
                          selectedAgent.last_frps_status.today_traffic_out,
                        )}
                      </div>
                    </div>
                  </div>

                  {selectedAgent.last_frps_status.proxies &&
                  selectedAgent.last_frps_status.proxies.length > 0 ? (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("agents.proxyTable.name")}</TableHead>
                          <TableHead>{t("agents.proxyTable.type")}</TableHead>
                          <TableHead>{t("agents.proxyTable.status")}</TableHead>
                          <TableHead>{t("agents.proxyTable.port")}</TableHead>
                          <TableHead>{t("agents.proxyTable.conns")}</TableHead>
                          <TableHead className="text-right">
                            {t("agents.proxyTable.traffic")}
                          </TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {selectedAgent.last_frps_status.proxies.map((p) => (
                          <TableRow key={`${p.type}:${p.name}`}>
                            <TableCell className="font-mono text-xs font-medium">
                              {p.name}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="font-mono text-[11px]">
                                {p.type}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  p.status === "online"
                                    ? "default"
                                    : "secondary"
                                }
                              >
                                {p.status}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {p.remote_port || "-"}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {p.cur_conns}
                            </TableCell>
                            <TableCell className="font-mono text-xs text-right">
                              ↓{formatBytes(p.today_traffic_in)} / ↑
                              {formatBytes(p.today_traffic_out)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {t("agents.noProxiesRegistered")}
                    </p>
                  )}
                </>
              )}
            </CardContent>
          </Card>

          {/* 3. Encrypted Snapshots & Revert */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <History className="w-4 h-4 text-primary" />
                {t("agents.snapshotsTitle")}
              </CardTitle>
              <CardDescription>{t("agents.snapshotsDesc")}</CardDescription>
            </CardHeader>
            <CardContent>
              {snapshots.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  {t("agents.noSnapshots")}
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("agents.snapshotNote")}</TableHead>
                      <TableHead>{t("agents.snapshotTime")}</TableHead>
                      {isAdmin && (
                        <TableHead className="text-right">
                          {t("agents.actions")}
                        </TableHead>
                      )}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {snapshots.map((sn) => (
                      <TableRow key={sn.id}>
                        <TableCell className="font-mono text-xs">
                          {sn.note || sn.id}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {formatTimestamp(sn.applied_at || sn.created, locale)}
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() =>
                                previewRevertMutation.mutate({
                                  id: selectedAgent.id,
                                  snapId: sn.id,
                                })
                              }
                              disabled={previewRevertMutation.isPending}
                              className="gap-1 text-xs"
                            >
                              <RotateCcw className="w-3.5 h-3.5" />
                              {t("agents.previewRevert")}
                            </Button>
                          </TableCell>
                        )}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* Pair Wizard Dialog */}
      <Dialog open={pairOpen} onOpenChange={setPairOpen}>
        <DialogContent className="sm:max-w-lg">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPairError("");
              pairMutation.mutate();
            }}
            className="space-y-4"
          >
            <DialogHeader>
              <DialogTitle>{t("agents.pairDialogTitle")}</DialogTitle>
              <DialogDescription>
                {t("agents.pairDialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="pair-name">{t("agents.pairFields.name")}</Label>
                <Input
                  id="pair-name"
                  value={pairName}
                  onChange={(e) => setPairName(e.target.value)}
                  placeholder="vps-edge-1"
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pair-url">{t("agents.pairFields.url")}</Label>
                <Input
                  id="pair-url"
                  value={pairURL}
                  onChange={(e) => setPairURL(e.target.value)}
                  placeholder="https://vps.example.com:9443"
                  className="font-mono text-sm"
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pair-spki">
                  {t("agents.pairFields.spki")}
                </Label>
                <Input
                  id="pair-spki"
                  value={pairSPKI}
                  onChange={(e) => setPairSPKI(e.target.value)}
                  placeholder="sha256:..."
                  className="font-mono text-xs"
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pair-code">
                  {t("agents.pairFields.pairCode")}
                </Label>
                <div className="relative">
                  <Input
                    id="pair-code"
                    type={showPairCode ? "text" : "password"}
                    value={pairCode}
                    onChange={(e) => setPairCode(e.target.value)}
                    placeholder={t("agents.pairFields.pairCodePlaceholder")}
                    className="font-mono text-xs pr-9"
                    autoComplete="off"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPairCode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    aria-label={t("agents.togglePairCode")}
                  >
                    {showPairCode ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>
            </div>

            {pairError && (
              <div
                className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive space-y-1.5"
                role="alert"
              >
                <p className="font-medium">{pairError}</p>
                {pairMismatch && (
                  <div className="space-y-1 font-mono text-[11px] break-all">
                    <div>
                      <span className="font-sans text-muted-foreground">
                        {t("agents.spkiExpectedLabel")}:{" "}
                      </span>
                      {pairMismatch.expected}
                    </div>
                    <div>
                      <span className="font-sans text-muted-foreground">
                        {t("agents.spkiActualLabel")}:{" "}
                      </span>
                      {pairMismatch.actual}
                    </div>
                  </div>
                )}
              </div>
            )}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setPairOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={pairMutation.isPending}>
                {pairMutation.isPending && (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                )}
                {t("agents.confirmPair")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Preview Diff & Apply / Revert Dialog */}
      <Dialog
        open={Boolean(activePreview)}
        onOpenChange={(open) => {
          if (!open) setActivePreview(null);
        }}
      >
        <DialogContent className="sm:max-w-xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {activePreview?.mode === "revert"
                ? t("agents.revertPreviewTitle")
                : t("agents.applyPreviewTitle")}
            </DialogTitle>
            <DialogDescription>
              {t("agents.previewDesc", {
                name: activePreview?.agent_name ?? "",
                version: activePreview?.current_version ?? "0",
              })}
            </DialogDescription>
          </DialogHeader>

          {activePreview && (
            <div className="space-y-3">
              {activePreview.warnings && activePreview.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 space-y-1">
                  {activePreview.warnings.map((w) => (
                    <div key={w} className="flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span>
                        {w === "frps_tls_force_disabled"
                          ? t("agents.warnings.tlsForceDisabled")
                          : w}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {activePreview.noop ? (
                <p className="text-sm text-muted-foreground py-4 text-center">
                  {t("agents.previewNoop")}
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("agents.diffTable.field")}</TableHead>
                      <TableHead>{t("agents.diffTable.action")}</TableHead>
                      <TableHead>{t("agents.diffTable.before")}</TableHead>
                      <TableHead>{t("agents.diffTable.after")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {activePreview.diffs.map((d) => (
                      <TableRow key={d.field}>
                        <TableCell className="font-mono text-xs font-medium">
                          {d.field}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[11px]">
                            {d.action}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {formatDiffValue(d.before)}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-foreground">
                          {formatDiffValue(d.after)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setActivePreview(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              disabled={
                !activePreview ||
                activePreview.noop ||
                applyMutation.isPending
              }
              onClick={() => {
                if (!activePreview) return;
                applyMutation.mutate({
                  id: activePreview.agent_id,
                  planId: activePreview.plan_id,
                });
              }}
            >
              {applyMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("agents.confirmApply")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Rotate Token Confirmation */}
      <AlertDialog
        open={Boolean(rotateTarget)}
        onOpenChange={(open) => {
          if (!open) setRotateTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("agents.rotateDialogTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("agents.rotateDialogDesc", {
                name: rotateTarget?.name ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                if (rotateTarget) {
                  rotateMutation.mutate(rotateTarget.id);
                }
              }}
              disabled={rotateMutation.isPending}
            >
              {rotateMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("agents.rotateToken")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Unpair / Delete Confirmation Dialog */}
      <Dialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) {
            setDeleteTarget(null);
            setDeleteError("");
            setDeleteRefs([]);
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("agents.unpairDialogTitle")}</DialogTitle>
            <DialogDescription>
              {t("agents.unpairDialogDesc", {
                name: deleteTarget?.name ?? "",
              })}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-border/60 p-3">
              <div className="pr-3">
                <Label
                  htmlFor="agent-force-delete"
                  className="text-xs font-medium cursor-pointer"
                >
                  {t("agents.forceUnpairLabel")}
                </Label>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  {t("agents.forceUnpairHint")}
                </p>
              </div>
              <Switch
                id="agent-force-delete"
                checked={deleteForce}
                onCheckedChange={setDeleteForce}
              />
            </div>

            {deleteError && (
              <div
                role="alert"
                className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-destructive space-y-1"
              >
                <p>{deleteError}</p>
                {deleteRefs.length > 0 && (
                  <ul className="list-disc pl-4 font-mono">
                    {deleteRefs.map((ref) => (
                      <li key={ref}>{ref}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setDeleteTarget(null)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() => {
                if (!deleteTarget) return;
                setDeleteError("");
                setDeleteRefs([]);
                deleteMutation.mutate({
                  id: deleteTarget.id,
                  force: deleteForce,
                });
              }}
            >
              {deleteMutation.isPending && (
                <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
              )}
              {t("agents.unpair")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default AgentsSettingsPage;
