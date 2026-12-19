import * as React from "react";
import { Link, useInRouterContext } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  Loader2,
  Radar,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { formatApiError } from "@/lib/format-api-error";
import {
  inboundApi,
  type CandidatePortResult,
  type CandidatePortsReport,
  type InboundReport,
} from "@/lib/api/agent-api";
import { agentsQueryOptions } from "@/lib/queries/agent-queries";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

const DEFAULT_PORTS_TEXT = "443, 8443, 2053, 2083, 2087, 2096, 9443";

function probeStatusBadgeClass(status: string): string {
  switch (status) {
    case "open":
      return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30";
    case "skipped_in_use":
    case "skipped":
      return "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/30";
    case "blocked":
    case "refused":
    case "timeout":
      return "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/30";
  }
}

interface InboundReachabilitySectionProps {
  inbound?: InboundReport;
  isAdmin: boolean;
  locale: string;
}

export function InboundReachabilitySection({
  inbound,
  isAdmin,
  locale,
}: InboundReachabilitySectionProps) {
  const { t } = useTranslation();
  const inRouter = useInRouterContext();
  const queryClient = useQueryClient();

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [selectedAgentId, setSelectedAgentId] = React.useState("");
  const [selectedTargetIP, setSelectedTargetIP] = React.useState("");
  const [portsText, setPortsText] = React.useState(DEFAULT_PORTS_TEXT);
  const [formError, setFormError] = React.useState("");
  const [latestCandidateReport, setLatestCandidateReport] =
    React.useState<CandidatePortsReport | null>(null);

  const agentsQuery = useQuery(
    agentsQueryOptions({ enabled: dialogOpen && isAdmin }),
  );

  const targetsQuery = useQuery({
    queryKey: ["netdiag-inbound-local-targets"],
    queryFn: () => inboundApi.localTargets(),
    enabled: dialogOpen && isAdmin,
  });

  const availableAgents = React.useMemo(
    () => (agentsQuery.data?.items ?? []).filter((a) => a.enabled),
    [agentsQuery.data],
  );
  const localTargets = React.useMemo(
    () => targetsQuery.data?.targets ?? [],
    [targetsQuery.data],
  );

  React.useEffect(() => {
    if (!dialogOpen) return;
    if (!selectedAgentId && availableAgents.length > 0) {
      const online = availableAgents.find((a) => a.status === "online");
      setSelectedAgentId((online ?? availableAgents[0]).id);
    }
  }, [dialogOpen, availableAgents, selectedAgentId]);

  React.useEffect(() => {
    if (!dialogOpen) return;
    if (!selectedTargetIP && localTargets.length > 0) {
      const def =
        localTargets.find((o) => o.is_default) ??
        localTargets.find((o) => !o.is_private) ??
        localTargets[0];
      if (def) setSelectedTargetIP(def.ip);
    }
  }, [dialogOpen, localTargets, selectedTargetIP]);

  const activeAgentObj = React.useMemo(
    () => availableAgents.find((a) => a.id === selectedAgentId) ?? null,
    [availableAgents, selectedAgentId],
  );

  const candidateMutation = useMutation({
    mutationFn: (ports: number[]) =>
      inboundApi.runCandidatePorts({
        agent_id: selectedAgentId || undefined,
        target_ip: selectedTargetIP || undefined,
        ports,
      }),
    onSuccess: (report) => {
      setLatestCandidateReport(report);
      toast.success(
        t("diagnostics.inbound.candidateSuccess", {
          openCount: report.open_ports?.length ?? 0,
        }),
      );
      setDialogOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["netdiag"] });
    },
    onError: (err) => {
      setFormError(formatApiError(t, err));
    },
  });

  const handleRunCandidate = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    const parsedPorts: number[] = [];
    for (const part of portsText.split(/[,\s]+/)) {
      const tok = part.trim();
      if (!tok) continue;
      const n = Number(tok);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setFormError(t("diagnostics.inbound.invalidPorts"));
        return;
      }
      if (!parsedPorts.includes(n)) parsedPorts.push(n);
    }
    if (parsedPorts.length === 0 || parsedPorts.length > 16) {
      setFormError(t("diagnostics.inbound.portsCountRange"));
      return;
    }
    candidateMutation.mutate(parsedPorts);
  };

  const candidateReport = latestCandidateReport ?? inbound?.candidate_ports;
  const noAgent = !inbound || inbound.status === "no_agent";

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base flex items-center gap-2">
              <Radar className="w-4 h-4 text-primary" />
              {t("diagnostics.inbound.title")}
            </CardTitle>
            <CardDescription>
              {t("diagnostics.inbound.description")}
            </CardDescription>
          </div>
          {!noAgent && isAdmin && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setFormError("");
                setDialogOpen(true);
              }}
              className="gap-1.5 self-start sm:self-auto"
            >
              <ShieldCheck className="w-4 h-4" />
              {t("diagnostics.inbound.runCandidateBtn")}
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {noAgent ? (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/40 px-4 py-3 text-xs text-muted-foreground">
            <div className="flex items-center gap-2">
              <Cloud className="w-4 h-4 shrink-0" />
              <span>{t("diagnostics.inbound.noAgentMessage")}</span>
            </div>
            {inRouter ? (
              <Link
                to="/settings/agents"
                className="inline-flex items-center gap-1 font-medium text-primary hover:underline shrink-0"
              >
                {t("diagnostics.inbound.goToAgents")}
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            ) : (
              <a
                href="/settings/agents"
                className="inline-flex items-center gap-1 font-medium text-primary hover:underline shrink-0"
              >
                {t("diagnostics.inbound.goToAgents")}
                <ArrowRight className="w-3.5 h-3.5" />
              </a>
            )}
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="outline" className="gap-1 font-mono">
                <Cloud className="w-3 h-3" />
                {inbound.agent_name || inbound.agent_id}
              </Badge>
              {inbound.allow_private_probe_targets && (
                <Badge
                  variant="outline"
                  className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40"
                >
                  <AlertTriangle className="w-3 h-3" />
                  {t("diagnostics.inbound.testOnlyPrivateLabel")}
                </Badge>
              )}
            </div>

            {/* Ingress Direct TLS Checks */}
            {inbound.ingress_checks && inbound.ingress_checks.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
                  {t("diagnostics.inbound.ingressChecksTitle")}
                </h4>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("diagnostics.inbound.listen")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.sni")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.status")}</TableHead>
                      <TableHead>
                        {t("diagnostics.inbound.certMatch")}
                      </TableHead>
                      <TableHead className="text-right">
                        {t("diagnostics.inbound.latency")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {inbound.ingress_checks.map((c) => (
                      <TableRow key={`${c.listen_addr}:${c.sni}`}>
                        <TableCell className="font-mono text-xs">
                          {c.listen_addr}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {c.sni || "-"}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={probeStatusBadgeClass(c.status)}
                          >
                            {c.status}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          {c.cert_matched ? (
                            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              {t("diagnostics.inbound.certMatched")}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                              <XCircle className="w-3.5 h-3.5" />
                              {t("diagnostics.inbound.certMismatched")}
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-right">
                          {c.duration_ms} ms
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}

            {/* frps_port Checks */}
            {inbound.frps_port_checks && inbound.frps_port_checks.length > 0 && (
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
                  {t("diagnostics.inbound.frpsChecksTitle")}
                </h4>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("diagnostics.inbound.server")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.proxy")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.port")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.status")}</TableHead>
                      <TableHead className="text-right">
                        {t("diagnostics.inbound.latency")}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {inbound.frps_port_checks.map((f) => (
                      <TableRow key={f.proxy_id}>
                        <TableCell className="text-xs font-medium">
                          {f.server_name}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {f.proxy_name}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {f.port}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={probeStatusBadgeClass(f.status)}
                          >
                            {f.status}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-right">
                          {f.duration_ms} ms
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}

            {/* Candidate Ports Last Report */}
            {candidateReport && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
                    {t("diagnostics.inbound.candidateResultsTitle")}
                  </h4>
                  <span className="font-mono text-xs text-muted-foreground">
                    {candidateReport.target_ip} ·{" "}
                    {formatTimestamp(candidateReport.checked_at, locale)}
                  </span>
                </div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("diagnostics.inbound.port")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.status")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.nonce")}</TableHead>
                      <TableHead>{t("diagnostics.inbound.detail")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {candidateReport.results.map((r: CandidatePortResult) => (
                      <TableRow key={r.port}>
                        <TableCell className="font-mono text-xs font-medium">
                          {r.port}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={probeStatusBadgeClass(r.status)}
                          >
                            {t(
                              `diagnostics.inbound.candidateStatus.${r.status}`,
                              { defaultValue: r.status },
                            )}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          {r.nonce_matched ? "OK" : "-"}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {r.reason || `${r.duration_ms} ms`}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </>
        )}
      </CardContent>

      {/* Manual Candidate Port Check Confirmation Dialog */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleRunCandidate} className="space-y-4">
            <DialogHeader>
              <DialogTitle>
                {t("diagnostics.inbound.candidateDialogTitle")}
              </DialogTitle>
              <DialogDescription>
                {t("diagnostics.inbound.candidateDialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{t("diagnostics.inbound.candidateSafetyNote")}</span>
            </div>

            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label>{t("diagnostics.inbound.selectAgent")}</Label>
                <Select
                  value={selectedAgentId}
                  onValueChange={setSelectedAgentId}
                >
                  <SelectTrigger>
                    <SelectValue
                      placeholder={t("diagnostics.inbound.selectAgent")}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {availableAgents.map((a) => (
                      <SelectItem key={a.id} value={a.id}>
                        {a.name} ({a.status})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label>{t("diagnostics.inbound.targetIP")}</Label>
                <Select
                  value={selectedTargetIP}
                  onValueChange={setSelectedTargetIP}
                >
                  <SelectTrigger>
                    <SelectValue
                      placeholder={t("diagnostics.inbound.selectTargetIP")}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {localTargets.map((opt) => {
                      const blockedPrivate =
                        opt.is_private &&
                        !activeAgentObj?.allow_private_probe_targets;
                      return (
                        <SelectItem
                          key={opt.ip}
                          value={opt.ip}
                          disabled={blockedPrivate}
                        >
                          <span className="font-mono">{opt.ip}</span>{" "}
                          {opt.is_private
                            ? `(${t("diagnostics.inbound.testOnlyPrivateLabel")})`
                            : opt.is_default
                              ? `(${t("diagnostics.inbound.defaultGlobalV6")})`
                              : `(${opt.family.toUpperCase()})`}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
                <p className="text-[11px] text-muted-foreground">
                  {t("diagnostics.inbound.targetIPHint")}
                </p>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="candidate-ports-input">
                  {t("diagnostics.inbound.portsLabel")}
                </Label>
                <Input
                  id="candidate-ports-input"
                  value={portsText}
                  onChange={(e) => setPortsText(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
            </div>

            {formError && (
              <p className="text-xs text-destructive" role="alert">
                {formError}
              </p>
            )}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDialogOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={candidateMutation.isPending}>
                {candidateMutation.isPending && (
                  <Loader2 className="w-4 h-4 mr-1.5 animate-spin" />
                )}
                {t("diagnostics.inbound.confirmRunCandidate")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
