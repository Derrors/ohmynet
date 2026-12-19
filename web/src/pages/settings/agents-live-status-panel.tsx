import { useTranslation } from "react-i18next";
import { Activity, History, RotateCcw } from "lucide-react";
import type { AgentDTO, AgentSnapshotMetadata } from "@/lib/api/agent-api";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatAgentBytes } from "./agents-helpers";

interface AgentsLiveStatusPanelProps {
  agent: AgentDTO;
  snapshots: AgentSnapshotMetadata[];
  isAdmin: boolean;
  locale: string;
  isPreviewRevertPending: boolean;
  onPreviewRevert: (agentId: string, snapId: string) => void;
}

export function AgentsLiveStatusPanel({
  agent,
  snapshots,
  isAdmin,
  locale,
  isPreviewRevertPending,
  onPreviewRevert,
}: AgentsLiveStatusPanelProps) {
  const { t } = useTranslation();

  return (
    <>
      {/* 2. frps 实时运行状态与指标 */}
      <Card>
        <CardHeader>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <Activity className="w-4 h-4 text-primary" />
                {t("agents.liveStatusTitle")}
              </CardTitle>
              <CardDescription>{t("agents.metricsScopeNote")}</CardDescription>
            </div>
            {agent.last_frps_status && (
              <Badge
                variant={agent.last_frps_status.running ? "default" : "secondary"}
              >
                {agent.last_frps_status.running
                  ? t("agents.running")
                  : t("agents.notRunning")}
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {!agent.last_frps_status ? (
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
                    {agent.last_frps_status.client_counts}
                  </div>
                </div>
                <div className="rounded-lg border border-border/60 p-3">
                  <div className="text-muted-foreground">
                    {t("agents.stats.connections")}
                  </div>
                  <div className="text-lg font-bold font-mono mt-0.5">
                    {agent.last_frps_status.cur_conns}
                  </div>
                </div>
                <div className="rounded-lg border border-border/60 p-3">
                  <div className="text-muted-foreground">
                    {t("agents.stats.trafficIn")}
                  </div>
                  <div className="text-lg font-bold font-mono mt-0.5">
                    {formatAgentBytes(agent.last_frps_status.today_traffic_in)}
                  </div>
                </div>
                <div className="rounded-lg border border-border/60 p-3">
                  <div className="text-muted-foreground">
                    {t("agents.stats.trafficOut")}
                  </div>
                  <div className="text-lg font-bold font-mono mt-0.5">
                    {formatAgentBytes(agent.last_frps_status.today_traffic_out)}
                  </div>
                </div>
              </div>

              {agent.last_frps_status.proxies &&
              agent.last_frps_status.proxies.length > 0 ? (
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
                    {agent.last_frps_status.proxies.map((p) => (
                      <TableRow key={`${p.type}:${p.name}`}>
                        <TableCell className="font-mono text-xs font-medium">
                          {p.name}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className="font-mono text-[11px]"
                          >
                            {p.type}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              p.status === "online" ? "default" : "secondary"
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
                          ↓{formatAgentBytes(p.today_traffic_in)} / ↑
                          {formatAgentBytes(p.today_traffic_out)}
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

      {/* 3. 加密配置快照与回滚 */}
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
                          onClick={() => onPreviewRevert(agent.id, sn.id)}
                          disabled={isPreviewRevertPending}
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
    </>
  );
}
