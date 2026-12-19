import * as React from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Loader2,
  Network,
  RefreshCw,
  Router,
  Server,
  Smartphone,
  Wifi,
} from "lucide-react";
import { deviceApi, type TopologyNodeDTO } from "@/lib/device-api";
import { formatApiError } from "@/lib/format-api-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

interface PositionedNode {
  node: TopologyNodeDTO;
  x: number;
  y: number;
  w: number;
  h: number;
}

const NODE_W = 186;
const NODE_H = 66;
const H_GAP = 24;
const ROW_Y = {
  upstream: 28,
  router: 148,
  subnet: 268,
  deviceBase: 392,
};

function computeLayout(nodes: TopologyNodeDTO[]) {
  const upstream = nodes.filter(
    (n) => n.role === "ont" || n.role === "unknown_upstream",
  );
  const routers = nodes.filter((n) => n.role === "router");
  const subnets = nodes.filter((n) => n.role === "subnet");
  const leaves = nodes.filter((n) => n.role === "nas" || n.role === "device");

  const maxPerRow = 4;
  const cols = Math.max(
    Math.min(leaves.length, maxPerRow),
    subnets.length,
    routers.length,
    upstream.length,
    1,
  );
  const canvasWidth = Math.max(760, cols * (NODE_W + H_GAP) + 60);

  const positioned = new Map<string, PositionedNode>();

  const placeCenteredRow = (items: TopologyNodeDTO[], y: number) => {
    if (items.length === 0) return;
    const rowWidth = items.length * NODE_W + (items.length - 1) * H_GAP;
    const startX = (canvasWidth - rowWidth) / 2;
    items.forEach((n, idx) => {
      positioned.set(n.id, {
        node: n,
        x: startX + idx * (NODE_W + H_GAP),
        y,
        w: NODE_W,
        h: NODE_H,
      });
    });
  };

  placeCenteredRow(upstream, ROW_Y.upstream);
  placeCenteredRow(routers, ROW_Y.router);
  placeCenteredRow(subnets, ROW_Y.subnet);

  const leafRows = Math.max(1, Math.ceil(leaves.length / maxPerRow));
  for (let r = 0; r < leafRows; r++) {
    const slice = leaves.slice(r * maxPerRow, (r + 1) * maxPerRow);
    placeCenteredRow(slice, ROW_Y.deviceBase + r * (NODE_H + 34));
  }

  const canvasHeight =
    ROW_Y.deviceBase + leafRows * (NODE_H + 34) + 36;

  return { positioned, canvasWidth, canvasHeight };
}

function nodeStrokeColor(node: TopologyNodeDTO): string {
  if (!node.confirmed) return "var(--color-amber-500, #f59e0b)";
  if (node.status === "error") return "var(--color-destructive, #ef4444)";
  if (node.status === "warn") return "var(--color-amber-500, #f59e0b)";
  if (!node.online || node.status === "offline")
    return "var(--color-muted-foreground, #94a3b8)";
  if (node.role === "ont" || node.role === "router" || node.role === "nas")
    return "var(--color-primary, #3b82f6)";
  return "var(--color-border, #cbd5e1)";
}

function statusDotColor(node: TopologyNodeDTO): string {
  if (node.status === "error") return "#ef4444";
  if (node.status === "warn" || !node.confirmed) return "#f59e0b";
  if (!node.online || node.status === "offline") return "#94a3b8";
  if (node.status === "unknown") return "#64748b";
  return "#22c55e";
}

function truncateText(s: string, maxLen: number): string {
  if (s.length <= maxLen) return s;
  return `${s.slice(0, maxLen - 1)}…`;
}

export function DeviceTopologyPage() {
  const { t } = useTranslation();
  const [selectedId, setSelectedId] = React.useState<string | null>(null);

  const topoQuery = useQuery({
    queryKey: ["devices", "topology"],
    queryFn: () => deviceApi.getTopology(),
    staleTime: 30_000,
  });

  const topo = topoQuery.data;
  const layout = React.useMemo(
    () => computeLayout(topo?.nodes ?? []),
    [topo?.nodes],
  );

  const selectedNode = React.useMemo(() => {
    if (!topo || !selectedId) return null;
    return topo.nodes.find((n) => n.id === selectedId) ?? null;
  }, [topo, selectedId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Network className="w-6 h-6 text-primary" />
            {t("topologyPage.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("topologyPage.description")}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button asChild variant="outline" size="sm">
            <Link to="/devices" className="gap-1.5">
              <Smartphone className="w-4 h-4" />
              {t("topologyPage.backToDevices")}
            </Link>
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void topoQuery.refetch()}
            disabled={topoQuery.isFetching}
            className="gap-1.5"
          >
            <RefreshCw
              className={`w-4 h-4 ${topoQuery.isFetching ? "animate-spin" : ""}`}
            />
            {t("common.refresh")}
          </Button>
        </div>
      </div>

      {topoQuery.isLoading ? (
        <div className="py-16 flex items-center justify-center gap-2 text-muted-foreground">
          <Loader2 className="w-5 h-5 animate-spin" />
          <span className="text-sm">{t("app.loading")}</span>
        </div>
      ) : topoQuery.error ? (
        <Card>
          <CardContent className="py-8 flex items-center gap-2 text-sm text-destructive">
            <AlertTriangle className="w-4 h-4" />
            <span>{formatApiError(t, topoQuery.error)}</span>
          </CardContent>
        </Card>
      ) : topo ? (
        <>
          {/* 汇总指标卡 */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Card>
              <CardContent className="pt-4 pb-3">
                <div className="text-xs text-muted-foreground">
                  {t("topologyPage.summary.natType")}
                </div>
                <div className="mt-1 flex items-center gap-2">
                  <Router className="w-4 h-4 text-primary" />
                  <span className="font-semibold text-sm">
                    {t(`topologyPage.nat.${topo.nat_type}`, {
                      defaultValue: topo.nat_type,
                    })}
                  </span>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4 pb-3">
                <div className="text-xs text-muted-foreground">
                  {t("topologyPage.summary.onlineOffline")}
                </div>
                <div className="mt-1 font-semibold text-sm">
                  <span className="text-emerald-600 dark:text-emerald-400">
                    {topo.summary.online_devices}
                  </span>
                  <span className="text-muted-foreground mx-1">/</span>
                  <span className="text-muted-foreground">
                    {topo.summary.offline_devices}
                  </span>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4 pb-3">
                <div className="text-xs text-muted-foreground">
                  {t("topologyPage.summary.confirmedPending")}
                </div>
                <div className="mt-1 font-semibold text-sm">
                  <span>{topo.summary.confirmed_devices}</span>
                  <span className="text-muted-foreground mx-1">/</span>
                  <span className="text-amber-600 dark:text-amber-400">
                    {topo.summary.pending_devices}
                  </span>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4 pb-3">
                <div className="text-xs text-muted-foreground">
                  {t("topologyPage.summary.subnets")}
                </div>
                <div className="mt-1 font-semibold text-sm">
                  {topo.subnets.length}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* 自绘轻量 SVG 逻辑拓扑图（不引入大型图形库） */}
          <Card>
            <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-3">
              <div>
                <CardTitle className="text-base">
                  {t("topologyPage.graphTitle")}
                </CardTitle>
                <CardDescription>{t("topologyPage.graphHint")}</CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                  {t("topologyPage.legend.online")}
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-slate-400" />
                  {t("topologyPage.legend.offline")}
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-5 border-t-2 border-dashed border-amber-500" />
                  {t("topologyPage.legend.pending")}
                </span>
              </div>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto rounded-lg border border-border/60 bg-muted/20 p-2">
                <svg
                  role="img"
                  aria-label={t("topologyPage.graphTitle")}
                  viewBox={`0 0 ${layout.canvasWidth} ${layout.canvasHeight}`}
                  className="w-full h-auto min-w-[680px]"
                >
                  {/* 连线层 */}
                  {topo.edges.map((edge) => {
                    const src = layout.positioned.get(edge.source);
                    const dst = layout.positioned.get(edge.target);
                    if (!src || !dst) return null;
                    const x1 = src.x + src.w / 2;
                    const y1 = src.y + src.h;
                    const x2 = dst.x + dst.w / 2;
                    const y2 = dst.y;
                    const midY = (y1 + y2) / 2;
                    return (
                      <g key={edge.id} data-edge-dashed={edge.dashed ? "true" : "false"}>
                        <path
                          d={`M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`}
                          fill="none"
                          stroke={edge.dashed ? "#f59e0b" : "#94a3b8"}
                          strokeWidth={edge.dashed ? 1.75 : 2}
                          strokeDasharray={edge.dashed ? "6 4" : undefined}
                          opacity={0.75}
                        />
                        {edge.label && (
                          <text
                            x={(x1 + x2) / 2}
                            y={midY - 4}
                            textAnchor="middle"
                            fontSize="10"
                            fill="currentColor"
                            className="fill-muted-foreground"
                          >
                            {edge.label}
                          </text>
                        )}
                      </g>
                    );
                  })}

                  {/* 节点层 */}
                  {topo.nodes.map((node) => {
                    const pos = layout.positioned.get(node.id);
                    if (!pos) return null;
                    const isSelected = selectedId === node.id;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        onClick={() => setSelectedId(node.id)}
                        className="cursor-pointer"
                        data-node-role={node.role}
                        data-node-confirmed={node.confirmed ? "true" : "false"}
                        data-node-online={node.online ? "true" : "false"}
                      >
                        <rect
                          width={pos.w}
                          height={pos.h}
                          rx={10}
                          fill="var(--color-card, #ffffff)"
                          stroke={nodeStrokeColor(node)}
                          strokeWidth={isSelected ? 2.5 : 1.5}
                          strokeDasharray={
                            !node.confirmed || node.role === "unknown_upstream"
                              ? "5 3"
                              : undefined
                          }
                          opacity={!node.online && node.role === "device" ? 0.65 : 1}
                        />
                        <circle
                          cx={14}
                          cy={20}
                          r={4.5}
                          fill={statusDotColor(node)}
                        />
                        <text
                          x={26}
                          y={24}
                          fontSize="12"
                          fontWeight="600"
                          className="fill-foreground"
                        >
                          {truncateText(node.label, 20)}
                        </text>
                        <text
                          x={14}
                          y={44}
                          fontSize="10.5"
                          className="fill-muted-foreground"
                        >
                          {truncateText(
                            node.subtitle ||
                              t(`topologyPage.role.${node.role}`, {
                                defaultValue: node.role,
                              }),
                            24,
                          )}
                        </text>
                        {!node.confirmed && (
                          <text
                            x={pos.w - 10}
                            y={58}
                            textAnchor="end"
                            fontSize="9.5"
                            className="fill-amber-600 dark:fill-amber-400"
                          >
                            {t("topologyPage.pendingBadge")}
                          </text>
                        )}
                        {node.role === "device" && !node.online && (
                          <text
                            x={14}
                            y={58}
                            fontSize="9.5"
                            className="fill-muted-foreground"
                          >
                            {t("topologyPage.offlineBadge")}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </svg>
              </div>
            </CardContent>
          </Card>

          {/* 选中节点详情面板 */}
          {selectedNode && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  {selectedNode.role === "nas" ? (
                    <Server className="w-4 h-4 text-primary" />
                  ) : selectedNode.role === "router" ? (
                    <Router className="w-4 h-4 text-primary" />
                  ) : (
                    <Wifi className="w-4 h-4 text-primary" />
                  )}
                  <span>{selectedNode.label}</span>
                  <Badge variant="outline">
                    {t(`topologyPage.role.${selectedNode.role}`, {
                      defaultValue: selectedNode.role,
                    })}
                  </Badge>
                  {!selectedNode.confirmed && (
                    <Badge
                      variant="outline"
                      className="border-amber-500 text-amber-600"
                    >
                      {t("topologyPage.pendingBadge")}
                    </Badge>
                  )}
                  {!selectedNode.online && selectedNode.role === "device" && (
                    <Badge variant="secondary">
                      {t("topologyPage.offlineBadge")}
                    </Badge>
                  )}
                </CardTitle>
                {selectedNode.subtitle && (
                  <CardDescription>{selectedNode.subtitle}</CardDescription>
                )}
              </CardHeader>
              <CardContent className="text-sm space-y-2">
                {selectedNode.ips && selectedNode.ips.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-muted-foreground text-xs">IP:</span>
                    {selectedNode.ips.map((ip) => (
                      <Badge
                        key={ip}
                        variant="secondary"
                        className="font-mono text-xs"
                      >
                        {ip}
                      </Badge>
                    ))}
                  </div>
                )}
                {selectedNode.mac && (
                  <div className="text-xs text-muted-foreground font-mono">
                    MAC: {selectedNode.mac}
                  </div>
                )}
                {selectedNode.meta &&
                  Object.keys(selectedNode.meta).length > 0 && (
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1 text-xs">
                      {Object.entries(selectedNode.meta).map(([k, v]) => (
                        <div
                          key={k}
                          className="rounded-md bg-muted/40 px-2.5 py-1.5"
                        >
                          <div className="text-muted-foreground">{k}</div>
                          <div className="font-mono text-foreground truncate">
                            {String(v)}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
              </CardContent>
            </Card>
          )}
        </>
      ) : null}
    </div>
  );
}

export default DeviceTopologyPage;
