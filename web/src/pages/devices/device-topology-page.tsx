import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Loader2,
  Network,
  Pause,
  RefreshCw,
  Router,
  Server,
  Sparkles,
  Wifi,
} from "lucide-react";
import { deviceApi, type TopologyNodeDTO } from "@/lib/api/device-api";
import { formatApiError } from "@/lib/format-api-error";
import { PageHeader } from "@/components/layout/page-header";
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
  enterDelayMs: number;
}

const NODE_W = 196;
const NODE_H = 60;
const H_GAP = 32;
const TIER_GAP = 52;
const SUBNET_LEAF_GAP = 60;
const LEAF_ROW_GAP = 54;
const BUS_OFFSET_Y = 26;
const MAX_LEAF_PER_ROW = 4;
const MAX_ANIMATED_LEAF_PULSES = 24;

function isDeviceNode(role: TopologyNodeDTO["role"]): boolean {
  return (
    role === "ont" ||
    role === "router" ||
    role === "nas" ||
    role === "device"
  );
}

/** 提取设备主展示 IP：优先 IPv4，其次非链路本地 IPv6，再回退 meta 字段。 */
function getDeviceDisplayIP(node: TopologyNodeDTO): string {
  const ips = (node.ips ?? [])
    .map((ip) => ip.trim())
    .filter((ip) => ip.length > 0);

  const ipv4 = ips.find((ip) => !ip.includes(":") && ip.includes("."));
  if (ipv4) return ipv4;

  const nonLinkLocal = ips.find(
    (ip) => !ip.toLowerCase().startsWith("fe80:"),
  );
  if (nonLinkLocal) return nonLinkLocal;

  if (ips.length > 0) return ips[0];

  if (node.meta) {
    for (const key of [
      "ipv4",
      "gateway_v4",
      "wan_ipv4",
      "ip",
      "ipv6",
      "wan_ipv6",
    ]) {
      const value = node.meta[key];
      if (typeof value === "string" && value.trim().length > 0) {
        return value.trim();
      }
    }
  }

  return "—";
}

/** 按近似视觉宽度截断文本（中文/全角字符按 1.75 宽度计）。 */
function truncateByWidth(text: string, maxUnits: number): string {
  let total = 0;
  for (const ch of text) {
    total += (ch.codePointAt(0) ?? 0) > 0x2e7f ? 1.75 : 1;
  }
  if (total <= maxUnits) return text;

  let acc = 0;
  let result = "";
  const budget = Math.max(1, maxUnits - 1);
  for (const ch of text) {
    const unit = (ch.codePointAt(0) ?? 0) > 0x2e7f ? 1.75 : 1;
    if (acc + unit > budget) break;
    acc += unit;
    result += ch;
  }
  return `${result}…`;
}

function computeLayout(nodes: TopologyNodeDTO[]) {
  const upstream = nodes.filter(
    (n) => n.role === "ont" || n.role === "unknown_upstream",
  );
  const routers = nodes.filter((n) => n.role === "router");
  const subnets = nodes.filter((n) => n.role === "subnet");
  const leaves = nodes.filter((n) => n.role === "nas" || n.role === "device");

  const cols = Math.max(
    Math.min(leaves.length, MAX_LEAF_PER_ROW),
    subnets.length,
    routers.length,
    upstream.length,
    1,
  );
  const canvasWidth = Math.max(760, cols * NODE_W + (cols - 1) * H_GAP + 64);

  const positioned = new Map<string, PositionedNode>();

  const placeCenteredRow = (
    items: TopologyNodeDTO[],
    y: number,
    baseDelayMs: number,
  ) => {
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
        enterDelayMs: Math.min(baseDelayMs + idx * 28, 480),
      });
    });
  };

  let nextY = 28;
  if (upstream.length > 0) {
    placeCenteredRow(upstream, nextY, 0);
    nextY += NODE_H + TIER_GAP;
  }
  if (routers.length > 0) {
    placeCenteredRow(routers, nextY, 70);
    nextY += NODE_H + TIER_GAP;
  }
  if (subnets.length > 0) {
    placeCenteredRow(subnets, nextY, 140);
    nextY += NODE_H + SUBNET_LEAF_GAP;
  }

  const leafRows = Math.max(1, Math.ceil(leaves.length / MAX_LEAF_PER_ROW));
  for (let r = 0; r < leafRows; r++) {
    const slice = leaves.slice(
      r * MAX_LEAF_PER_ROW,
      (r + 1) * MAX_LEAF_PER_ROW,
    );
    placeCenteredRow(slice, nextY + r * (NODE_H + LEAF_ROW_GAP), 200 + r * 55);
  }

  const canvasHeight =
    leaves.length > 0
      ? nextY + (leafRows - 1) * (NODE_H + LEAF_ROW_GAP) + NODE_H + 36
      : Math.max(240, nextY + 36);

  return {
    positioned,
    canvasWidth,
    canvasHeight,
    subnetCount: subnets.length,
  };
}

/** 单网段下沿中线通道与行间总线生成圆角直角路径，避免连线穿过设备卡片。 */
function buildBusPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  busY: number,
): string {
  if (Math.abs(x2 - x1) < 1) {
    return `M ${x1} ${y1} L ${x2} ${y2}`;
  }
  const dir = x2 > x1 ? 1 : -1;
  const dx = Math.abs(x2 - x1);
  const topSpan = Math.max(0, busY - y1);
  const botSpan = Math.max(0, y2 - busY);
  const radius = Math.min(10, dx / 2, topSpan / 2, botSpan / 2);

  if (radius < 1) {
    return `M ${x1} ${y1} L ${x1} ${busY} L ${x2} ${busY} L ${x2} ${y2}`;
  }

  return [
    `M ${x1} ${y1}`,
    `L ${x1} ${busY - radius}`,
    `Q ${x1} ${busY} ${x1 + dir * radius} ${busY}`,
    `L ${x2 - dir * radius} ${busY}`,
    `Q ${x2} ${busY} ${x2} ${busY + radius}`,
    `L ${x2} ${y2}`,
  ].join(" ");
}

function buildBezierPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
): string {
  if (Math.abs(x2 - x1) < 1) {
    return `M ${x1} ${y1} L ${x2} ${y2}`;
  }
  const midY = (y1 + y2) / 2;
  return `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
}

function nodeStrokeColor(
  node: TopologyNodeDTO,
  isHighlighted: boolean,
): string {
  if (isHighlighted) return "var(--color-primary, #3b82f6)";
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

function shouldPulseStatusDot(node: TopologyNodeDTO): boolean {
  if (!node.online) return false;
  return node.status !== "offline" && node.status !== "unknown";
}

function computeLineage(
  focusId: string | null,
  edges: Array<{ id: string; source: string; target: string }>,
): { nodeIds: Set<string>; edgeIds: Set<string> } | null {
  if (!focusId) return null;

  const nodeIds = new Set<string>([focusId]);
  const edgeIds = new Set<string>();

  // 向上回溯祖先链路（设备 -> 网段 -> 路由器 -> 光猫）
  const upVisited = new Set<string>([focusId]);
  const upQueue = [focusId];
  while (upQueue.length > 0) {
    const cur = upQueue.shift()!;
    for (const edge of edges) {
      if (edge.target === cur) {
        edgeIds.add(edge.id);
        nodeIds.add(edge.source);
        if (!upVisited.has(edge.source)) {
          upVisited.add(edge.source);
          upQueue.push(edge.source);
        }
      }
    }
  }

  // 向下展开子孙链路（光猫/路由器/网段 -> 下挂设备）
  const downVisited = new Set<string>([focusId]);
  const downQueue = [focusId];
  while (downQueue.length > 0) {
    const cur = downQueue.shift()!;
    for (const edge of edges) {
      if (edge.source === cur) {
        edgeIds.add(edge.id);
        nodeIds.add(edge.target);
        if (!downVisited.has(edge.target)) {
          downVisited.add(edge.target);
          downQueue.push(edge.target);
        }
      }
    }
  }

  return { nodeIds, edgeIds };
}

function DeviceTopologyPage() {
  const { t } = useTranslation();
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [hoveredId, setHoveredId] = React.useState<string | null>(null);
  const [animationsEnabled, setAnimationsEnabled] = React.useState<boolean>(
    () => {
      if (
        typeof window === "undefined" ||
        typeof window.matchMedia !== "function"
      ) {
        return true;
      }
      return !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    },
  );

  const svgUid = React.useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const gridPatternId = `topo-grid-${svgUid}`;
  const glowFilterId = `topo-glow-${svgUid}`;
  const shadowFilterId = `topo-shadow-${svgUid}`;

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

  const subnetDeviceCounts = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of topo?.subnets ?? []) {
      counts.set(s.cidr, s.device_count);
    }
    return counts;
  }, [topo?.subnets]);

  const selectedNode = React.useMemo(() => {
    if (!topo || !selectedId) return null;
    return topo.nodes.find((n) => n.id === selectedId) ?? null;
  }, [topo, selectedId]);

  const activeFocusId = hoveredId ?? selectedNode?.id ?? null;

  const lineage = React.useMemo(
    () => computeLineage(activeFocusId, topo?.edges ?? []),
    [activeFocusId, topo?.edges],
  );

  const renderedEdges = React.useMemo(() => {
    if (!topo) return [];

    let leafPulseBudget = MAX_ANIMATED_LEAF_PULSES;
    const entries = topo.edges
      .map((edge, origIndex) => {
        const src = layout.positioned.get(edge.source);
        const dst = layout.positioned.get(edge.target);
        if (!src || !dst) return null;

        const x1 = src.x + src.w / 2;
        const y1 = src.y + src.h;
        const x2 = dst.x + dst.w / 2;
        const y2 = dst.y;

        const useBusRouting =
          layout.subnetCount === 1 &&
          src.node.role === "subnet" &&
          Math.abs(x1 - layout.canvasWidth / 2) < 1;

        const pathD = useBusRouting
          ? buildBusPath(x1, y1, x2, y2, y2 - BUS_OFFSET_Y)
          : buildBezierPath(x1, y1, x2, y2);

        const isOfflineEdge =
          isDeviceNode(dst.node.role) &&
          (!dst.node.online || dst.node.status === "offline");
        const isPendingEdge =
          Boolean(edge.dashed) ||
          !dst.node.confirmed ||
          src.node.role === "unknown_upstream";
        const isActiveEdge = !isOfflineEdge && !isPendingEdge;
        const isInfraEdge = src.node.role !== "subnet";
        const isHighlighted = Boolean(lineage?.edgeIds.has(edge.id));
        const isDimmed = Boolean(lineage && !isHighlighted);

        let showPacketPulse = false;
        if (animationsEnabled && isActiveEdge && !isDimmed) {
          if (isInfraEdge || isHighlighted) {
            showPacketPulse = true;
          } else if (leafPulseBudget > 0) {
            showPacketPulse = true;
            leafPulseBudget -= 1;
          }
        }

        const pillLabel =
          edge.label && edge.label.toLowerCase() !== "pending"
            ? edge.label
            : null;

        return {
          edge,
          origIndex,
          pathId: `topo-edge-${svgUid}-${origIndex}`,
          pathD,
          x1,
          y1,
          x2,
          y2,
          isOfflineEdge,
          isPendingEdge,
          isActiveEdge,
          isInfraEdge,
          isHighlighted,
          isDimmed,
          showPacketPulse,
          pillLabel,
        };
      })
      .filter((entry): entry is NonNullable<typeof entry> => entry !== null);

    // 将高亮链路置顶渲染，避免在共享总线主干上被未高亮链路遮盖
    return entries.sort(
      (a, b) => Number(a.isHighlighted) - Number(b.isHighlighted),
    );
  }, [topo, layout, lineage, animationsEnabled, svgUid]);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("topologyPage.title")}
        description={t("topologyPage.description")}
        icon={<Network />}
        actions={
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
        }
      />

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
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-pressed={animationsEnabled}
                  onClick={() => setAnimationsEnabled((prev) => !prev)}
                  className="h-7 px-2.5 text-xs gap-1.5"
                >
                  {animationsEnabled ? (
                    <>
                      <Sparkles className="w-3.5 h-3.5 text-primary" />
                      {t("topologyPage.motionOn")}
                    </>
                  ) : (
                    <>
                      <Pause className="w-3.5 h-3.5 text-muted-foreground" />
                      {t("topologyPage.motionOff")}
                    </>
                  )}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto rounded-lg border border-border/60 bg-muted/20 p-2">
                <svg
                  role="img"
                  aria-label={t("topologyPage.graphTitle")}
                  viewBox={`0 0 ${layout.canvasWidth} ${layout.canvasHeight}`}
                  data-animations-enabled={animationsEnabled ? "true" : "false"}
                  className={`w-full h-auto min-w-[680px] select-none ${animationsEnabled ? "topo-animated" : ""}`}
                  onClick={() => setSelectedId(null)}
                >
                  <defs>
                    <pattern
                      id={gridPatternId}
                      width="24"
                      height="24"
                      patternUnits="userSpaceOnUse"
                    >
                      <circle
                        cx="12"
                        cy="12"
                        r="1"
                        className="fill-muted-foreground/20"
                      />
                    </pattern>
                    <filter
                      id={glowFilterId}
                      x="-60%"
                      y="-60%"
                      width="220%"
                      height="220%"
                    >
                      <feGaussianBlur stdDeviation="2.4" result="blur" />
                      <feMerge>
                        <feMergeNode in="blur" />
                        <feMergeNode in="SourceGraphic" />
                      </feMerge>
                    </filter>
                    <filter
                      id={shadowFilterId}
                      x="-12%"
                      y="-16%"
                      width="124%"
                      height="140%"
                    >
                      <feDropShadow
                        dx="0"
                        dy="2"
                        stdDeviation="3"
                        floodColor="#0f172a"
                        floodOpacity="0.06"
                      />
                    </filter>
                  </defs>

                  {/* 点阵背景层 */}
                  <rect
                    width={layout.canvasWidth}
                    height={layout.canvasHeight}
                    rx={8}
                    fill={`url(#${gridPatternId})`}
                  />

                  {/* 连线与脉冲层 */}
                  {renderedEdges.map((item) => {
                    const {
                      edge,
                      origIndex,
                      pathId,
                      pathD,
                      x1,
                      y1,
                      x2,
                      y2,
                      isOfflineEdge,
                      isPendingEdge,
                      isActiveEdge,
                      isInfraEdge,
                      isHighlighted,
                      isDimmed,
                      showPacketPulse,
                      pillLabel,
                    } = item;

                    const baseStroke = isPendingEdge
                      ? "#f59e0b"
                      : isHighlighted
                        ? "var(--color-primary, #3b82f6)"
                        : "#94a3b8";

                    const baseOpacity = isDimmed
                      ? 0.16
                      : isHighlighted
                        ? 0.6
                        : isOfflineEdge
                          ? 0.35
                          : isPendingEdge
                            ? 0.78
                            : 0.45;

                    const flowStroke = isHighlighted
                      ? "var(--color-primary, #3b82f6)"
                      : isInfraEdge
                        ? "var(--color-primary, #3b82f6)"
                        : "#38bdf8";

                    const packetDurSec = isHighlighted
                      ? 1.35
                      : isInfraEdge
                        ? 2.1
                        : 2.7 + (origIndex % 4) * 0.25;
                    const packetBeginSec = (origIndex * 0.43) % 2.4;

                    const labelX = (x1 + x2) / 2;
                    const labelY = (y1 + y2) / 2;
                    const pillWidth = pillLabel
                      ? Math.max(38, pillLabel.length * 6.5 + 14)
                      : 0;

                    return (
                      <g
                        key={edge.id}
                        className="topo-edge-group"
                        data-edge-id={edge.id}
                        data-edge-dashed={edge.dashed ? "true" : "false"}
                        data-edge-active={isActiveEdge ? "true" : "false"}
                        data-highlighted={isHighlighted ? "true" : "false"}
                        opacity={isDimmed ? 0.25 : 1}
                      >
                        <path
                          id={pathId}
                          d={pathD}
                          fill="none"
                          stroke={baseStroke}
                          strokeWidth={
                            isHighlighted
                              ? 2.5
                              : isPendingEdge
                                ? 1.75
                                : isInfraEdge
                                  ? 2.25
                                  : 1.75
                          }
                          strokeDasharray={isPendingEdge ? "6 4" : undefined}
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          opacity={baseOpacity}
                          className={
                            animationsEnabled && isPendingEdge
                              ? "topo-edge-dashed-flow"
                              : undefined
                          }
                        />

                        {animationsEnabled && isActiveEdge && (
                          <path
                            d={pathD}
                            fill="none"
                            stroke={flowStroke}
                            strokeWidth={
                              isHighlighted
                                ? 2.5
                                : isInfraEdge
                                  ? 2.25
                                  : 1.75
                            }
                            strokeDasharray="10 26"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                            opacity={isHighlighted ? 0.95 : 0.72}
                            className={
                              isHighlighted
                                ? "topo-edge-flow-fast"
                                : "topo-edge-flow"
                            }
                          />
                        )}

                        {showPacketPulse && (
                          <circle
                            r={isHighlighted ? 3.2 : isInfraEdge ? 2.8 : 2.3}
                            fill={flowStroke}
                            filter={`url(#${glowFilterId})`}
                            data-edge-pulse="true"
                          >
                            <animateMotion
                              dur={`${packetDurSec.toFixed(2)}s`}
                              begin={`${packetBeginSec.toFixed(2)}s`}
                              repeatCount="indefinite"
                              calcMode="linear"
                            >
                              <mpath href={`#${pathId}`} />
                            </animateMotion>
                          </circle>
                        )}

                        {pillLabel && (
                          <g>
                            <rect
                              x={labelX - pillWidth / 2}
                              y={labelY - 9}
                              width={pillWidth}
                              height={18}
                              rx={9}
                              fill="var(--color-popover, #ffffff)"
                              stroke={
                                isHighlighted
                                  ? "var(--color-primary, #3b82f6)"
                                  : "var(--color-border, #cbd5e1)"
                              }
                              strokeWidth={1}
                            />
                            <text
                              x={labelX}
                              y={labelY + 3.5}
                              textAnchor="middle"
                              fontSize="9.5"
                              fontWeight="500"
                              className={
                                isHighlighted
                                  ? "fill-primary"
                                  : "fill-muted-foreground"
                              }
                            >
                              {pillLabel}
                            </text>
                          </g>
                        )}
                      </g>
                    );
                  })}

                  {/* 节点层 */}
                  {topo.nodes.map((node) => {
                    const pos = layout.positioned.get(node.id);
                    if (!pos) return null;

                    const isSelected = selectedNode?.id === node.id;
                    const isHighlighted = Boolean(
                      lineage?.nodeIds.has(node.id),
                    );
                    const isDimmed = Boolean(lineage && !isHighlighted);
                    const isDevice = isDeviceNode(node.role);

                    let secondaryText: string;
                    if (isDevice) {
                      secondaryText = getDeviceDisplayIP(node);
                    } else if (node.role === "subnet") {
                      const count = subnetDeviceCounts.get(node.label);
                      secondaryText =
                        count !== undefined
                          ? t("topologyPage.subnetDevices", { count })
                          : t("topologyPage.role.subnet");
                    } else {
                      secondaryText =
                        node.subtitle ||
                        t(`topologyPage.role.${node.role}`, {
                          defaultValue: node.role,
                        });
                    }

                    const dotColor = statusDotColor(node);
                    const pulseDot =
                      animationsEnabled && shouldPulseStatusDot(node);
                    const cardOpacity = isDimmed
                      ? 0.35
                      : !node.online && node.role === "device"
                        ? 0.65
                        : 1;

                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        role="button"
                        tabIndex={0}
                        aria-pressed={isSelected}
                        aria-label={`${node.label} ${secondaryText}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedId(node.id);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedId(node.id);
                          }
                        }}
                        onMouseEnter={() => setHoveredId(node.id)}
                        onMouseLeave={() =>
                          setHoveredId((cur) =>
                            cur === node.id ? null : cur,
                          )
                        }
                        onFocus={() => setHoveredId(node.id)}
                        onBlur={() =>
                          setHoveredId((cur) =>
                            cur === node.id ? null : cur,
                          )
                        }
                        className="cursor-pointer topo-node-group"
                        data-node-id={node.id}
                        data-node-role={node.role}
                        data-node-confirmed={node.confirmed ? "true" : "false"}
                        data-node-online={node.online ? "true" : "false"}
                        data-highlighted={isHighlighted ? "true" : "false"}
                      >
                        <title>{`${node.label} (${secondaryText})`}</title>
                        <g
                          className={
                            animationsEnabled ? "topo-node-enter" : undefined
                          }
                          style={
                            animationsEnabled
                              ? { animationDelay: `${pos.enterDelayMs}ms` }
                              : undefined
                          }
                        >
                          <g className="topo-node-card" opacity={cardOpacity}>
                            {(isSelected || activeFocusId === node.id) && (
                              <rect
                                x={-3}
                                y={-3}
                                width={pos.w + 6}
                                height={pos.h + 6}
                                rx={13}
                                fill="none"
                                stroke="var(--color-primary, #3b82f6)"
                                strokeWidth={1.5}
                                opacity={isSelected ? 0.4 : 0.25}
                              />
                            )}
                            <rect
                              width={pos.w}
                              height={pos.h}
                              rx={10}
                              fill="var(--color-popover, #ffffff)"
                              stroke={nodeStrokeColor(node, isHighlighted)}
                              strokeWidth={
                                isSelected ? 2.25 : isHighlighted ? 2 : 1.5
                              }
                              strokeDasharray={
                                !node.confirmed ||
                                node.role === "unknown_upstream"
                                  ? "5 3"
                                  : undefined
                              }
                              filter={`url(#${shadowFilterId})`}
                            />
                            {pulseDot && (
                              <circle
                                cx={16}
                                cy={20.5}
                                r={4}
                                fill={dotColor}
                                className="topo-dot-pulse"
                                data-node-pulse="true"
                              />
                            )}
                            <circle
                              cx={16}
                              cy={20.5}
                              r={4}
                              fill={dotColor}
                            />
                            <text
                              x={30}
                              y={25}
                              fontSize="12.5"
                              fontWeight="600"
                              className="fill-foreground"
                            >
                              {truncateByWidth(node.label, 20)}
                            </text>
                            <text
                              x={30}
                              y={45}
                              fontSize="11.5"
                              fontFamily={
                                isDevice ? "var(--font-mono)" : undefined
                              }
                              className="fill-muted-foreground"
                            >
                              {truncateByWidth(
                                secondaryText,
                                isDevice ? 21 : 22,
                              )}
                            </text>
                          </g>
                        </g>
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
                {selectedNode.subtitle &&
                  !(selectedNode.ips ?? []).includes(selectedNode.subtitle) && (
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
                {(() => {
                  const rawMeta = selectedNode.meta;
                  if (!rawMeta) return null;
                  const shownIPs = new Set(selectedNode.ips ?? []);
                  const shownText = `${selectedNode.label} ${selectedNode.subtitle ?? ""}`;
                  const extraEntries = Object.entries(rawMeta).filter(([k, v]) => {
                    const str = String(v ?? "").trim();
                    if (!str) return false;
                    if (k === "nat_type" || k === "device_count" || k === "cidr") {
                      return false;
                    }
                    if (shownIPs.has(str)) return false;
                    if (
                      (k === "interface" ||
                        k === "upnp_model" ||
                        k === "public_ipv4") &&
                      shownText.includes(str)
                    ) {
                      return false;
                    }
                    return true;
                  });
                  if (extraEntries.length === 0) return null;
                  return (
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1 text-xs">
                      {extraEntries.map(([k, v]) => (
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
                  );
                })()}
              </CardContent>
            </Card>
          )}
        </>
      ) : null}
    </div>
  );
}

export default DeviceTopologyPage;
