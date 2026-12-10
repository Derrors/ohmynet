/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/rules/rule-chain-flow.tsx
 * Note: @xyflow/react/dist/style.css is imported here so it only loads with the lazy Rules chunk.
 */

import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  ControlButton,
  Controls,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getStraightPath,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  Eye,
  Layers,
  Loader2,
  Maximize2,
  Minimize2,
  Server,
  Workflow,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useTheme } from "@/components/providers/theme-provider";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { trafficApi } from "@/lib/traffic-api";
import { useTrafficWebSocket } from "@/lib/use-traffic-ws";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  encodeActiveLinkKey,
  resolveActiveChains,
  type ActiveChainInfo,
} from "@/lib/active-chain";
import { getRuleChainFlowAllQueryKey } from "@/lib/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/query-config";
import type {
  RuleChainFlowAll,
  RuleChainFlowNode,
  StatsSummary,
  TimeRange,
} from "@/lib/traffic-types";

interface MergedChainNode extends RuleChainFlowNode {
  _zeroTraffic?: boolean;
}

interface AllChainFlowData {
  nodes: MergedChainNode[];
  links: Array<{ source: number; target: number; rules: string[] }>;
  rulePaths: Record<string, { nodeIndices: number[]; linkIndices: number[] }>;
  maxLayer: number;
}

interface UnifiedRuleChainFlowProps {
  selectedRule: string | null;
  activeInstanceId?: string;
  gatewayEnabled?: boolean;
  timeRange?: TimeRange;
  autoRefresh?: boolean;
  visibleRuleNames?: Set<string>;
}

const COLUMN_WIDTH = 280;
const NODE_HEIGHT = 95;
const OTHER_NODES_OFFSET = 130;
const RULE_CHAIN_FLOW_WS_MIN_PUSH_MS = 5_000;

const MergedAnimatedFlowEdge = memo(function MergedAnimatedFlowEdge({
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}: EdgeProps) {
  const edgeData = data as
    | {
        isToProxy?: boolean;
        isToDirect?: boolean;
        dimmed?: boolean;
        _zeroTraffic?: boolean;
      }
    | undefined;
  const isToProxy = edgeData?.isToProxy;
  const isToDirect = edgeData?.isToDirect;
  const dimmed = edgeData?.dimmed;
  const zeroTraffic = edgeData?._zeroTraffic;
  const [edgePath] = getStraightPath({ sourceX, sourceY, targetX, targetY });

  const dotColor = zeroTraffic
    ? "#9CA3AF"
    : isToDirect
      ? "#fb923c"
      : isToProxy
        ? "#34d399"
        : "#a5b4fc";
  const trackColor = zeroTraffic
    ? "rgba(156, 163, 175, 0.1)"
    : isToDirect
      ? "rgba(251, 146, 60, 0.15)"
      : isToProxy
        ? "rgba(16, 185, 129, 0.12)"
        : "rgba(129, 140, 248, 0.12)";
  const lineColor = zeroTraffic
    ? "rgba(156, 163, 175, 0.25)"
    : isToDirect
      ? "rgba(251, 146, 60, 0.4)"
      : isToProxy
        ? "rgba(16, 185, 129, 0.3)"
        : "rgba(129, 140, 248, 0.3)";

  const showFlowMotion = !dimmed && !zeroTraffic;

  return (
    <g
      style={{
        opacity: dimmed ? 0.12 : zeroTraffic ? 0.5 : 1,
        transition: "opacity 0.4s ease",
      }}
    >
      <path
        d={edgePath}
        fill="none"
        stroke={trackColor}
        strokeWidth={10}
        strokeLinecap="round"
      />
      <path
        d={edgePath}
        fill="none"
        stroke={lineColor}
        strokeWidth={1.5}
        strokeLinecap="round"
      />
      {showFlowMotion && (
        <>
          <circle r={3.5} fill={dotColor} opacity={0.9}>
            <animateMotion
              dur="2s"
              repeatCount="indefinite"
              path={edgePath}
              begin="0s"
            />
          </circle>
          <circle r={2.5} fill={dotColor} opacity={0.5}>
            <animateMotion
              dur="2s"
              repeatCount="indefinite"
              path={edgePath}
              begin="0.66s"
            />
          </circle>
        </>
      )}
    </g>
  );
});

const MergedChainNodeComponent = memo(function MergedChainNodeComponent({
  data,
}: {
  data: MergedChainNode & { dimmed?: boolean };
}) {
  const dimmed = data.dimmed;
  const zeroTraffic = data._zeroTraffic;
  const wrapStyle: React.CSSProperties = {
    opacity: dimmed ? 0.12 : zeroTraffic ? 0.5 : 1,
    filter: zeroTraffic ? "grayscale(100%)" : undefined,
    transition: "opacity 0.4s ease, filter 0.4s ease",
  };

  if (data.nodeType === "proxy") {
    return (
      <div className="relative" style={wrapStyle}>
        <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-2 py-0.5 rounded-full bg-emerald-500 text-white text-[9px] font-semibold tracking-wider z-10 shadow-sm">
          PROXY
        </div>
        <div className="relative px-4 py-3 rounded-xl border border-emerald-400/50 bg-gradient-to-br from-emerald-50 to-teal-50/50 dark:from-emerald-500/15 dark:to-emerald-500/5 min-w-[170px] shadow-md">
          <Handle
            type="target"
            position={Position.Left}
            className="!w-2.5 !h-2.5 !bg-emerald-400 !border-emerald-500"
          />
          <div className="flex items-center gap-2 mb-1.5">
            <div className="w-6 h-6 rounded-lg flex items-center justify-center text-white bg-gradient-to-br from-emerald-400 to-emerald-600">
              <Server className="h-3.5 w-3.5" />
            </div>
            <span className="text-xs font-semibold truncate flex-1 text-emerald-800 dark:text-emerald-200 max-w-[125px]">
              {data.name}
            </span>
          </div>
          <div className="flex items-center gap-2.5 text-[11px] tabular-nums">
            <span className="text-emerald-600 dark:text-emerald-400">
              ↓ {formatBytes(data.totalDownload)}
            </span>
            <span className="text-emerald-500/70">
              ↑ {formatBytes(data.totalUpload)}
            </span>
          </div>
        </div>
      </div>
    );
  }

  if (data.nodeType === "direct" || data.name === "DIRECT") {
    return (
      <div className="relative" style={wrapStyle}>
        <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-2 py-0.5 rounded-full bg-orange-500 text-white text-[9px] font-semibold tracking-wider z-10 shadow-sm">
          DIRECT
        </div>
        <div className="relative px-4 py-3 rounded-xl border border-orange-400/50 bg-gradient-to-br from-orange-50 to-amber-50/50 dark:from-orange-500/15 dark:to-orange-500/5 min-w-[170px] shadow-md">
          <Handle
            type="target"
            position={Position.Left}
            className="!w-2.5 !h-2.5 !bg-orange-400 !border-orange-500"
          />
          <div className="flex items-center gap-2 mb-1.5">
            <div className="w-6 h-6 rounded-lg flex items-center justify-center text-white bg-gradient-to-br from-orange-400 to-orange-600">
              <Server className="h-3.5 w-3.5" />
            </div>
            <span className="text-xs font-semibold truncate flex-1 text-orange-800 dark:text-orange-200 max-w-[125px]">
              {data.name}
            </span>
          </div>
          <div className="flex items-center gap-2.5 text-[11px] tabular-nums">
            <span className="text-orange-600 dark:text-orange-400">
              ↓ {formatBytes(data.totalDownload)}
            </span>
            <span className="text-orange-500/70">
              ↑ {formatBytes(data.totalUpload)}
            </span>
          </div>
        </div>
      </div>
    );
  }

  if (data.nodeType === "rule") {
    return (
      <div className="relative" style={wrapStyle}>
        <div className="relative px-4 py-3 rounded-xl border border-violet-300/50 dark:border-violet-500/30 bg-gradient-to-br from-violet-50 to-white dark:from-violet-500/15 dark:to-violet-900/20 min-w-[170px] shadow-sm">
          <div className="flex items-center gap-2 mb-1.5">
            <div className="w-6 h-6 rounded-lg flex items-center justify-center text-white bg-violet-500">
              <Workflow className="h-3.5 w-3.5" />
            </div>
            <span className="text-xs font-medium truncate flex-1 max-w-[125px]">
              {data.name}
            </span>
          </div>
          <div className="flex items-center gap-2.5 text-[11px] tabular-nums">
            <span className="text-blue-500">
              ↓ {formatBytes(data.totalDownload)}
            </span>
            <span className="text-purple-500">
              ↑ {formatBytes(data.totalUpload)}
            </span>
          </div>
          <div className="absolute -top-2 -right-2 px-1.5 py-0.5 rounded-full bg-violet-500 text-white text-[10px] font-medium">
            {formatNumber(data.totalConnections)}
          </div>
          <Handle
            type="source"
            position={Position.Right}
            className="!w-2 !h-2 !bg-indigo-300 !border-indigo-400"
          />
        </div>
      </div>
    );
  }

  return (
    <div className="relative" style={wrapStyle}>
      <div className="relative px-4 py-3 rounded-xl border border-blue-300/50 dark:border-blue-500/30 bg-gradient-to-br from-blue-50 to-white dark:from-blue-500/15 dark:to-blue-900/20 min-w-[170px] shadow-sm">
        <Handle
          type="target"
          position={Position.Left}
          className="!w-2 !h-2 !bg-indigo-300 !border-indigo-400"
        />
        <div className="flex items-center gap-2 mb-1.5">
          <div className="w-6 h-6 rounded-lg flex items-center justify-center text-white bg-blue-500">
            <Layers className="h-3.5 w-3.5" />
          </div>
          <span className="text-xs font-medium truncate flex-1 max-w-[125px]">
            {data.name}
          </span>
        </div>
        <div className="flex items-center gap-2.5 text-[11px] tabular-nums">
          <span className="text-blue-500">
            ↓ {formatBytes(data.totalDownload)}
          </span>
          <span className="text-purple-500">
            ↑ {formatBytes(data.totalUpload)}
          </span>
        </div>
        <Handle
          type="source"
          position={Position.Right}
          className="!w-2 !h-2 !bg-indigo-300 !border-indigo-400"
        />
      </div>
    </div>
  );
});

const nodeTypes = { mergedChainNode: MergedChainNodeComponent };
const edgeTypes = { mergedAnimatedFlow: MergedAnimatedFlowEdge };

function FlowRenderer({
  data,
  selectedRule,
  showAll,
  activeChainInfo,
  showActiveOverlay,
  isFullscreen,
  onToggleFullscreen,
}: {
  data: AllChainFlowData;
  selectedRule: string | null;
  showAll: boolean;
  activeChainInfo: ActiveChainInfo | null;
  showActiveOverlay: boolean;
  isFullscreen: boolean;
  onToggleFullscreen: () => void;
}) {
  const { fitView } = useReactFlow();
  const { resolvedTheme } = useTheme();
  const { t } = useTranslation();
  const isDark = resolvedTheme === "dark";
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const flowReadyRef = useRef(false);

  const activeIndices = useMemo(() => {
    if (!selectedRule || !data.rulePaths[selectedRule]) return null;
    return data.rulePaths[selectedRule];
  }, [selectedRule, data]);

  useEffect(() => {
    if (data.nodes.length === 0) {
      setNodes([]);
      setEdges([]);
      return;
    }

    const activeNodeSet = activeIndices
      ? new Set(activeIndices.nodeIndices)
      : null;
    const activeLinkSet = activeIndices
      ? new Set(activeIndices.linkIndices)
      : null;

    const layerGroups = new Map<number, number[]>();
    data.nodes.forEach((node, idx) => {
      if (!layerGroups.has(node.layer)) layerGroups.set(node.layer, []);
      layerGroups.get(node.layer)!.push(idx);
    });

    for (const [, indices] of layerGroups) {
      indices.sort((a, b) => {
        const at = data.nodes[a].totalDownload + data.nodes[a].totalUpload;
        const bt = data.nodes[b].totalDownload + data.nodes[b].totalUpload;
        return bt - at;
      });
    }

    const positions = new Map<number, { x: number; y: number }>();

    if (activeNodeSet && !showAll) {
      const activeByLayer = new Map<number, number[]>();
      for (const nodeIdx of activeIndices!.nodeIndices) {
        const layer = data.nodes[nodeIdx].layer;
        if (!activeByLayer.has(layer)) activeByLayer.set(layer, []);
        activeByLayer.get(layer)!.push(nodeIdx);
      }

      for (const [layer, indices] of activeByLayer) {
        const totalHeight = indices.length * NODE_HEIGHT;
        indices.forEach((nodeIdx, posInLayer) => {
          positions.set(nodeIdx, {
            x: layer * COLUMN_WIDTH,
            y: posInLayer * NODE_HEIGHT - totalHeight / 2 + NODE_HEIGHT / 2,
          });
        });
      }

      let maxActiveY = 0;
      for (const pos of positions.values()) {
        maxActiveY = Math.max(maxActiveY, pos.y);
      }

      for (const [layer, indices] of layerGroups) {
        const others = indices.filter((i) => !activeNodeSet.has(i));
        others.forEach((nodeIdx, posInLayer) => {
          positions.set(nodeIdx, {
            x: layer * COLUMN_WIDTH,
            y: maxActiveY + OTHER_NODES_OFFSET + posInLayer * NODE_HEIGHT,
          });
        });
      }
    } else {
      for (const [layer, indices] of layerGroups) {
        const totalHeight = indices.length * NODE_HEIGHT;
        indices.forEach((nodeIdx, posInLayer) => {
          positions.set(nodeIdx, {
            x: layer * COLUMN_WIDTH,
            y: posInLayer * NODE_HEIGHT - totalHeight / 2 + NODE_HEIGHT / 2,
          });
        });
      }
    }

    const nextNodes: Node[] = data.nodes.map((node, idx) => {
      const isDimmed =
        !showAll && activeNodeSet ? !activeNodeSet.has(idx) : false;
      const zeroTraffic =
        node._zeroTraffic ||
        (node.totalDownload === 0 && node.totalUpload === 0);
      return {
        id: String(idx),
        type: "mergedChainNode",
        position: positions.get(idx) ?? { x: node.layer * COLUMN_WIDTH, y: 0 },
        data: {
          ...node,
          dimmed: isDimmed,
          _zeroTraffic: zeroTraffic,
        },
        draggable: false,
      };
    });

    const nextEdges: Edge[] = data.links.map((link, idx) => {
      const sourceNode = data.nodes[link.source];
      const targetNode = data.nodes[link.target];
      const isDimmed =
        !showAll && activeLinkSet ? !activeLinkSet.has(idx) : false;
      const isToDirect =
        targetNode?.nodeType === "direct" || targetNode?.name === "DIRECT";
      const isToProxy = targetNode?.nodeType === "proxy";
      const isActiveInPolicy =
        showActiveOverlay &&
        !!activeChainInfo &&
        !!sourceNode &&
        !!targetNode &&
        activeChainInfo.activeLinkKeys.has(
          encodeActiveLinkKey(sourceNode.name, targetNode.name),
        );
      const zeroTraffic =
        !isActiveInPolicy &&
        (sourceNode?.totalDownload === 0 && sourceNode?.totalUpload === 0);

      return {
        id: `e-${link.source}-${link.target}-${idx}`,
        source: String(link.source),
        target: String(link.target),
        type: "mergedAnimatedFlow",
        data: {
          isToProxy,
          isToDirect,
          dimmed: isDimmed,
          _zeroTraffic: zeroTraffic,
        },
      };
    });

    setNodes(nextNodes);
    setEdges(nextEdges);

    if (flowReadyRef.current) {
      const focusNodeIds =
        !showAll && activeIndices
          ? activeIndices.nodeIndices.map((i) => ({ id: String(i) }))
          : undefined;
      requestAnimationFrame(() => {
        void fitView({
          nodes: focusNodeIds,
          padding: 0.25,
          duration: 350,
          maxZoom: 1.1,
        });
      });
    }
  }, [
    data,
    activeIndices,
    showAll,
    activeChainInfo,
    showActiveOverlay,
    setNodes,
    setEdges,
    fitView,
  ]);

  return (
    <div
      className={cn(
        "chain-flow-graph w-full rounded-lg overflow-hidden border border-border/50 bg-slate-50/70 dark:bg-slate-950/60",
        isFullscreen ? "h-[calc(100vh-8rem)]" : "h-[360px]",
      )}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        minZoom={0.25}
        maxZoom={1.5}
        proOptions={{ hideAttribution: true }}
        onInit={() => {
          flowReadyRef.current = true;
          const focusNodeIds =
            !showAll && activeIndices
              ? activeIndices.nodeIndices.map((i) => ({ id: String(i) }))
              : undefined;
          setTimeout(() => {
            void fitView({
              nodes: focusNodeIds,
              padding: 0.25,
              maxZoom: 1.1,
            });
          }, 50);
        }}
      >
        <Background
          color={isDark ? "rgba(148, 163, 184, 0.16)" : "rgba(15, 23, 42, 0.1)"}
          gap={20}
        />
        <Controls showInteractive={false}>
          <ControlButton
            onClick={onToggleFullscreen}
            title={
              isFullscreen
                ? t("traffic.rules.exitFullscreen")
                : t("traffic.rules.fullscreen")
            }
          >
            {isFullscreen ? (
              <Minimize2 className="h-3.5 w-3.5" />
            ) : (
              <Maximize2 className="h-3.5 w-3.5" />
            )}
          </ControlButton>
        </Controls>
      </ReactFlow>
    </div>
  );
}

export function UnifiedRuleChainFlow({
  selectedRule,
  activeInstanceId,
  gatewayEnabled = true,
  timeRange,
  autoRefresh = true,
}: UnifiedRuleChainFlowProps) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const [showAll, setShowAll] = useState(false);
  const [showActiveOverlay, setShowActiveOverlay] = useState(true);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const wsEnabled = autoRefresh && !!activeInstanceId;
  const { status: wsStatus } = useTrafficWebSocket({
    instance: activeInstanceId,
    range: stableTimeRange,
    minPushIntervalMs: RULE_CHAIN_FLOW_WS_MIN_PUSH_MS,
    includeSummary: false,
    includeRuleChainFlow: wsEnabled,
    enabled: wsEnabled,
    onMessage: useCallback(
      (stats: StatsSummary) => {
        if (!stats.ruleChainFlowAll) return;
        queryClient.setQueryData(
          getRuleChainFlowAllQueryKey(activeInstanceId, stableTimeRange),
          stats.ruleChainFlowAll,
        );
      },
      [activeInstanceId, stableTimeRange, queryClient],
    ),
  });

  const flowQuery = useQuery({
    queryKey: getRuleChainFlowAllQueryKey(activeInstanceId, stableTimeRange),
    queryFn: () =>
      trafficApi.getAllRuleChainFlows(activeInstanceId, stableTimeRange),
    enabled: !!activeInstanceId && (!wsEnabled || wsStatus !== "connected"),
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
  });

  // 只读 gateway 接口（10s 缓存）用于高亮当前活跃策略链，仅对启用中的实例查询
  const gwProvidersQuery = useQuery({
    queryKey: ["gateway", "providers", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayProviders(activeInstanceId!),
    enabled: !!activeInstanceId && gatewayEnabled,
    staleTime: 60_000,
    retry: false,
  });
  const gwProxiesQuery = useQuery({
    queryKey: ["gateway", "proxies", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayProxies(activeInstanceId!),
    enabled: !!activeInstanceId && gatewayEnabled,
    staleTime: 60_000,
    retry: false,
  });
  const gwRulesQuery = useQuery({
    queryKey: ["gateway", "rules", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayRules(activeInstanceId!),
    enabled: !!activeInstanceId && gatewayEnabled,
    staleTime: 60_000,
    retry: false,
  });

  const activeChainInfo = useMemo(() => {
    if (!gwProvidersQuery.data || !gwRulesQuery.data) return null;
    return resolveActiveChains(
      gwProvidersQuery.data,
      gwRulesQuery.data,
      gwProxiesQuery.data,
    );
  }, [gwProvidersQuery.data, gwRulesQuery.data, gwProxiesQuery.data]);

  const flowData: AllChainFlowData = useMemo(() => {
    const raw: RuleChainFlowAll | undefined = flowQuery.data;
    if (!raw || !raw.nodes) {
      return { nodes: [], links: [], rulePaths: {}, maxLayer: 0 };
    }
    return {
      nodes: raw.nodes.map((n) => ({
        ...n,
        nodeType: n.name === "DIRECT" ? "direct" : n.nodeType,
      })),
      links: raw.links ?? [],
      rulePaths: raw.rulePaths ?? {},
      maxLayer: raw.maxLayer ?? 0,
    };
  }, [flowQuery.data]);

  return (
    <Card
      className={cn(
        "border-border/50",
        isFullscreen &&
          "fixed inset-4 z-50 bg-background shadow-2xl overflow-auto",
      )}
    >
      <CardHeader className="pb-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-sm font-semibold text-muted-foreground uppercase tracking-wider flex items-center gap-2">
            <Workflow className="h-4 w-4 text-primary" />
            {t("traffic.rules.chainFlow")}
            {selectedRule && !showAll && (
              <span className="text-xs font-normal normal-case text-foreground">
                · {selectedRule}
              </span>
            )}
          </CardTitle>

          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant={showAll ? "default" : "outline"}
              className="h-7 text-xs gap-1.5"
              onClick={() => setShowAll((prev) => !prev)}
            >
              <Eye className="h-3.5 w-3.5" />
              {t("traffic.rules.showAll")}
            </Button>
            {activeChainInfo && (
              <Button
                type="button"
                size="sm"
                variant={showActiveOverlay ? "secondary" : "outline"}
                className="h-7 text-xs gap-1.5"
                onClick={() => setShowActiveOverlay((prev) => !prev)}
              >
                <Activity className="h-3.5 w-3.5" />
                {t("traffic.rules.activePolicy")}
              </Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {flowQuery.isLoading && flowData.nodes.length === 0 ? (
          <div className="h-[360px] flex items-center justify-center text-sm text-muted-foreground gap-2">
            <Loader2 className="h-4 w-4 animate-spin" />
            {t("traffic.rules.loadingChainFlow")}
          </div>
        ) : flowQuery.isError && flowData.nodes.length === 0 ? (
          <div className="h-[240px] flex flex-col items-center justify-center gap-2 text-sm text-muted-foreground">
            <p>{t("traffic.rules.chainFlowError")}</p>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void flowQuery.refetch()}
            >
              {t("traffic.rules.chainFlowRetry")}
            </Button>
          </div>
        ) : flowData.nodes.length === 0 ? (
          <div className="h-[200px] flex items-center justify-center text-sm text-muted-foreground rounded-lg border border-dashed border-border/60">
            {t("traffic.rules.noTrafficRecord")}
          </div>
        ) : (
          <ReactFlowProvider>
            <FlowRenderer
              data={flowData}
              selectedRule={selectedRule}
              showAll={showAll}
              activeChainInfo={activeChainInfo}
              showActiveOverlay={showActiveOverlay}
              isFullscreen={isFullscreen}
              onToggleFullscreen={() => setIsFullscreen((prev) => !prev)}
            />
          </ReactFlowProvider>
        )}
      </CardContent>
    </Card>
  );
}
