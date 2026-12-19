/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/rules/rule-chain-flow.tsx
 * Adapted for ohmynet:
 *   - Uses react-i18next, ThemeProvider, trafficApi, and useTrafficWebSocket
 *   - Queries read-only /api/mihomo/instances/{id}/gateway/* only when gatewayEnabled
 *   - Falls back to server ruleChainFlowAll when gateway is disabled/unreachable
 */


import { memo, useCallback, useEffect, useMemo, useRef } from "react";
import {
  Background,
  ControlButton,
  Controls,
  Handle,
  Position,
  ReactFlow,
  getStraightPath,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
} from "@xyflow/react";
import { Layers, Maximize2, Minimize2, Server, Workflow } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useTheme } from "@/components/providers/theme-provider";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import {
  areStringArraysEqual,
  COLUMN_WIDTH,
  computeStructureKey,
  NODE_HEIGHT,
  OTHER_NODES_OFFSET,
  type AllChainFlowData,
  type MergedChainNode,
} from "./rule-chain-graph";

// ---------- Custom Edge ----------

const MergedAnimatedFlowEdge = memo(
  function MergedAnimatedFlowEdge({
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
          showAll?: boolean;
          _zeroTraffic?: boolean;
        }
      | undefined;
    const isToProxy = edgeData?.isToProxy;
    const isToDirect = edgeData?.isToDirect;
    const dimmed = edgeData?.dimmed;
    const zeroTraffic = edgeData?._zeroTraffic;
    const [edgePath] = getStraightPath({ sourceX, sourceY, targetX, targetY });

    // Color logic: DIRECT = orange, PROXY = emerald, others = indigo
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
    const motionDuration = "2s";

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
                dur={motionDuration}
                repeatCount="indefinite"
                path={edgePath}
              />
            </circle>
            <circle r={2.5} fill={dotColor} opacity={0.6}>
              <animateMotion
                dur={motionDuration}
                repeatCount="indefinite"
                begin="-0.67s"
                path={edgePath}
              />
            </circle>
            <circle r={2} fill={dotColor} opacity={0.4}>
              <animateMotion
                dur={motionDuration}
                repeatCount="indefinite"
                begin="-1.33s"
                path={edgePath}
              />
            </circle>
          </>
        )}
      </g>
    );
  },
  (prev, next) => {
    if (prev.sourceX !== next.sourceX || prev.sourceY !== next.sourceY)
      return false;
    if (prev.targetX !== next.targetX || prev.targetY !== next.targetY)
      return false;
    const pd = prev.data as Record<string, unknown> | undefined;
    const nd = next.data as Record<string, unknown> | undefined;
    if (pd?.isToProxy !== nd?.isToProxy) return false;
    if (pd?.isToDirect !== nd?.isToDirect) return false;
    if (pd?.dimmed !== nd?.dimmed) return false;
    if (pd?.showAll !== nd?.showAll) return false;
    if (pd?._zeroTraffic !== nd?._zeroTraffic) return false;
    return true;
  },
);

// ---------- Custom Node ----------

const MergedChainNodeComponent = memo(
  function MergedChainNodeComponent({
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

    // PROXY node - emerald theme with PROXY badge
    if (data.nodeType === "proxy") {
      return (
        <div className="relative" style={wrapStyle}>
          <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-2 py-0.5 rounded-full bg-emerald-500 text-white text-[9px] font-semibold tracking-wider z-10 shadow-sm">
            PROXY
          </div>
          <div className="relative px-5 py-3.5 rounded-xl border border-emerald-400/50 bg-gradient-to-br from-emerald-50 to-teal-50/50 dark:from-emerald-500/15 dark:to-emerald-500/5 min-w-[170px] shadow-md shadow-emerald-500/10 ring-1 ring-emerald-500/10">
            <Handle
              type="target"
              position={Position.Left}
              className="!w-2.5 !h-2.5 !bg-emerald-400 !border-emerald-500"
            />
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-7 h-7 rounded-lg flex items-center justify-center text-white bg-gradient-to-br from-emerald-400 to-emerald-600 shadow-sm">
                <Server className="h-4 w-4" />
              </div>
              <span
                className="text-xs font-semibold truncate flex-1 text-emerald-800 dark:text-emerald-200 max-w-[120px]"
                title={data.name}
              >
                {data.name}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px] tabular-nums">
              <span className="text-emerald-600 dark:text-emerald-400">
                ↓ {formatBytes(data.totalDownload)}
              </span>
              <span className="text-emerald-500/70 dark:text-emerald-400/60">
                ↑ {formatBytes(data.totalUpload)}
              </span>
            </div>
          </div>
        </div>
      );
    }

    // Rule node - violet theme with connection count badge
    if (data.nodeType === "rule") {
      return (
        <div className="relative" style={wrapStyle}>
          <div className="relative px-5 py-3.5 rounded-xl border border-violet-300/50 dark:border-violet-500/30 bg-gradient-to-br from-violet-50 to-white dark:from-violet-500/15 dark:to-violet-900/20 min-w-[170px] shadow-sm">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-7 h-7 rounded-lg flex items-center justify-center text-white bg-violet-500 shadow-sm">
                <Workflow className="h-4 w-4" />
              </div>
              <span
                className="text-xs font-medium truncate flex-1 max-w-[120px]"
                title={data.name}
              >
                {data.name}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-muted-foreground tabular-nums">
              <span className="text-blue-500">
                ↓ {formatBytes(data.totalDownload)}
              </span>
              <span className="text-purple-500">
                ↑ {formatBytes(data.totalUpload)}
              </span>
            </div>
            <div className="absolute -top-2.5 -right-2.5 px-1.5 py-0.5 rounded-full bg-violet-500 text-white text-[10px] font-medium shadow-sm tabular-nums">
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

    // DIRECT node - orange/amber theme (treated as exit node like PROXY)
    if (data.nodeType === "direct") {
      return (
        <div className="relative" style={wrapStyle}>
          <div className="absolute -top-3 left-1/2 -translate-x-1/2 px-2 py-0.5 rounded-full bg-orange-500 text-white text-[9px] font-semibold tracking-wider z-10 shadow-sm">
            DIRECT
          </div>
          <div className="relative px-5 py-3.5 rounded-xl border border-orange-400/50 bg-gradient-to-br from-orange-50 to-amber-50/50 dark:from-orange-500/15 dark:to-orange-500/5 min-w-[170px] shadow-md shadow-orange-500/10 ring-1 ring-orange-500/10">
            <Handle
              type="target"
              position={Position.Left}
              className="!w-2.5 !h-2.5 !bg-orange-400 !border-orange-500"
            />
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-7 h-7 rounded-lg flex items-center justify-center text-white bg-gradient-to-br from-orange-400 to-orange-600 shadow-sm">
                <Server className="h-4 w-4" />
              </div>
              <span
                className="text-xs font-semibold truncate flex-1 text-orange-800 dark:text-orange-200 max-w-[120px]"
                title={data.name}
              >
                {data.name}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px] tabular-nums">
              <span className="text-orange-600 dark:text-orange-400">
                ↓ {formatBytes(data.totalDownload)}
              </span>
              <span className="text-orange-500/70 dark:text-orange-400/60">
                ↑ {formatBytes(data.totalUpload)}
              </span>
            </div>
          </div>
        </div>
      );
    }

    // Group node - blue/indigo theme
    return (
      <div className="relative" style={wrapStyle}>
        <div className="relative px-5 py-3.5 rounded-xl border border-blue-300/40 dark:border-blue-500/30 bg-gradient-to-br from-blue-50/80 to-white dark:from-blue-500/15 dark:to-blue-900/20 min-w-[170px] shadow-sm">
          <Handle
            type="target"
            position={Position.Left}
            className="!w-2 !h-2 !bg-indigo-300 !border-indigo-400"
          />
          <div className="flex items-center gap-2.5 mb-2">
            <div className="w-7 h-7 rounded-lg flex items-center justify-center text-white bg-blue-500 shadow-sm">
              <Layers className="h-4 w-4" />
            </div>
            <span
              className="text-xs font-medium truncate flex-1 max-w-[120px]"
              title={data.name}
            >
              {data.name}
            </span>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-muted-foreground tabular-nums">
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
  },
  (prev, next) => {
    const pd = prev.data;
    const nd = next.data;
    return (
      pd.name === nd.name &&
      pd.nodeType === nd.nodeType &&
      pd.totalUpload === nd.totalUpload &&
      pd.totalDownload === nd.totalDownload &&
      pd.totalConnections === nd.totalConnections &&
      pd._zeroTraffic === nd._zeroTraffic &&
      pd.dimmed === nd.dimmed
    );
  },
);

// ---------- Registered types ----------

const nodeTypes = { mergedChainNode: MergedChainNodeComponent };
const edgeTypes = { mergedAnimatedFlow: MergedAnimatedFlowEdge };


// ---------- Inner renderer ----------

function FlowRenderer({
  data,
  selectedRule,
  showAll,
  isFullscreen,
  onToggleFullscreen,
}: {
  data: AllChainFlowData;
  selectedRule: string | null;
  showAll: boolean;
  isFullscreen: boolean;
  onToggleFullscreen: () => void;
}) {
  const { fitView } = useReactFlow();
  const { resolvedTheme } = useTheme();
  const { t } = useTranslation();
  const isDark = resolvedTheme === "dark";
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const isFirstRender = useRef(true);
  const reactFlowReady = useRef(false);
  const pendingFitViewRef = useRef<(() => void) | null>(null);
  const prevStructureKeyRef = useRef<string>("");
  const prevSelectedRuleRef = useRef<string | null>(null);
  const prevShowAllRef = useRef<boolean>(false);

  const activeIndices = useMemo(() => {
    if (!selectedRule || !data.rulePaths[selectedRule]) return null;
    return data.rulePaths[selectedRule];
  }, [selectedRule, data]);

  const structureKey = useMemo(() => computeStructureKey(data), [data]);

  useEffect(() => {
    if (data.nodes.length === 0) {
      setNodes([]);
      setEdges([]);
      return;
    }

    const isDataOnlyUpdate =
      structureKey === prevStructureKeyRef.current &&
      selectedRule === prevSelectedRuleRef.current &&
      showAll === prevShowAllRef.current &&
      !isFirstRender.current;

    prevStructureKeyRef.current = structureKey;
    prevSelectedRuleRef.current = selectedRule;
    prevShowAllRef.current = showAll;

    if (isDataOnlyUpdate) {
      const activeNodeSet = activeIndices
        ? new Set(activeIndices.nodeIndices)
        : null;
      setNodes((prev) => {
        let changed = false;
        const next = prev.map((node) => {
          const idx = Number(node.id);
          const freshNode = data.nodes[idx];
          if (!freshNode) return node;
          const dimmed = activeNodeSet ? !activeNodeSet.has(idx) : false;
          const prevData = node.data as unknown as MergedChainNode & {
            dimmed?: boolean;
          };
          if (
            prevData.name === freshNode.name &&
            prevData.layer === freshNode.layer &&
            prevData.nodeType === freshNode.nodeType &&
            prevData.totalUpload === freshNode.totalUpload &&
            prevData.totalDownload === freshNode.totalDownload &&
            prevData.totalConnections === freshNode.totalConnections &&
            prevData._zeroTraffic === !!freshNode._zeroTraffic &&
            prevData.dimmed === dimmed &&
            areStringArraysEqual(prevData.rules, freshNode.rules)
          ) {
            return node;
          }
          changed = true;
          return {
            ...node,
            data: {
              ...freshNode,
              dimmed,
              _zeroTraffic: !!freshNode._zeroTraffic,
            },
          };
        });
        return changed ? next : prev;
      });
      return;
    }

    const activeNodeSet = activeIndices
      ? new Set(activeIndices.nodeIndices)
      : null;

    const layerGroups = new Map<number, number[]>();
    data.nodes.forEach((node, idx) => {
      if (!layerGroups.has(node.layer)) layerGroups.set(node.layer, []);
      layerGroups.get(node.layer)!.push(idx);
    });

    const directLinkNodeIndices = new Set<number>();
    const directIsDirectPolicy = new Set<number>();
    for (const link of data.links) {
      const sourceNode = data.nodes[link.source];
      const targetNode = data.nodes[link.target];
      if (
        sourceNode?.nodeType === "rule" &&
        (targetNode?.nodeType === "proxy" || targetNode?.nodeType === "direct")
      ) {
        directLinkNodeIndices.add(link.source);
        directLinkNodeIndices.add(link.target);
        if (targetNode?.name === "DIRECT" || targetNode?.nodeType === "direct") {
          directIsDirectPolicy.add(link.source);
          directIsDirectPolicy.add(link.target);
        }
      }
    }

    // Sort order: rule direct (top) -> normal (middle) -> DIRECT (bottom)
    function getNodeSortPriority(idx: number): number {
      const isDirectLink = directLinkNodeIndices.has(idx);
      const isDirectPolicy = directIsDirectPolicy.has(idx);
      if (isDirectPolicy) return 2;
      if (isDirectLink) return 0;
      return 1;
    }

    for (const [, indices] of layerGroups) {
      indices.sort((a, b) => {
        const aPriority = getNodeSortPriority(a);
        const bPriority = getNodeSortPriority(b);
        if (aPriority !== bPriority) {
          return aPriority - bPriority;
        }
        const at = data.nodes[a].totalUpload + data.nodes[a].totalDownload;
        const bt = data.nodes[b].totalUpload + data.nodes[b].totalDownload;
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
        indices.sort((a, b) => {
          const aPriority = getNodeSortPriority(a);
          const bPriority = getNodeSortPriority(b);
          if (aPriority !== bPriority) {
            return aPriority - bPriority;
          }
          const at = data.nodes[a].totalUpload + data.nodes[a].totalDownload;
          const bt = data.nodes[b].totalUpload + data.nodes[b].totalDownload;
          return bt - at;
        });
        const count = indices.length;
        const totalHeight = count * NODE_HEIGHT;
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
        const layerHeight = indices.length * NODE_HEIGHT;
        indices.forEach((nodeIdx, posInLayer) => {
          positions.set(nodeIdx, {
            x: layer * COLUMN_WIDTH,
            y: posInLayer * NODE_HEIGHT - layerHeight / 2,
          });
        });
      }
    }

    const flowNodes: Node[] = data.nodes.map((node, idx) => ({
      id: String(idx),
      type: "mergedChainNode",
      position: positions.get(idx) || { x: 0, y: 0 },
      data: {
        ...node,
        dimmed: activeNodeSet ? !activeNodeSet.has(idx) : false,
        _zeroTraffic: !!node._zeroTraffic,
      },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
    }));

    const activeLinkSet = activeIndices
      ? new Set(activeIndices.linkIndices)
      : null;
    const flowEdges: Edge[] = data.links.map((link, idx) => {
      const targetNode = data.nodes[link.target];
      const sourceNode = data.nodes[link.source];
      const isToProxy = targetNode?.nodeType === "proxy";
      const isToDirect = targetNode?.nodeType === "direct";
      const isDimmed = activeLinkSet ? !activeLinkSet.has(idx) : false;
      const isZeroTraffic = !!(
        sourceNode?._zeroTraffic || targetNode?._zeroTraffic
      );
      return {
        id: `e-${link.source}-${link.target}`,
        source: String(link.source),
        target: String(link.target),
        type: "mergedAnimatedFlow",
        data: {
          isToProxy,
          isToDirect,
          dimmed: isDimmed,
          showAll,
          _zeroTraffic: isZeroTraffic,
        },
      };
    });

    setNodes(flowNodes);
    setEdges(flowEdges);

    const duration = isFirstRender.current ? 0 : 400;
    isFirstRender.current = false;

    // @xyflow/react v13 treats numeric padding as px and string "%" as per-side viewport %.
    // Explicit px padding (extra top headroom for -top-3 PROXY/DIRECT badges) with maxZoom
    // keeps rendered card sizes aligned with neko-master (~170-195px) without clipping badges.
    const fitPadding = {
      top: "28px",
      bottom: "20px",
      left: "32px",
      right: "32px",
    } as const;
    const doFitView = () => {
      if (showAll || !activeIndices) {
        fitView({ duration, padding: fitPadding, maxZoom: 1.15 });
      } else {
        fitView({
          nodes: activeIndices.nodeIndices.map((i) => ({ id: String(i) })),
          duration,
          padding: fitPadding,
          maxZoom: 1.15,
        });
      }
    };

    if (!reactFlowReady.current) {
      pendingFitViewRef.current = doFitView;
      return;
    }

    let raf1 = 0;
    let raf2 = 0;
    raf1 = requestAnimationFrame(() => {
      raf2 = requestAnimationFrame(() => {
        doFitView();
      });
    });

    return () => {
      cancelAnimationFrame(raf1);
      cancelAnimationFrame(raf2);
    };
  }, [
    data,
    selectedRule,
    activeIndices,
    showAll,
    structureKey,
    setNodes,
    setEdges,
    fitView,
  ]);

  const initRafCancelRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      initRafCancelRef.current?.();
      initRafCancelRef.current = null;
    };
  }, []);

  const handleInit = useCallback(() => {
    reactFlowReady.current = true;
    if (pendingFitViewRef.current) {
      const pending = pendingFitViewRef.current;
      pendingFitViewRef.current = null;
      initRafCancelRef.current?.();
      let raf1 = 0;
      let raf2 = 0;
      raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => {
          pending();
        });
      });
      initRafCancelRef.current = () => {
        cancelAnimationFrame(raf1);
        cancelAnimationFrame(raf2);
      };
    }
  }, []);

  useEffect(() => {
    if (!reactFlowReady.current) return;
    const fitPadding = {
      top: "28px",
      bottom: "20px",
      left: "32px",
      right: "32px",
    } as const;
    const doFitView = () => {
      if (showAll || !activeIndices) {
        fitView({ duration: 300, padding: fitPadding, maxZoom: 1.15 });
      } else {
        fitView({
          nodes: activeIndices.nodeIndices.map((i) => ({ id: String(i) })),
          duration: 300,
          padding: fitPadding,
          maxZoom: 1.15,
        });
      }
    };
    let raf1 = 0;
    let raf2 = 0;
    raf1 = requestAnimationFrame(() => {
      raf2 = requestAnimationFrame(() => {
        doFitView();
      });
    });
    return () => {
      cancelAnimationFrame(raf1);
      cancelAnimationFrame(raf2);
    };
  }, [isFullscreen, showAll, activeIndices, fitView]);

  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onInit={handleInit}
      attributionPosition="bottom-right"
      nodesDraggable={false}
      nodesConnectable={false}
      edgesFocusable={false}
      zoomOnScroll={true}
      panOnScroll={false}
      zoomOnDoubleClick={true}
      className={cn("chain-flow-graph", isDark && "dark")}
    >
      <Background color={isDark ? "#374151" : "#e5e7eb"} gap={20} size={1} />
      <Controls showInteractive={false} showFitView={false}>
        <ControlButton
          onClick={onToggleFullscreen}
          title={
            isFullscreen
              ? t("traffic.rules.exitFullscreen")
              : t("traffic.rules.fullscreen")
          }
        >
          {isFullscreen ? (
            <Minimize2 className="h-4 w-4" />
          ) : (
            <Maximize2 className="h-4 w-4" />
          )}
        </ControlButton>
      </Controls>
    </ReactFlow>
  );
}

export const MemoizedFlowRenderer = memo(FlowRenderer);

