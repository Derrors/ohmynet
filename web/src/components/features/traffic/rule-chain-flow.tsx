/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/rules/rule-chain-flow.tsx
 * Adapted for ohmynet:
 *   - Uses react-i18next, ThemeProvider, trafficApi, and useTrafficWebSocket
 *   - Queries read-only /api/mihomo/instances/{id}/gateway/* only when gatewayEnabled
 *   - Falls back to server ruleChainFlowAll when gateway is disabled/unreachable
 */

import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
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
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useTheme } from "@/components/providers/theme-provider";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { formatApiError } from "@/lib/format-api-error";
import { trafficApi } from "@/lib/traffic-api";
import { useSharedTrafficWsSubscription } from "@/lib/traffic-context";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  encodeActiveLinkKey,
  resolveActiveChains,
  type ActiveChainInfo,
} from "@/lib/active-chain";
import { QUERY_CONFIG } from "@/lib/query-config";
import type {
  RuleChainFlowAll,
  RuleChainFlowNode,
  StatsSummary,
  TimeRange,
} from "@/lib/traffic-types";

// ---------- Types ----------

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

// ---------- Layout constants ----------

const COLUMN_WIDTH = 280;
const NODE_HEIGHT = 95;
const OTHER_NODES_OFFSET = 130;
const COMMIT_THROTTLE_MS = 5000;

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

// ---------- Structure fingerprint & equality helpers ----------

function computeStructureKey(data: AllChainFlowData): string {
  const nodeNames = data.nodes.map((n) => n.name).join("|");
  const linkKeys = data.links.map((l) => `${l.source}-${l.target}`).join("|");
  return `${nodeNames}::${linkKeys}`;
}

function areStringArraysEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function areNumberArraysEqual(a: number[], b: number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function areRulePathsEqual(
  a: AllChainFlowData["rulePaths"],
  b: AllChainFlowData["rulePaths"],
): boolean {
  const aKeys = Object.keys(a);
  const bKeys = Object.keys(b);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    const ap = a[key];
    const bp = b[key];
    if (!bp) return false;
    if (
      !areNumberArraysEqual(ap.nodeIndices, bp.nodeIndices) ||
      !areNumberArraysEqual(ap.linkIndices, bp.linkIndices)
    ) {
      return false;
    }
  }
  return true;
}

function areChainFlowDataEqual(
  a: AllChainFlowData,
  b: AllChainFlowData,
): boolean {
  if (
    a.maxLayer !== b.maxLayer ||
    a.nodes.length !== b.nodes.length ||
    a.links.length !== b.links.length
  ) {
    return false;
  }

  for (let i = 0; i < a.nodes.length; i++) {
    const an = a.nodes[i];
    const bn = b.nodes[i];
    if (
      an.name !== bn.name ||
      an.layer !== bn.layer ||
      an.nodeType !== bn.nodeType ||
      an.totalUpload !== bn.totalUpload ||
      an.totalDownload !== bn.totalDownload ||
      an.totalConnections !== bn.totalConnections ||
      !!an._zeroTraffic !== !!bn._zeroTraffic ||
      !areStringArraysEqual(an.rules, bn.rules)
    ) {
      return false;
    }
  }

  for (let i = 0; i < a.links.length; i++) {
    const al = a.links[i];
    const bl = b.links[i];
    if (
      al.source !== bl.source ||
      al.target !== bl.target ||
      !areStringArraysEqual(al.rules, bl.rules)
    ) {
      return false;
    }
  }

  return areRulePathsEqual(a.rulePaths, b.rulePaths);
}

function sortStringArray(values: string[]): string[] {
  return [...values].sort((a, b) => a.localeCompare(b));
}

function nodeTypeRank(type: MergedChainNode["nodeType"]): number {
  if (type === "rule") return 0;
  if (type === "group") return 1;
  return 2;
}

function normalizeChainFlowData(input: RuleChainFlowAll): AllChainFlowData {
  const indexedNodes = (input.nodes ?? []).map((node, index) => ({
    node: node as MergedChainNode,
    index,
  }));
  indexedNodes.sort((a, b) => {
    if (a.node.layer !== b.node.layer) return a.node.layer - b.node.layer;
    const typeDiff =
      nodeTypeRank(a.node.nodeType) - nodeTypeRank(b.node.nodeType);
    if (typeDiff !== 0) return typeDiff;
    return a.node.name.localeCompare(b.node.name);
  });

  const oldNodeIndexToNew = new Map<number, number>();
  const nodes: MergedChainNode[] = indexedNodes.map((item, nextIndex) => {
    oldNodeIndexToNew.set(item.index, nextIndex);
    return {
      ...item.node,
      rules: sortStringArray(item.node.rules ?? []),
      _zeroTraffic: !!item.node._zeroTraffic,
    };
  });

  const indexedLinks = (input.links ?? [])
    .map((link, index) => {
      const source = oldNodeIndexToNew.get(link.source);
      const target = oldNodeIndexToNew.get(link.target);
      if (source === undefined || target === undefined) return null;
      return {
        index,
        link: {
          source,
          target,
          rules: sortStringArray(link.rules ?? []),
        },
      };
    })
    .filter(
      (
        item,
      ): item is {
        index: number;
        link: { source: number; target: number; rules: string[] };
      } => !!item,
    );

  indexedLinks.sort((a, b) => {
    if (a.link.source !== b.link.source) return a.link.source - b.link.source;
    if (a.link.target !== b.link.target) return a.link.target - b.link.target;
    return a.link.rules.join("|").localeCompare(b.link.rules.join("|"));
  });

  const oldLinkIndexToNew = new Map<number, number>();
  const links = indexedLinks.map((item, nextIndex) => {
    oldLinkIndexToNew.set(item.index, nextIndex);
    return item.link;
  });

  const rulePaths: Record<
    string,
    { nodeIndices: number[]; linkIndices: number[] }
  > = {};
  const inputRulePaths = input.rulePaths ?? {};
  const ruleNames = Object.keys(inputRulePaths).sort((a, b) =>
    a.localeCompare(b),
  );
  for (const ruleName of ruleNames) {
    const path = inputRulePaths[ruleName];
    const nodeIndices = (path.nodeIndices ?? [])
      .map((oldIndex) => oldNodeIndexToNew.get(oldIndex))
      .filter((value): value is number => value !== undefined);
    const linkIndices = (path.linkIndices ?? [])
      .map((oldIndex) => oldLinkIndexToNew.get(oldIndex))
      .filter((value): value is number => value !== undefined);
    rulePaths[ruleName] = { nodeIndices, linkIndices };
  }

  const maxLayer = nodes.reduce((max, node) => Math.max(max, node.layer), 0);
  return { nodes, links, rulePaths, maxLayer };
}

function alignExitNodes(input: AllChainFlowData): AllChainFlowData {
  let maxLayer = 0;
  for (const n of input.nodes) {
    if (n.layer > maxLayer) maxLayer = n.layer;
  }
  if (maxLayer < 2) maxLayer = 2;

  const nodes = input.nodes.map((n) => {
    const nodeType = n.name === "DIRECT" ? ("direct" as const) : n.nodeType;
    return {
      ...n,
      nodeType,
      layer:
        nodeType === "proxy" || nodeType === "direct" ? maxLayer : n.layer,
    };
  });
  return {
    ...input,
    nodes,
    maxLayer,
  };
}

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

const MemoizedFlowRenderer = memo(FlowRenderer);

// ---------- Main component ----------

function UnifiedRuleChainFlowInner({
  selectedRule,
  activeInstanceId,
  gatewayEnabled = false,
  timeRange,
  autoRefresh = true,
  visibleRuleNames,
}: UnifiedRuleChainFlowProps) {
  const { t } = useTranslation();
  const stableRange = useStableTimeRange(timeRange, { roundToMinute: true });
  const [data, setData] = useState<AllChainFlowData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [retryNonce, setRetryNonce] = useState(0);
  const [showAll, setShowAll] = useState(false);
  const [activePolicyOnly, setActivePolicyOnly] = useState(false);
  const prevRuleRef = useRef(selectedRule);
  const hasLoadedRef = useRef(false);
  const requestIdRef = useRef(0);
  const prevInstanceRef = useRef<string | undefined>(undefined);
  const flowContainerRef = useRef<HTMLDivElement | null>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const lastCommitTimeRef = useRef(0);
  const pendingDataRef = useRef<RuleChainFlowAll | null>(null);
  const throttleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const doCommit = useCallback(
    (next: RuleChainFlowAll) => {
      const normalized = normalizeChainFlowData(next);
      setData((prev) => {
        if (prev && areChainFlowDataEqual(prev, normalized)) {
          return prev;
        }
        return normalized;
      });
      hasLoadedRef.current = true;
      prevInstanceRef.current = activeInstanceId;
      setError(null);
      setLoading(false);
    },
    [activeInstanceId],
  );

  const commitChainFlowData = useCallback(
    (next: RuleChainFlowAll) => {
      const now = Date.now();
      const elapsed = now - lastCommitTimeRef.current;

      if (elapsed >= COMMIT_THROTTLE_MS) {
        lastCommitTimeRef.current = now;
        doCommit(next);
      } else {
        pendingDataRef.current = next;
        if (!throttleTimerRef.current) {
          throttleTimerRef.current = setTimeout(() => {
            throttleTimerRef.current = null;
            if (pendingDataRef.current) {
              lastCommitTimeRef.current = Date.now();
              doCommit(pendingDataRef.current);
              pendingDataRef.current = null;
            }
          }, COMMIT_THROTTLE_MS - elapsed);
        }
      }
    },
    [doCommit],
  );

  useEffect(() => {
    return () => {
      if (throttleTimerRef.current) {
        clearTimeout(throttleTimerRef.current);
      }
    };
  }, []);

  const wsEnabled = autoRefresh && !!activeInstanceId;
  const handleChainFlowMessage = useCallback(
    (stats: StatsSummary) => {
      if (!stats.ruleChainFlowAll) return;
      if (stats.instance?.id && activeInstanceId && stats.instance.id !== activeInstanceId) {
        return;
      }
      commitChainFlowData(stats.ruleChainFlowAll);
    },
    [activeInstanceId, commitChainFlowData],
  );
  const wsStatus = useSharedTrafficWsSubscription(
    "ruleChainFlow",
    wsEnabled,
    {
      includeRuleChainFlow: wsEnabled,
    },
    handleChainFlowMessage,
    {
      expectedInstance: activeInstanceId,
      expectedRange: stableRange,
    },
  );

  const useHttpFallback = !wsEnabled || wsStatus !== "connected";

  const toggleFullscreen = useCallback(async () => {
    if (typeof document === "undefined") return;
    const target = flowContainerRef.current;
    if (!target) return;

    const doc = document as Document & {
      webkitExitFullscreen?: () => Promise<void> | void;
      webkitFullscreenElement?: Element | null;
    };
    const element = target as HTMLElement & {
      webkitRequestFullscreen?: () => Promise<void> | void;
    };

    const fullscreenElement =
      doc.fullscreenElement ?? doc.webkitFullscreenElement ?? null;

    try {
      if (fullscreenElement) {
        if (doc.exitFullscreen) {
          await doc.exitFullscreen();
        } else if (doc.webkitExitFullscreen) {
          await doc.webkitExitFullscreen();
        }
        return;
      }
      if (element.requestFullscreen) {
        await element.requestFullscreen();
      } else if (element.webkitRequestFullscreen) {
        await element.webkitRequestFullscreen();
      }
    } catch {
      // ignore fullscreen denial
    }
  }, []);

  useEffect(() => {
    if (typeof document === "undefined") return;

    const handleFullscreenChange = () => {
      const doc = document as Document & {
        webkitFullscreenElement?: Element | null;
      };
      const fullscreenElement =
        doc.fullscreenElement ?? doc.webkitFullscreenElement ?? null;
      setIsFullscreen(fullscreenElement === flowContainerRef.current);
    };

    document.addEventListener("fullscreenchange", handleFullscreenChange);
    document.addEventListener(
      "webkitfullscreenchange",
      handleFullscreenChange as EventListener,
    );

    return () => {
      document.removeEventListener("fullscreenchange", handleFullscreenChange);
      document.removeEventListener(
        "webkitfullscreenchange",
        handleFullscreenChange as EventListener,
      );
    };
  }, []);

  // HTTP fallback when WebSocket is disabled or not connected
  useEffect(() => {
    if (!useHttpFallback || !activeInstanceId) {
      return;
    }

    let cancelled = false;
    const requestId = ++requestIdRef.current;
    const instanceChanged = prevInstanceRef.current !== activeInstanceId;
    const shouldShowLoading = !hasLoadedRef.current || instanceChanged;
    if (shouldShowLoading) {
      setLoading(true);
    }
    setError(null);

    async function loadFlows() {
      try {
        const result = await trafficApi.getAllRuleChainFlows(
          activeInstanceId,
          stableRange,
        );
        if (cancelled || requestId !== requestIdRef.current) return;
        commitChainFlowData(result);
      } catch (err) {
        if (cancelled || requestId !== requestIdRef.current) return;
        if (!hasLoadedRef.current) {
          setError(err);
        }
      } finally {
        if (
          shouldShowLoading &&
          !cancelled &&
          requestId === requestIdRef.current
        ) {
          setLoading(false);
        }
      }
    }

    void loadFlows();

    return () => {
      cancelled = true;
    };
  }, [
    activeInstanceId,
    stableRange,
    useHttpFallback,
    commitChainFlowData,
    retryNonce,
  ]);

  useEffect(() => {
    if (!wsEnabled) return;
    const instanceChanged = prevInstanceRef.current !== activeInstanceId;
    if (instanceChanged) {
      setLoading(true);
      setError(null);
    }
  }, [activeInstanceId, wsEnabled]);

  // Read-only gateway queries (only when instance is enabled)
  const canQueryGateway = !!activeInstanceId && gatewayEnabled;
  const gatewayProvidersQuery = useQuery({
    queryKey: ["gateway", "providers", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayProviders(activeInstanceId!),
    enabled: canQueryGateway,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
    retry: false,
  });
  const gatewayProxiesQuery = useQuery({
    queryKey: ["gateway", "proxies", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayProxies(activeInstanceId!),
    enabled: canQueryGateway,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
    retry: false,
  });
  const gatewayRulesQuery = useQuery({
    queryKey: ["gateway", "rules", activeInstanceId ?? null],
    queryFn: () => trafficApi.getGatewayRules(activeInstanceId!),
    enabled: canQueryGateway,
    staleTime: QUERY_CONFIG.STALE_TIME.DETAIL,
    retry: false,
  });

  const gatewayPending =
    canQueryGateway &&
    (gatewayProvidersQuery.isLoading || gatewayRulesQuery.isLoading);

  const activeChainInfo: ActiveChainInfo | null = useMemo(() => {
    if (!gatewayProvidersQuery.data || !gatewayRulesQuery.data) return null;
    try {
      return resolveActiveChains(
        gatewayProvidersQuery.data,
        gatewayRulesQuery.data,
        gatewayProxiesQuery.data ?? undefined,
      );
    } catch {
      return null;
    }
  }, [
    gatewayProvidersQuery.data,
    gatewayRulesQuery.data,
    gatewayProxiesQuery.data,
  ]);

  // Auto-disable showAll when selecting a different rule
  useEffect(() => {
    if (selectedRule && selectedRule !== prevRuleRef.current) {
      prevRuleRef.current = selectedRule;
      setShowAll(false);
    }
  }, [selectedRule]);

  // Filter / Merge DAG (faithful port of neko-master filteredData)
  const filteredData = useMemo((): AllChainFlowData | null => {
    if (!data) return null;
    if (!activeChainInfo && !activePolicyOnly) {
      if (gatewayPending) {
        return { nodes: [], links: [], rulePaths: {}, maxLayer: 0 };
      }
      // Graceful fallback when instance is disabled or gateway is unreachable
      return alignExitNodes(data);
    }
    if (!activeChainInfo) return alignExitNodes(data);

    const { activeNodeNames, activeLinkKeys, activeChains } = activeChainInfo;

    const keepNodeIndices = new Set<number>();
    const nodeHasTraffic = (node: MergedChainNode) =>
      node.totalUpload > 0 ||
      node.totalDownload > 0 ||
      node.totalConnections > 0;

    const normalizedRulePaths = new Map<
      string,
      { nodeIndices: number[]; linkIndices: number[] }
    >();
    for (const [key, value] of Object.entries(data.rulePaths)) {
      normalizedRulePaths.set(key.trim(), value);
    }

    data.nodes.forEach((node, idx) => {
      if (activePolicyOnly) {
        keepNodeIndices.add(idx);
        return;
      }

      if (selectedRule) {
        const exactMatch = normalizedRulePaths.get(selectedRule);
        if (exactMatch?.nodeIndices.includes(idx)) {
          keepNodeIndices.add(idx);
          return;
        }
        for (const [key, value] of normalizedRulePaths.entries()) {
          if (key.includes(selectedRule) || selectedRule.includes(key)) {
            if (value.nodeIndices.includes(idx)) {
              keepNodeIndices.add(idx);
              return;
            }
          }
        }
      }

      if (
        activeChains.size > 0 &&
        (nodeHasTraffic(node) || activeNodeNames.has(node.name))
      ) {
        if (nodeHasTraffic(node)) {
          keepNodeIndices.add(idx);
        }
      }
    });

    const newNodes: MergedChainNode[] = [];
    const nameToNewIdx = new Map<string, number>();

    for (const idx of keepNodeIndices) {
      const node = data.nodes[idx];
      nameToNewIdx.set(node.name, newNodes.length);
      const isDirect = node.name === "DIRECT";
      newNodes.push({
        ...node,
        nodeType: isDirect ? "direct" : node.nodeType,
      });
    }

    const chainsToInject = new Set<string>();
    if (activePolicyOnly) {
      if (visibleRuleNames && visibleRuleNames.size > 0) {
        for (const ruleName of visibleRuleNames) {
          if (activeChains.has(ruleName)) {
            chainsToInject.add(ruleName);
          }
        }
      } else {
        for (const ruleName of activeChains.keys()) {
          chainsToInject.add(ruleName);
        }
      }
    } else if (selectedRule && activeChains.has(selectedRule)) {
      chainsToInject.add(selectedRule);
    }

    for (const ruleName of chainsToInject) {
      const chain = activeChains.get(ruleName);
      if (!chain) continue;

      for (let i = 0; i < chain.length; i++) {
        const name = chain[i];
        if (!nameToNewIdx.has(name)) {
          const isDirect = name === "DIRECT";
          const isReject = name === "REJECT" || name === "REJECT-TINY";
          const isLastNode = i === chain.length - 1;
          const nodeType: "rule" | "group" | "proxy" | "direct" =
            i === 0
              ? "rule"
              : isDirect
                ? "direct"
                : isLastNode && !isReject
                  ? "proxy"
                  : "group";
          nameToNewIdx.set(name, newNodes.length);
          newNodes.push({
            name,
            layer: i,
            nodeType,
            totalUpload: 0,
            totalDownload: 0,
            totalConnections: 0,
            rules: [],
            _zeroTraffic: true,
          });
        }
      }
    }

    const newLinks: Array<{ source: number; target: number; rules: string[] }> =
      [];
    const linkKeySet = new Set<string>();

    data.links.forEach((link, idx) => {
      const srcNode = data.nodes[link.source];
      const tgtNode = data.nodes[link.target];
      if (!srcNode || !tgtNode) return;

      const newSrc = nameToNewIdx.get(srcNode.name);
      const newTgt = nameToNewIdx.get(tgtNode.name);

      if (newSrc !== undefined && newTgt !== undefined) {
        const isRuleLink = srcNode.nodeType === "rule";

        let isServerKnownLink = false;
        if (selectedRule) {
          isServerKnownLink =
            normalizedRulePaths.get(selectedRule)?.linkIndices?.includes(idx) ??
            false;
          if (!isServerKnownLink) {
            for (const [key, value] of normalizedRulePaths.entries()) {
              if (key.includes(selectedRule) || selectedRule.includes(key)) {
                if (value.linkIndices?.includes(idx)) {
                  isServerKnownLink = true;
                  break;
                }
              }
            }
          }
        }

        const shouldKeepLink =
          activePolicyOnly ||
          isRuleLink ||
          isServerKnownLink ||
          activeLinkKeys.has(encodeActiveLinkKey(srcNode.name, tgtNode.name));

        if (shouldKeepLink) {
          const key = `${newSrc}-${newTgt}`;
          if (!linkKeySet.has(key)) {
            linkKeySet.add(key);
            newLinks.push({
              source: newSrc,
              target: newTgt,
              rules: link.rules,
            });
          }
        }
      }
    });

    for (const ruleName of chainsToInject) {
      const chain = activeChains.get(ruleName);
      if (!chain) continue;

      for (let i = 0; i < chain.length - 1; i++) {
        const srcIdx = nameToNewIdx.get(chain[i]);
        const tgtIdx = nameToNewIdx.get(chain[i + 1]);
        if (srcIdx !== undefined && tgtIdx !== undefined) {
          const key = `${srcIdx}-${tgtIdx}`;
          if (!linkKeySet.has(key)) {
            linkKeySet.add(key);
            newLinks.push({ source: srcIdx, target: tgtIdx, rules: [] });
          }
        }
      }
    }

    const newRulePaths: Record<
      string,
      { nodeIndices: number[]; linkIndices: number[] }
    > = {};

    for (const [ruleName, chain] of activeChains) {
      const nodeIndices: number[] = [];
      const linkIndices: number[] = [];

      for (const name of chain) {
        const idx = nameToNewIdx.get(name);
        if (idx !== undefined) nodeIndices.push(idx);
      }

      for (let i = 0; i < chain.length - 1; i++) {
        const srcIdx = nameToNewIdx.get(chain[i]);
        const tgtIdx = nameToNewIdx.get(chain[i + 1]);
        if (srcIdx !== undefined && tgtIdx !== undefined) {
          const linkIdx = newLinks.findIndex(
            (l) => l.source === srcIdx && l.target === tgtIdx,
          );
          if (linkIdx !== -1) linkIndices.push(linkIdx);
        }
      }

      if (nodeIndices.length > 0) {
        newRulePaths[ruleName] = { nodeIndices, linkIndices };
      }
    }

    const existingSelectedPath = selectedRule
      ? newRulePaths[selectedRule]
      : null;
    const originalPath = selectedRule ? data.rulePaths[selectedRule] : null;
    const needsFullPath =
      selectedRule &&
      originalPath &&
      (!existingSelectedPath ||
        existingSelectedPath.nodeIndices.length <
          originalPath.nodeIndices.length);

    if (needsFullPath) {
      const nodeIndices: number[] = [];
      const linkIndices: number[] = [];

      for (const oldIdx of originalPath.nodeIndices) {
        const nodeName = data.nodes[oldIdx]?.name;
        if (nodeName) {
          const newIdx = nameToNewIdx.get(nodeName);
          if (newIdx !== undefined) nodeIndices.push(newIdx);
        }
      }

      for (const oldLinkIdx of originalPath.linkIndices) {
        const oldLink = data.links[oldLinkIdx];
        if (oldLink) {
          const sourceName = data.nodes[oldLink.source]?.name;
          const targetName = data.nodes[oldLink.target]?.name;
          if (sourceName && targetName) {
            const newSrcIdx = nameToNewIdx.get(sourceName);
            const newTgtIdx = nameToNewIdx.get(targetName);
            if (newSrcIdx !== undefined && newTgtIdx !== undefined) {
              const linkIdx = newLinks.findIndex(
                (l) => l.source === newSrcIdx && l.target === newTgtIdx,
              );
              if (linkIdx !== -1) linkIndices.push(linkIdx);
            }
          }
        }
      }

      if (nodeIndices.length > 0) {
        newRulePaths[selectedRule] = { nodeIndices, linkIndices };
      }
    }

    // Right-align all PROXY and DIRECT exit nodes to maxLayer >= 2
    let maxLayer = 0;
    for (const n of newNodes) {
      if (n.layer > maxLayer) maxLayer = n.layer;
    }
    if (maxLayer < 2) maxLayer = 2;

    for (const n of newNodes) {
      if (n.nodeType === "proxy" || n.nodeType === "direct") {
        n.layer = maxLayer;
      }
    }

    return {
      nodes: newNodes,
      links: newLinks,
      rulePaths: newRulePaths,
      maxLayer,
    };
  }, [
    data,
    activePolicyOnly,
    activeChainInfo,
    gatewayPending,
    selectedRule,
    visibleRuleNames,
  ]);

  const renderData = filteredData;

  const containerHeight = useMemo(() => {
    if (!renderData || renderData.nodes.length === 0) return 280;

    if (!showAll && selectedRule && renderData.rulePaths[selectedRule]) {
      const activeNodes = renderData.rulePaths[selectedRule].nodeIndices;
      const layerCounts = new Map<number, number>();
      for (const idx of activeNodes) {
        const layer = renderData.nodes[idx].layer;
        layerCounts.set(layer, (layerCounts.get(layer) || 0) + 1);
      }
      const maxActiveInLayer =
        layerCounts.size > 0 ? Math.max(...layerCounts.values()) : 1;
      return Math.max(200, maxActiveInLayer * NODE_HEIGHT + 100);
    }

    const layerCounts = new Map<number, number>();
    renderData.nodes.forEach((node) => {
      layerCounts.set(node.layer, (layerCounts.get(node.layer) || 0) + 1);
    });
    const maxNodesInLayer = Math.max(...layerCounts.values());
    return Math.min(600, Math.max(300, maxNodesInLayer * 90 + 60));
  }, [renderData, showAll, selectedRule]);

  if (loading) {
    return (
      <Card className="mb-4">
        <CardContent className="py-8">
          <div className="flex items-center justify-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span className="text-sm">{t("traffic.rules.loadingChainFlow")}</span>
          </div>
        </CardContent>
      </Card>
    );
  }

  if (error) {
    return (
      <Card className="mb-4">
        <CardContent className="py-8">
          <div className="flex flex-col items-center justify-center gap-3">
            <span className="text-sm text-muted-foreground">
              {formatApiError(t, error, {
                fallbackMessage: t("traffic.rules.chainFlowError"),
              })}
            </span>
            <Button
              variant="outline"
              size="sm"
              className="h-7 px-3 text-xs rounded-full"
              onClick={() => {
                setError(null);
                setLoading(true);
                setRetryNonce((n) => n + 1);
              }}
            >
              {t("traffic.rules.chainFlowRetry")}
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  if (!renderData || renderData.nodes.length <= 1) {
    return null;
  }

  return (
    <Card className="mb-4 overflow-hidden">
      <CardHeader className="pb-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="text-sm font-semibold flex items-center gap-2 min-w-0">
            <Workflow className="h-4 w-4 text-primary shrink-0" />
            <span className="leading-tight">{t("traffic.rules.chainFlow")}</span>
          </CardTitle>
          <div className="flex w-full sm:w-auto items-center justify-end gap-2">
            <Button
              variant="outline"
              size="sm"
              className={cn(
                "h-7 px-3 text-xs gap-1.5 rounded-full transition-colors",
                activePolicyOnly
                  ? "border-emerald-500 text-emerald-600 bg-emerald-50 hover:bg-emerald-100 dark:text-emerald-400 dark:bg-emerald-500/10 dark:hover:bg-emerald-500/20 dark:border-emerald-500/50"
                  : "hover:border-emerald-300 hover:text-emerald-600",
              )}
              onClick={() => setActivePolicyOnly(!activePolicyOnly)}
            >
              <Activity
                className={cn(
                  "h-3.5 w-3.5",
                  activePolicyOnly && "text-emerald-500",
                )}
              />
              {t("traffic.rules.activePolicy")}
            </Button>
            <Button
              variant={showAll ? "default" : "outline"}
              size="sm"
              className={cn(
                "h-7 px-3 text-xs gap-1.5 rounded-full",
                showAll && "bg-primary/90 hover:bg-primary",
              )}
              onClick={() => setShowAll(!showAll)}
            >
              <Eye className="h-3.5 w-3.5" />
              {t("traffic.rules.showAll")}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="pt-0">
        <div
          ref={flowContainerRef}
          style={{ height: isFullscreen ? "100vh" : containerHeight }}
          className={cn("relative w-full", isFullscreen && "bg-background")}
        >
          {isFullscreen && (
            <div className="absolute top-3 right-3 z-20 flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                className={cn(
                  "h-8 px-3 text-xs gap-1.5 rounded-full transition-colors bg-background/85 backdrop-blur",
                  activePolicyOnly
                    ? "border-emerald-500 text-emerald-600 bg-emerald-50 hover:bg-emerald-100 dark:text-emerald-400 dark:bg-emerald-500/10 dark:hover:bg-emerald-500/20 dark:border-emerald-500/50"
                    : "hover:border-emerald-300 hover:text-emerald-600",
                )}
                onClick={() => setActivePolicyOnly(!activePolicyOnly)}
              >
                <Activity
                  className={cn(
                    "h-3.5 w-3.5",
                    activePolicyOnly && "text-emerald-500",
                  )}
                />
                {t("traffic.rules.activePolicy")}
              </Button>
              <Button
                variant={showAll ? "default" : "outline"}
                size="sm"
                className={cn(
                  "h-8 px-3 text-xs gap-1.5 rounded-full bg-background/85 backdrop-blur",
                  showAll && "bg-primary/90 hover:bg-primary",
                )}
                onClick={() => setShowAll(!showAll)}
              >
                <Eye className="h-3.5 w-3.5" />
                {t("traffic.rules.showAll")}
              </Button>
            </div>
          )}
          <ReactFlowProvider>
            <MemoizedFlowRenderer
              data={renderData}
              selectedRule={showAll ? null : selectedRule}
              showAll={showAll}
              isFullscreen={isFullscreen}
              onToggleFullscreen={toggleFullscreen}
            />
          </ReactFlowProvider>
        </div>
      </CardContent>
    </Card>
  );
}

export const UnifiedRuleChainFlow = memo(
  UnifiedRuleChainFlowInner,
  (prev, next) =>
    prev.selectedRule === next.selectedRule &&
    prev.activeInstanceId === next.activeInstanceId &&
    prev.gatewayEnabled === next.gatewayEnabled &&
    prev.autoRefresh === next.autoRefresh &&
    prev.timeRange?.start === next.timeRange?.start &&
    prev.timeRange?.end === next.timeRange?.end &&
    prev.visibleRuleNames === next.visibleRuleNames,
);

export { UnifiedRuleChainFlow as RuleChainFlow };
