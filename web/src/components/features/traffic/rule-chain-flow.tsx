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
import { ReactFlowProvider } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  Eye,
  Loader2,
  Workflow,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { formatApiError } from "@/lib/format-api-error";
import { trafficApi } from "@/lib/api/traffic-api";
import {
  isMatchingTrafficWsFrame,
  type TrafficWsFrameMeta,
} from "@/lib/hooks/use-traffic-ws";
import { useSharedTrafficWsSubscription } from "@/lib/traffic-context";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import {
  encodeActiveLinkKey,
  resolveActiveChains,
  type ActiveChainInfo,
} from "@/lib/active-chain";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import type {
  RuleChainFlowAll,
  StatsSummary,
  TimeRange,
} from "@/lib/api/traffic-types";
import {
  alignExitNodes,
  areChainFlowDataEqual,
  COMMIT_THROTTLE_MS,
  NODE_HEIGHT,
  normalizeChainFlowData,
  type AllChainFlowData,
  type MergedChainNode,
} from "./rule-chain-graph";
import { MemoizedFlowRenderer } from "./rule-chain-renderer";

interface UnifiedRuleChainFlowProps {
  selectedRule: string | null;
  activeInstanceId?: string;
  gatewayEnabled?: boolean;
  timeRange?: TimeRange;
  autoRefresh?: boolean;
  visibleRuleNames?: Set<string>;
}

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

  const flowScopeKey = `${activeInstanceId ?? ""}|${stableRange?.start ?? ""}|${stableRange?.end ?? ""}`;
  const flowScopeKeyRef = useRef(flowScopeKey);
  flowScopeKeyRef.current = flowScopeKey;
  const wsVersionRef = useRef(0);
  const wsSyncedScopeRef = useRef<string | null>(null);
  const lastRetryNonceRef = useRef(retryNonce);

  useEffect(() => {
    pendingDataRef.current = null;
    if (throttleTimerRef.current) {
      clearTimeout(throttleTimerRef.current);
      throttleTimerRef.current = null;
    }
    if (wsSyncedScopeRef.current !== flowScopeKey) {
      wsSyncedScopeRef.current = null;
    }
  }, [flowScopeKey]);

  const wsEnabled = autoRefresh && !!activeInstanceId;
  const handleChainFlowMessage = useCallback(
    (stats: StatsSummary, meta: TrafficWsFrameMeta) => {
      if (!stats.ruleChainFlowAll) return;
      if (
        !isMatchingTrafficWsFrame(
          meta,
          activeInstanceId,
          stableRange,
          stats.instance?.id,
        )
      ) {
        return;
      }
      wsVersionRef.current += 1;
      wsSyncedScopeRef.current = flowScopeKeyRef.current;
      commitChainFlowData(stats.ruleChainFlowAll);
    },
    [activeInstanceId, stableRange, commitChainFlowData],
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
  const isWsLive = wsEnabled && wsStatus === "connected";
  const wasWsLiveRef = useRef(isWsLive);
  const [fallbackNonce, setFallbackNonce] = useState(0);
  const lastFallbackNonceRef = useRef(0);

  useEffect(() => {
    const wasLive = wasWsLiveRef.current;
    wasWsLiveRef.current = isWsLive;
    if (wasLive && !isWsLive) {
      // 实时 WS 由已连接退回非连接态（如普通 1006 断线或关闭自动刷新）：
      // 清除当前作用域的同步标记并触发一次 HTTP 兜底，不引入常驻轮询也不中断首帧前的在途 HTTP。
      wsSyncedScopeRef.current = null;
      setFallbackNonce((n) => n + 1);
    }
  }, [isWsLive]);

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

  // 首载、范围/实例切换、手动重试或 WS 正常断线回退时通过 HTTP 获取流向图；
  // 收到当前完整作用域的匹配 WS 帧前不停止也不忽略在途请求，匹配帧到达后由版本号保证 WS 优先。
  useEffect(() => {
    const isManualRetry = retryNonce !== lastRetryNonceRef.current;
    lastRetryNonceRef.current = retryNonce;
    const isDisconnectFallback = fallbackNonce !== lastFallbackNonceRef.current;
    lastFallbackNonceRef.current = fallbackNonce;

    if (!activeInstanceId) {
      return;
    }
    if (
      !isManualRetry &&
      !isDisconnectFallback &&
      wsSyncedScopeRef.current === flowScopeKey
    ) {
      return;
    }

    let cancelled = false;
    const requestId = ++requestIdRef.current;
    const reqScope = flowScopeKey;
    const startWsVersion = wsVersionRef.current;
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
        if (
          cancelled ||
          requestId !== requestIdRef.current ||
          reqScope !== flowScopeKeyRef.current ||
          wsVersionRef.current !== startWsVersion
        ) {
          return;
        }
        commitChainFlowData(result);
      } catch (err) {
        if (
          cancelled ||
          requestId !== requestIdRef.current ||
          reqScope !== flowScopeKeyRef.current ||
          wsVersionRef.current !== startWsVersion
        ) {
          return;
        }
        if (!hasLoadedRef.current) {
          setError(err);
        }
      } finally {
        if (
          shouldShowLoading &&
          !cancelled &&
          requestId === requestIdRef.current &&
          reqScope === flowScopeKeyRef.current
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
    flowScopeKey,
    commitChainFlowData,
    retryNonce,
    fallbackNonce,
  ]);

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
