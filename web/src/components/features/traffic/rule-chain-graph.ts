/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/rules/rule-chain-flow.tsx
 * Adapted for ohmynet:
 *   - Uses react-i18next, ThemeProvider, trafficApi, and useTrafficWebSocket
 *   - Queries read-only /api/mihomo/instances/{id}/gateway/* only when gatewayEnabled
 *   - Falls back to server ruleChainFlowAll when gateway is disabled/unreachable
 */


import type { RuleChainFlowAll, RuleChainFlowNode } from "@/lib/api/traffic-types";

export interface MergedChainNode extends RuleChainFlowNode {
  _zeroTraffic?: boolean;
}

export interface AllChainFlowData {
  nodes: MergedChainNode[];
  links: Array<{ source: number; target: number; rules: string[] }>;
  rulePaths: Record<string, { nodeIndices: number[]; linkIndices: number[] }>;
  maxLayer: number;
}


export const COLUMN_WIDTH = 280;
export const NODE_HEIGHT = 95;
export const OTHER_NODES_OFFSET = 130;
export const COMMIT_THROTTLE_MS = 5000;


// ---------- Structure fingerprint & equality helpers ----------

export function computeStructureKey(data: AllChainFlowData): string {
  const nodeNames = data.nodes.map((n) => n.name).join("|");
  const linkKeys = data.links.map((l) => `${l.source}-${l.target}`).join("|");
  return `${nodeNames}::${linkKeys}`;
}

export function areStringArraysEqual(a: string[], b: string[]): boolean {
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

export function areChainFlowDataEqual(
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

export function normalizeChainFlowData(input: RuleChainFlowAll): AllChainFlowData {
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

export function alignExitNodes(input: AllChainFlowData): AllChainFlowData {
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

