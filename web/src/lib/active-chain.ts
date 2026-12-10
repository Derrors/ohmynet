/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Sources:
 *   - apps/web/lib/active-chain.ts
 *   - packages/shared/src/gateway-utils.ts (parseGatewayRule / parseSurgeRule)
 */

import type {
  GatewayProvidersResponse,
  GatewayProxiesResponse,
  GatewayRulesResponse,
} from "./traffic-types";

export function parseSurgeRule(
  raw: string,
): { type: string; payload: string; policy: string } | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;
  const parts = trimmed.split(",").map((p) => p.trim());
  if (parts.length < 2) return null;

  const type = parts[0];
  const unquote = (str: string) => str?.replace(/^["']|["']$/g, "") || "";

  if (type === "FINAL") {
    return {
      type: "MATCH",
      payload: "*",
      policy: unquote(parts[1]) || "DIRECT",
    };
  }
  if (type === "GEOIP" || type === "RULE-SET") {
    return {
      type,
      payload: parts[1] || "",
      policy: unquote(parts[2]) || "DIRECT",
    };
  }
  if (parts.length >= 3) {
    return { type, payload: parts[1], policy: unquote(parts[2]) };
  }
  return { type, payload: "", policy: unquote(parts[1]) || "DIRECT" };
}

export function parseGatewayRule(
  rule: unknown,
): { payload?: string; proxy: string } | null {
  if (typeof rule === "string") {
    const parsed = parseSurgeRule(rule);
    if (!parsed) return null;
    return { payload: parsed.payload, proxy: parsed.policy };
  }
  if (typeof rule === "object" && rule !== null) {
    const r = rule as Record<string, unknown>;
    if (typeof r.proxy !== "string" || !r.proxy) return null;
    return {
      payload: typeof r.payload === "string" ? r.payload : undefined,
      proxy: r.proxy,
    };
  }
  return null;
}

export function encodeActiveLinkKey(
  sourceName: string,
  targetName: string,
): string {
  return JSON.stringify([sourceName, targetName]);
}

export interface ActiveChainInfo {
  activeNodeNames: Set<string>;
  activeLinkKeys: Set<string>;
  activeChains: Map<string, string[]>;
}

function buildGroupNowMap(
  providers: GatewayProvidersResponse,
  proxies?: GatewayProxiesResponse,
): Map<string, string> {
  const map = new Map<string, string>();

  if (providers?.providers) {
    for (const provider of Object.values(providers.providers)) {
      if (!provider.proxies) continue;
      for (const proxy of provider.proxies) {
        if (proxy.now) {
          map.set(proxy.name, proxy.now);
        }
      }
    }
  }

  if (proxies?.proxies) {
    for (const proxy of Object.values(proxies.proxies)) {
      if (proxy.now) {
        map.set(proxy.name, proxy.now);
      }
    }
  }
  return map;
}

function followChain(
  startGroup: string,
  groupNowMap: Map<string, string>,
): string[] {
  const path: string[] = [startGroup];
  const visited = new Set<string>([startGroup]);

  let current = startGroup;
  while (groupNowMap.has(current)) {
    const next = groupNowMap.get(current)!;
    if (visited.has(next)) break;
    visited.add(next);
    path.push(next);
    current = next;
  }
  return path;
}

export function resolveActiveChains(
  providers: GatewayProvidersResponse,
  rules: GatewayRulesResponse,
  proxies?: GatewayProxiesResponse,
): ActiveChainInfo {
  const groupNowMap = buildGroupNowMap(providers, proxies);

  const activeNodeNames = new Set<string>();
  const activeLinkKeys = new Set<string>();
  const activeChains = new Map<string, string[]>();

  const processChainRecursive = (startNode: string) => {
    if (activeChains.has(startNode)) return activeChains.get(startNode)!;

    const chain = followChain(startNode, groupNowMap);
    activeChains.set(startNode, chain);

    for (const name of chain) {
      activeNodeNames.add(name);
    }
    for (let i = 0; i < chain.length - 1; i++) {
      activeLinkKeys.add(encodeActiveLinkKey(chain[i], chain[i + 1]));
    }
    return chain;
  };

  if (rules?.rules) {
    for (const rawRule of rules.rules) {
      const parsed = parseGatewayRule(rawRule);
      if (!parsed || !parsed.proxy) continue;

      const targetGroup = parsed.proxy;
      const groupChain = processChainRecursive(targetGroup);
      const ruleName = parsed.payload;

      if (ruleName) {
        const ruleChain = [ruleName, ...groupChain];
        activeChains.set(ruleName, ruleChain);
        activeNodeNames.add(ruleName);
        if (groupChain.length > 0) {
          activeLinkKeys.add(encodeActiveLinkKey(ruleName, groupChain[0]));
        }
      }
    }
  }

  return { activeNodeNames, activeLinkKeys, activeChains };
}
