import { describe, expect, it } from "vitest";
import {
  encodeActiveLinkKey,
  parseGatewayRule,
  parseSurgeRule,
  resolveActiveChains,
} from "./active-chain";

describe("active-chain", () => {
  it("parses Surge-style rules and object gateway rules", () => {
    expect(parseSurgeRule("DOMAIN-SUFFIX,example.com,Proxy")).toEqual({
      type: "DOMAIN-SUFFIX",
      payload: "example.com",
      policy: "Proxy",
    });
    expect(parseSurgeRule("FINAL,DIRECT")).toEqual({
      type: "MATCH",
      payload: "*",
      policy: "DIRECT",
    });
    expect(parseSurgeRule("# comment")).toBeNull();
    expect(
      parseGatewayRule({ payload: "example.com", proxy: "Auto" }),
    ).toEqual({
      payload: "example.com",
      proxy: "Auto",
    });
    expect(parseGatewayRule({ payload: "example.com" })).toBeNull();
  });

  it("resolves active chains from rules through nested groups without infinite loops", () => {
    const info = resolveActiveChains(
      {
        providers: {
          default: {
            name: "default",
            type: "Proxy",
            vehicleType: "Compatible",
            proxies: [
              {
                alive: true,
                name: "RegionGroup",
                type: "URLTest",
                now: "Node-A",
              },
            ],
          },
        },
      },
      {
        rules: [
          { type: "DomainSuffix", payload: "example.com", proxy: "Proxy" },
          { type: "DomainSuffix", payload: "loop.example.com", proxy: "LoopA" },
        ],
      },
      {
        proxies: {
          Proxy: { alive: true, name: "Proxy", type: "Selector", now: "RegionGroup" },
          LoopA: { alive: true, name: "LoopA", type: "Selector", now: "LoopB" },
          LoopB: { alive: true, name: "LoopB", type: "Selector", now: "LoopA" },
        },
      },
    );

    expect(info.activeChains.get("example.com")).toEqual([
      "example.com",
      "Proxy",
      "RegionGroup",
      "Node-A",
    ]);
    expect(info.activeNodeNames.has("Node-A")).toBe(true);
    expect(
      info.activeLinkKeys.has(encodeActiveLinkKey("Proxy", "RegionGroup")),
    ).toBe(true);
    expect(
      info.activeLinkKeys.has(encodeActiveLinkKey("RegionGroup", "Node-A")),
    ).toBe(true);
    // Cycle terminates cleanly
    expect(info.activeChains.get("loop.example.com")).toEqual([
      "loop.example.com",
      "LoopA",
      "LoopB",
    ]);
  });
});
