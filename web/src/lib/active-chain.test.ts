import { describe, expect, it } from "vitest";
import { encodeActiveLinkKey, resolveActiveChains } from "./active-chain";

describe("active-chain", () => {
  it("resolves Surge-style string rules, comments, FINAL fallback, and skips malformed object rules", () => {
    const info = resolveActiveChains(
      { providers: {} },
      {
        rules: [
          "DOMAIN-SUFFIX,example.com,Proxy" as unknown as {
            type: string;
            payload: string;
            proxy: string;
          },
          "FINAL,DIRECT" as unknown as {
            type: string;
            payload: string;
            proxy: string;
          },
          "# comment" as unknown as {
            type: string;
            payload: string;
            proxy: string;
          },
          { type: "DomainSuffix", payload: "missing-proxy.example.com", proxy: "" },
          { type: "DomainSuffix", payload: "obj.example.com", proxy: "Auto" },
        ],
      },
      {
        proxies: {
          Proxy: { alive: true, name: "Proxy", type: "Selector", now: "Node-1" },
          Auto: { alive: true, name: "Auto", type: "URLTest", now: "Node-2" },
        },
      },
    );

    expect(info.activeChains.get("example.com")).toEqual([
      "example.com",
      "Proxy",
      "Node-1",
    ]);
    expect(info.activeChains.get("*")).toEqual(["*", "DIRECT"]);
    expect(info.activeChains.get("obj.example.com")).toEqual([
      "obj.example.com",
      "Auto",
      "Node-2",
    ]);
    expect(info.activeChains.has("missing-proxy.example.com")).toBe(false);
    expect(info.activeChains.has("# comment")).toBe(false);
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
