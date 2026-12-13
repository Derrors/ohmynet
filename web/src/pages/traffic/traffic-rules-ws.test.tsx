import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/traffic-api";
import * as wsModule from "@/lib/use-traffic-ws";
import { TrafficLayout } from "./traffic-layout";
import TrafficRulesPage from "./traffic-rules-page";

vi.mock("@xyflow/react", () => ({
  ReactFlow: () => <div data-testid="mock-react-flow" />,
  Background: () => null,
  Controls: () => null,
  MiniMap: () => null,
  Handle: () => null,
  Position: { Left: "left", Right: "right", Top: "top", Bottom: "bottom" },
  MarkerType: { ArrowClosed: "arrowclosed" },
  useNodesState: () => [[], vi.fn(), vi.fn()],
  useEdgesState: () => [[], vi.fn(), vi.fn()],
  useReactFlow: () => ({ fitView: vi.fn(), zoomIn: vi.fn(), zoomOut: vi.fn() }),
  ReactFlowProvider: ({ children }: { children: React.ReactNode }) => (
    <>{children}</>
  ),
}));

describe("/traffic/rules shared WebSocket multiplexing", () => {
  beforeEach(() => {
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u-admin",
        email: "admin@example.com",
        name: "Admin",
        role: "admin",
      },
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [
        {
          id: "inst-1",
          name: "router-main",
          controller_url: "http://127.0.0.1:9090",
          secret: "",
          config_path: "",
          reload_path: "",
          manage_config: false,
          auto_apply_owned: false,
          proxy_mode: "off",
          auto_apply_subscriptions: false,
          collect_traffic: true,
          enabled: true,
          created: "2026-12-11T08:00:00Z",
          updated: "2026-12-11T08:00:00Z",
        },
      ],
    });
    vi.spyOn(trafficApi, "getSummary").mockResolvedValue({
      totalUpload: 100,
      totalDownload: 200,
      totalConnections: 2,
      totalDomains: 1,
      totalIPs: 1,
      totalProxies: 1,
      totalRules: 1,
      topDomains: [],
      topIPs: [],
      proxyStats: [],
      countryStats: [],
      deviceStats: [],
      ruleStats: [
        {
          rule: "MATCH",
          finalProxy: "DIRECT",
          totalUpload: 100,
          totalDownload: 200,
          totalConnections: 2,
          lastSeen: "2026-12-12T10:00:00Z",
        },
      ],
    });
    vi.spyOn(trafficApi, "getCountries").mockResolvedValue([]);
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "getRules").mockResolvedValue([
      {
        rule: "MATCH",
        finalProxy: "DIRECT",
        totalUpload: 100,
        totalDownload: 200,
        totalConnections: 2,
        lastSeen: "2026-12-12T10:00:00Z",
      },
    ]);
    vi.spyOn(trafficApi, "getGatewayRules").mockResolvedValue({ rules: [] });
    vi.spyOn(trafficApi, "getGatewayProviders").mockResolvedValue({
      providers: {},
    });
    vi.spyOn(trafficApi, "getGatewayProxies").mockResolvedValue({
      proxies: {},
    });
    vi.spyOn(trafficApi, "getRuleDomains").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getRuleIPs").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getAllRuleChainFlows").mockResolvedValue({
      nodes: [],
      links: [],
      rulePaths: {},
      maxLayer: 0,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("opens only a single useTrafficWebSocket connection with multiplexed rule subscriptions", async () => {
    const wsSpy = vi
      .spyOn(wsModule, "useTrafficWebSocket")
      .mockReturnValue({ status: "connected", lastUpdatedAt: null });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic/rules"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route path="rules" element={<TrafficRulesPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      const lastCall = wsSpy.mock.calls.at(-1)?.[0];
      expect(lastCall?.includeSummary).toBe(true);
      expect(lastCall?.includeRuleChainFlow).toBe(true);
      expect(lastCall?.includeRuleDetails).toBe(true);
    });

    // 确认仅有 TrafficLayout 发起 useTrafficWebSocket（不再出现 includeSummary: false 的额外连接）
    const nonLayoutCalls = wsSpy.mock.calls.filter(
      ([opts]) => opts.includeSummary === false,
    );
    expect(nonLayoutCalls).toHaveLength(0);
  });
});
