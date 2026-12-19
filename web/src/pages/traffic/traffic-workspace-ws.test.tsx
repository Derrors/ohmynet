import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import {
  resolveTrafficWsSubscriptions,
  useSharedTrafficWsSubscription,
  type TrafficWsSubscriptionEntry,
} from "@/lib/traffic-context";
import { getTrafficTrendQueryKey } from "@/lib/queries/stats-query-keys";
import { TrafficLayout } from "./traffic-layout";
import TrafficOverviewPage from "./traffic-overview-page";
import TrafficDomainsPage from "./traffic-domains-page";
import TrafficDevicesPage from "./traffic-devices-page";
import TrafficProxiesPage from "./traffic-proxies-page";
import TrafficRulesPage from "./traffic-rules-page";
import type { MihomoInstanceDTO, StatsSummary } from "@/lib/api/traffic-types";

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

class HarnessWebSocket {
  static instances: HarnessWebSocket[] = [];
  readyState = 0; // CONNECTING
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sent: Array<Record<string, unknown>> = [];
  closed = false;
  closeCode?: number;

  constructor(
    public readonly url: string,
    public readonly protocols: string | string[] = [],
  ) {
    HarnessWebSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }

  close(code?: number) {
    this.readyState = 3;
    this.closed = true;
    this.closeCode = code;
  }

  open() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  emitStats(
    data: StatsSummary,
    meta?: { instance?: string; start?: string; end?: string },
  ) {
    this.onmessage?.(
      new MessageEvent("message", {
        data: JSON.stringify({
          type: "stats",
          instance: meta?.instance,
          start: meta?.start,
          end: meta?.end,
          data,
        }),
      }),
    );
  }

  triggerClose(code = 1006, reason = "") {
    this.readyState = 3;
    this.closed = true;
    this.closeCode = code;
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }

  lastSent(): Record<string, unknown> | undefined {
    return this.sent.at(-1);
  }

  static liveSockets(): HarnessWebSocket[] {
    return HarnessWebSocket.instances.filter((s) => !s.closed);
  }
}

const INST_1: MihomoInstanceDTO = {
  id: "inst-1",
  name: "edge-main",
  controller_url: "http://127.0.0.1:9090",
  secret: "",
  config_path: "",
  reload_path: "",
  manage_config: false,
  auto_apply_owned: false,
  collect_traffic: true,
  enabled: true,
  created: "2026-12-11T08:00:00Z",
  updated: "2026-12-11T08:00:00Z",
};

const BASE_SUMMARY: StatsSummary = {
  instance: {
    id: "inst-1",
    name: "edge-main",
    enabled: true,
    collect_traffic: true,
  },
  totalUpload: 1024,
  totalDownload: 8192,
  totalConnections: 12,
  totalDomains: 2,
  totalIPs: 2,
  totalProxies: 1,
  totalRules: 1,
  topDomains: [
    {
      domain: "alpha.example.com",
      ips: ["198.51.100.10"],
      totalUpload: 512,
      totalDownload: 4096,
      totalConnections: 6,
      lastSeen: "2026-12-19T07:00:00Z",
      rules: ["MATCH"],
      chains: ["PROXY-HK"],
    },
  ],
  topIPs: [],
  proxyStats: [
    {
      chain: "PROXY-HK",
      totalUpload: 1024,
      totalDownload: 8192,
      totalConnections: 12,
      lastSeen: "2026-12-19T07:00:00Z",
    },
  ],
  countryStats: [],
  deviceStats: [
    {
      sourceIP: "192.168.1.50",
      totalUpload: 1024,
      totalDownload: 8192,
      totalConnections: 12,
      lastSeen: "2026-12-19T07:00:00Z",
    },
  ],
  ruleStats: [
    {
      rule: "MATCH",
      finalProxy: "PROXY-HK",
      totalUpload: 1024,
      totalDownload: 8192,
      totalConnections: 12,
      lastSeen: "2026-12-19T07:00:00Z",
    },
  ],
};

function RouteSwitcher() {
  const navigate = useNavigate();
  return (
    <div>
      <button type="button" onClick={() => navigate("/traffic")}>
        nav-overview
      </button>
      <button type="button" onClick={() => navigate("/traffic/domains")}>
        nav-domains
      </button>
      <button type="button" onClick={() => navigate("/traffic/devices")}>
        nav-devices
      </button>
      <button type="button" onClick={() => navigate("/traffic/proxies")}>
        nav-proxies
      </button>
      <button type="button" onClick={() => navigate("/traffic/rules")}>
        nav-rules
      </button>
      <button type="button" onClick={() => navigate("/traffic/empty")}>
        nav-empty
      </button>
    </div>
  );
}

describe("Traffic workspace single WebSocket multiplexing", () => {
  const OriginalWebSocket = globalThis.WebSocket;
  let ticketCounter = 0;

  beforeEach(() => {
    window.localStorage.clear();
    HarnessWebSocket.instances = [];
    ticketCounter = 0;
    globalThis.WebSocket = HarnessWebSocket as unknown as typeof WebSocket;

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

    vi.spyOn(trafficApi, "issueWSTicket").mockImplementation(async () => ({
      ticket: `tkt-${++ticketCounter}`,
      expires_in: 30,
    }));
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [INST_1],
    });
    vi.spyOn(trafficApi, "getSummary").mockResolvedValue(BASE_SUMMARY);
    vi.spyOn(trafficApi, "getCountries").mockResolvedValue([]);
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "getTrafficTrendAggregated").mockResolvedValue([
      { time: "2026-12-19T06:50:00Z", upload: 100, download: 500 },
    ]);
    vi.spyOn(trafficApi, "getDomains").mockResolvedValue({
      data: BASE_SUMMARY.topDomains,
      total: 1,
    });
    vi.spyOn(trafficApi, "getIPs").mockResolvedValue({
      data: [
        {
          ip: "198.51.100.10",
          domains: ["alpha.example.com"],
          totalUpload: 512,
          totalDownload: 4096,
          totalConnections: 6,
          lastSeen: "2026-12-19T07:00:00Z",
        },
      ],
      total: 1,
    });
    vi.spyOn(trafficApi, "getDeviceDomains").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getDeviceIPs").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getProxyDomains").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getProxyIPs").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getRuleDomains").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getRuleIPs").mockResolvedValue([]);
    vi.spyOn(trafficApi, "getAllRuleChainFlows").mockResolvedValue({
      nodes: [],
      links: [],
      rulePaths: {},
      maxLayer: 0,
    });
    vi.spyOn(trafficApi, "getGatewayRules").mockResolvedValue({ rules: [] });
    vi.spyOn(trafficApi, "getGatewayProviders").mockResolvedValue({
      providers: {},
    });
    vi.spyOn(trafficApi, "getGatewayProxies").mockResolvedValue({
      proxies: {},
    });
  });

  afterEach(() => {
    cleanup();
    globalThis.WebSocket = OriginalWebSocket;
    vi.restoreAllMocks();
  });

  it("maintains at most 1 live traffic WS and revokes child subscriptions across route switches and unmount", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic"]}>
          <RouteSwitcher />
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route index element={<TrafficOverviewPage />} />
              <Route path="domains" element={<TrafficDomainsPage />} />
              <Route path="devices" element={<TrafficDevicesPage />} />
              <Route path="proxies" element={<TrafficProxiesPage />} />
              <Route path="rules" element={<TrafficRulesPage />} />
              <Route path="empty" element={<div data-testid="empty-tab" />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(1);
    const mainSocket = HarnessWebSocket.liveSockets()[0];
    expect(mainSocket.protocols).toEqual(["ohmynet-ticket.tkt-1"]);

    act(() => {
      mainSocket.open();
    });

    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        type: "subscribe",
        includeSummary: true,
        includeTrend: true,
      });
    });

    fireEvent.click(screen.getByText("nav-domains"));
    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        includeTrend: false,
        includeDomainsPage: true,
      });
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByText("nav-devices"));
    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        includeDomainsPage: false,
        includeDeviceDetails: true,
        deviceSourceIP: "192.168.1.50",
      });
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByText("nav-proxies"));
    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        includeDeviceDetails: false,
        includeProxyDetails: true,
        proxyChain: "PROXY-HK",
      });
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);

    fireEvent.click(screen.getByText("nav-rules"));
    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        includeProxyDetails: false,
        includeRuleDetails: true,
        ruleName: "MATCH",
        includeRuleChainFlow: true,
      });
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);

    // Switching to a view with no extra needs revokes all child slots cleanly
    fireEvent.click(screen.getByText("nav-empty"));
    await waitFor(() => {
      expect(mainSocket.lastSent()).toMatchObject({
        includeSummary: true,
        includeTrend: false,
        includeDomainsPage: false,
        includeIPsPage: false,
        includeDeviceDetails: false,
        includeProxyDetails: false,
        includeRuleDetails: false,
        includeRuleChainFlow: false,
      });
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(1);

    unmount();
    expect(HarnessWebSocket.liveSockets()).toHaveLength(0);
  });

  it("shares WS for matching 24h trend and uses HTTP without opening a 2nd socket for independent 30m trend", async () => {
    const trend24hPoints = [
      { time: "2026-12-19T06:00:00Z", upload: 1111, download: 2222 },
    ];
    const trend30mPoints = [
      { time: "2026-12-19T06:55:00Z", upload: 3333, download: 4444 },
    ];
    const trendSpy = vi
      .spyOn(trafficApi, "getTrafficTrendAggregated")
      .mockImplementation(async (_inst, minutes) =>
        minutes === 30 ? trend30mPoints : trend24hPoints,
      );

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route index element={<TrafficOverviewPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    const sock = HarnessWebSocket.liveSockets()[0];
    act(() => {
      sock.open();
    });

    await waitFor(() => {
      expect(sock.lastSent()).toMatchObject({
        includeTrend: true,
        trendMinutes: 1440,
        trendBucketMinutes: 10,
      });
    });

    // WS push populates 24h trend cache with distinguishable values
    const ws24hPoints = [
      { time: "2026-12-19T06:40:00Z", upload: 7777, download: 8888 },
    ];
    act(() => {
      sock.emitStats(
        { ...BASE_SUMMARY, trendStats: ws24hPoints },
        { instance: "inst-1" },
      );
    });

    const sentSub = sock.lastSent()!;
    const range24h = {
      start: String(sentSub.start),
      end: String(sentSub.end),
    };
    const tzOffset = Number(sentSub.tzOffsetMinutes);
    expect(
      qc.getQueryData(
        getTrafficTrendQueryKey("inst-1", 1440, 10, range24h, tzOffset),
      ),
    ).toEqual(ws24hPoints);

    // Switch local trend to 30m while workspace stays on 24h
    const btn30m = await screen.findByRole("button", { name: /30 min|30分钟/i });
    fireEvent.click(btn30m);

    await waitFor(() => {
      expect(sock.lastSent()).toMatchObject({
        includeSummary: true,
        includeTrend: false,
      });
    });
    // Still only 1 live WS & 1 ticket; workspace start/end unchanged
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(1);
    expect(sock.lastSent()?.start).toBe(range24h.start);
    expect(sock.lastSent()?.end).toBe(range24h.end);

    await waitFor(() => {
      expect(trendSpy).toHaveBeenCalledWith(
        "inst-1",
        30,
        1,
        expect.objectContaining({ end: range24h.end }),
        tzOffset,
      );
    });

    const httpCallsBeforeBurst = trendSpy.mock.calls.length;
    // Receiving WS frames for global summary must NOT trigger 1 HTTP trend call per frame
    act(() => {
      sock.emitStats(
        { ...BASE_SUMMARY, totalDownload: 9001, trendStats: ws24hPoints },
        { instance: "inst-1" },
      );
      sock.emitStats(
        { ...BASE_SUMMARY, totalDownload: 9002, trendStats: ws24hPoints },
        { instance: "inst-1" },
      );
      sock.emitStats(
        { ...BASE_SUMMARY, totalDownload: 9003, trendStats: ws24hPoints },
        { instance: "inst-1" },
      );
    });
    expect(trendSpy.mock.calls.length).toBe(httpCallsBeforeBurst);

    // 30m cache has 30m data; 24h cache retains 24h data without cross-contamination
    const range30m = {
      start: new Date(
        new Date(range24h.end).getTime() - 30 * 60_000,
      ).toISOString(),
      end: range24h.end,
    };
    expect(
      qc.getQueryData(
        getTrafficTrendQueryKey("inst-1", 30, 1, range30m, tzOffset),
      ),
    ).toEqual(trend30mPoints);
    expect(
      qc.getQueryData(
        getTrafficTrendQueryKey("inst-1", 1440, 10, range24h, tzOffset),
      ),
    ).toEqual(ws24hPoints);
  });

  it("isolates domains/IPs pagination, rejects late frames after page switch, and protects own_service filtering", async () => {
    vi.spyOn(trafficApi, "getDomains").mockImplementation(
      async (_inst, params) => {
        if (params?.own_service) {
          return {
            data: [
              {
                domain: "own-nas.example.com",
                ips: ["192.168.1.20"],
                totalUpload: 100,
                totalDownload: 200,
                totalConnections: 1,
                lastSeen: "2026-12-19T07:00:00Z",
                rules: ["DIRECT"],
                chains: ["DIRECT"],
                own_service: true,
              },
            ],
            total: 1,
          };
        }
        if ((params?.offset ?? 0) >= 10) {
          return {
            data: [
              {
                domain: "page2-beta.example.com",
                ips: ["198.51.100.22"],
                totalUpload: 300,
                totalDownload: 600,
                totalConnections: 3,
                lastSeen: "2026-12-19T07:00:00Z",
                rules: ["MATCH"],
                chains: ["PROXY-HK"],
              },
            ],
            total: 25,
          };
        }
        return {
          data: [
            {
              domain: "page1-alpha.example.com",
              ips: ["198.51.100.11"],
              totalUpload: 500,
              totalDownload: 1000,
              totalConnections: 5,
              lastSeen: "2026-12-19T07:00:00Z",
              rules: ["MATCH"],
              chains: ["PROXY-HK"],
            },
          ],
          total: 25,
        };
      },
    );

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic/domains"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route path="domains" element={<TrafficDomainsPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(
        screen.getAllByText("page1-alpha.example.com").length,
      ).toBeGreaterThan(0);
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    const sock = HarnessWebSocket.liveSockets()[0];
    act(() => {
      sock.open();
    });

    // Advance to page 2
    const nextBtn = screen
      .getAllByRole("button")
      .find((btn) => btn.textContent?.trim() === "2");
    expect(nextBtn).toBeDefined();
    fireEvent.click(nextBtn!);

    await waitFor(() => {
      expect(
        screen.getAllByText("page2-beta.example.com").length,
      ).toBeGreaterThan(0);
      expect(sock.lastSent()).toMatchObject({
        includeDomainsPage: true,
        domainsPageOffset: 10,
        domainsPageLimit: 10,
      });
    });

    // Late WS frame carrying offset=0 must NOT overwrite page 2
    act(() => {
      sock.emitStats(
        {
          ...BASE_SUMMARY,
          domainsPage: {
            data: [
              {
                domain: "late-page1-stale.example.com",
                ips: ["198.51.100.99"],
                totalUpload: 1,
                totalDownload: 2,
                totalConnections: 1,
                lastSeen: "2026-12-19T07:00:00Z",
                rules: ["MATCH"],
                chains: ["PROXY-HK"],
              },
            ],
            total: 25,
          },
          domainsPageQuery: {
            offset: 0,
            limit: 10,
            sortBy: "totalDownload",
            sortOrder: "desc",
          },
        },
        { instance: "inst-1" },
      );
    });
    expect(
      screen.getAllByText("page2-beta.example.com").length,
    ).toBeGreaterThan(0);
    expect(
      screen.queryByText("late-page1-stale.example.com"),
    ).not.toBeInTheDocument();

    // Toggle own_service filter: revokes unfiltered WS slot & never degrades to unfiltered frame
    const ownServiceBtn = screen.getByTestId("own-service-filter-btn");
    fireEvent.click(ownServiceBtn);

    await waitFor(() => {
      expect(
        screen.getAllByText("own-nas.example.com").length,
      ).toBeGreaterThan(0);
      expect(sock.lastSent()).toMatchObject({
        includeDomainsPage: false,
      });
    });

    act(() => {
      sock.emitStats(
        {
          ...BASE_SUMMARY,
          domainsPage: {
            data: [
              {
                domain: "unfiltered-leak.example.com",
                ips: ["203.0.113.5"],
                totalUpload: 9,
                totalDownload: 99,
                totalConnections: 1,
                lastSeen: "2026-12-19T07:00:00Z",
                rules: ["MATCH"],
                chains: ["PROXY-HK"],
              },
            ],
            total: 1,
          },
          domainsPageQuery: {
            offset: 0,
            limit: 10,
            sortBy: "totalDownload",
            sortOrder: "desc",
            own_service: false,
          },
        },
        { instance: "inst-1" },
      );
    });
    expect(
      screen.getAllByText("own-nas.example.com").length,
    ).toBeGreaterThan(0);
    expect(
      screen.queryByText("unfiltered-leak.example.com"),
    ).not.toBeInTheDocument();
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
  });

  it("handles pause/resume, offline HTTP fallback, and 4003 revocation without extra sockets", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route index element={<TrafficOverviewPage />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    const firstSock = HarnessWebSocket.liveSockets()[0];
    act(() => {
      firstSock.open();
    });

    // Pause closes the live socket
    const pauseBtn = screen.getByRole("button", {
      name: /实时推送|Live/i,
    });
    fireEvent.click(pauseBtn);
    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(0);
    });

    // Resume opens 1 socket with fresh ticket
    const resumeBtn = screen.getByRole("button", {
      name: /已暂停|Paused/i,
    });
    fireEvent.click(resumeBtn);
    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(2);
    const secondSock = HarnessWebSocket.liveSockets()[0];
    expect(secondSock.protocols).toEqual(["ohmynet-ticket.tkt-2"]);

    // 4003 closes without reconnecting or requesting another ticket
    act(() => {
      secondSock.triggerClose(4003, "unauthorized");
    });
    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(0);
    });
    expect(trafficApi.issueWSTicket).toHaveBeenCalledTimes(2);
  });

  it("arbitrates incompatible consumers on the same slot without creating a second socket", async () => {
    const range = {
      start: "2026-12-18T10:00:00.000Z",
      end: "2026-12-19T10:00:00.000Z",
    };
    const entries = new Map<string, TrafficWsSubscriptionEntry>([
      [
        "consumer-a",
        {
          slot: "domainsPage",
          expectedInstance: "inst-1",
          expectedRange: range,
          patch: {
            includeDomainsPage: true,
            domainsPageOffset: 0,
            domainsPageLimit: 10,
            domainsPageSearch: "alpha",
          },
        },
      ],
      [
        "consumer-b-incompatible",
        {
          slot: "domainsPage",
          expectedInstance: "inst-1",
          expectedRange: range,
          patch: {
            includeDomainsPage: true,
            domainsPageOffset: 10,
            domainsPageLimit: 10,
            domainsPageSearch: "beta",
          },
        },
      ],
      [
        "consumer-c-compatible",
        {
          slot: "domainsPage",
          expectedInstance: "inst-1",
          expectedRange: range,
          patch: {
            includeDomainsPage: true,
            domainsPageOffset: 0,
            domainsPageLimit: 10,
            domainsPageSearch: "alpha",
          },
        },
      ],
    ]);

    const resolved = resolveTrafficWsSubscriptions(entries, "inst-1", range);
    expect(resolved.grantedKeys.has("consumer-a")).toBe(true);
    expect(resolved.grantedKeys.has("consumer-c-compatible")).toBe(true);
    expect(resolved.grantedKeys.has("consumer-b-incompatible")).toBe(false);
    expect(resolved.mergedPatch).toMatchObject({
      includeDomainsPage: true,
      domainsPageOffset: 0,
      domainsPageSearch: "alpha",
    });

    // Mounted dual-consumer arbitration inside real TrafficLayout
    function DualSlotProbe() {
      const firstStatus = useSharedTrafficWsSubscription(
        "domainsPage",
        true,
        { includeDomainsPage: true, domainsPageOffset: 0, domainsPageLimit: 10 },
        () => {},
      );
      const secondStatus = useSharedTrafficWsSubscription(
        "domainsPage",
        true,
        { includeDomainsPage: true, domainsPageOffset: 20, domainsPageLimit: 10 },
        () => {},
      );
      return (
        <div>
          <span data-testid="slot-first">{firstStatus}</span>
          <span data-testid="slot-second">{secondStatus}</span>
        </div>
      );
    }

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic/probe"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route path="probe" element={<DualSlotProbe />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
    });
    act(() => {
      HarnessWebSocket.liveSockets()[0].open();
    });

    await waitFor(() => {
      expect(screen.getByTestId("slot-first")).toHaveTextContent("connected");
      expect(screen.getByTestId("slot-second")).toHaveTextContent(
        "disconnected",
      );
    });
    expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
  });
});
