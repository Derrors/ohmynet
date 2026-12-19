import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import "@/i18n";
import { ThemeProvider } from "@/components/providers/theme-provider";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import {
  resolveTrafficWsSubscriptions,
  useSharedTrafficWsSubscription,
  useTrafficContext,
  type TrafficWsSubscriptionEntry,
} from "@/lib/traffic-context";
import {
  getDomainsQueryKey,
  getIPsQueryKey,
  getSummaryQueryKey,
  getTrafficTrendQueryKey,
} from "@/lib/queries/stats-query-keys";
import { TrafficLayout } from "./traffic-layout";
import TrafficOverviewPage from "./traffic-overview-page";
import TrafficDomainsPage from "./traffic-domains-page";
import TrafficDevicesPage from "./traffic-devices-page";
import TrafficProxiesPage from "./traffic-proxies-page";
import TrafficRulesPage from "./traffic-rules-page";
import type {
  MihomoInstanceDTO,
  RuleChainFlowAll,
  StatsSummary,
} from "@/lib/api/traffic-types";

vi.mock("@xyflow/react", () => ({
  ReactFlow: () => <div data-testid="mock-react-flow" />,
  Background: () => null,
  Controls: () => null,
  ControlButton: () => null,
  MiniMap: () => null,
  Handle: () => null,
  getStraightPath: () => ["", 0, 0],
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
    meta?: {
      instance?: string;
      start?: string;
      end?: string;
      trendMinutes?: number;
      trendBucketMinutes?: number;
      tzOffsetMinutes?: number;
    },
  ) {
    this.onmessage?.(
      new MessageEvent("message", {
        data: JSON.stringify({
          type: "stats",
          instance: meta?.instance,
          start: meta?.start,
          end: meta?.end,
          trendMinutes: meta?.trendMinutes,
          trendBucketMinutes: meta?.trendBucketMinutes,
          tzOffsetMinutes: meta?.tzOffsetMinutes,
          data,
        }),
      }),
    );
  }

  emitRaw(rawJson: string) {
    this.onmessage?.(new MessageEvent("message", { data: rawJson }));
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
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T10:00:15.000Z"));
    try {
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

      const sentSub = sock.lastSent()!;
      const range24h = {
        start: String(sentSub.start),
        end: String(sentSub.end),
      };
      const tzOffset = Number(sentSub.tzOffsetMinutes);

      // WS push with matching echoed envelope populates 24h trend cache
      const ws24hPoints = [
        { time: "2026-12-19T06:40:00Z", upload: 7777, download: 8888 },
      ];
      act(() => {
        sock.emitStats(
          { ...BASE_SUMMARY, trendStats: ws24hPoints },
          {
            instance: "inst-1",
            start: range24h.start,
            end: range24h.end,
            trendMinutes: 1440,
            trendBucketMinutes: 10,
            tzOffsetMinutes: tzOffset,
          },
        );
      });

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
          {
            instance: "inst-1",
            start: range24h.start,
            end: range24h.end,
            trendMinutes: 1440,
            trendBucketMinutes: 10,
            tzOffsetMinutes: tzOffset,
          },
        );
        sock.emitStats(
          { ...BASE_SUMMARY, totalDownload: 9002, trendStats: ws24hPoints },
          {
            instance: "inst-1",
            start: range24h.start,
            end: range24h.end,
            trendMinutes: 1440,
            trendBucketMinutes: 10,
            tzOffsetMinutes: tzOffset,
          },
        );
        sock.emitStats(
          { ...BASE_SUMMARY, totalDownload: 9003, trendStats: ws24hPoints },
          {
            instance: "inst-1",
            start: range24h.start,
            end: range24h.end,
            trendMinutes: 1440,
            trendBucketMinutes: 10,
            tzOffsetMinutes: tzOffset,
          },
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
    } finally {
      vi.useRealTimers();
    }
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
    const activeSub = sock.lastSent()!;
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
        {
          instance: "inst-1",
          start: String(activeSub.start),
          end: String(activeSub.end),
        },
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
        {
          instance: "inst-1",
          start: String(activeSub.start),
          end: String(activeSub.end),
        },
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

  it("rejects unbound initial frames and stale previous-window frames while accepting verified new-window frames", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T09:00:00.000Z"));
    try {
      const win1 = {
        start: "2026-12-19T07:00:00.000Z",
        end: "2026-12-19T08:00:00.000Z",
      };
      const win2 = {
        start: "2026-12-19T08:00:00.000Z",
        end: "2026-12-19T09:00:00.000Z",
      };

      vi.spyOn(trafficApi, "getSummary").mockImplementation(async (_inst, range) => {
        if (range?.start === win2.start && range?.end === win2.end) {
          return { ...BASE_SUMMARY, totalDownload: 22 };
        }
        return { ...BASE_SUMMARY, totalDownload: 11 };
      });

      function RangeSwitchHarness() {
        const { setTimeRange } = useTrafficContext();
        return (
          <>
            <button
              type="button"
              data-testid="switch-win1"
              onClick={() => setTimeRange(win1, "custom")}
            >
              win1
            </button>
            <button
              type="button"
              data-testid="switch-win2"
              onClick={() => setTimeRange(win2, "custom")}
            >
              win2
            </button>
            <TrafficOverviewPage />
          </>
        );
      }

      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });

      render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={["/traffic"]}>
            <Routes>
              <Route path="/traffic" element={<TrafficLayout />}>
                <Route index element={<RangeSwitchHarness />} />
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

      fireEvent.click(screen.getByTestId("switch-win1"));
      await waitFor(() => {
        expect(sock.lastSent()).toMatchObject({
          start: win1.start,
          end: win1.end,
        });
      });

      fireEvent.click(screen.getByTestId("switch-win2"));
      await waitFor(() => {
        const cached = qc.getQueryData<StatsSummary>(
          getSummaryQueryKey("inst-1", win2),
        );
        expect(cached?.totalDownload).toBe(22);
      });

      // 1. 首帧未绑定快照（无 start/end）不得污染新窗口缓存
      act(() => {
        sock.emitStats(
          { ...BASE_SUMMARY, totalDownload: 9 },
          { instance: "inst-1" },
        );
      });
      expect(
        qc.getQueryData<StatsSummary>(getSummaryQueryKey("inst-1", win2))
          ?.totalDownload,
      ).toBe(22);

      // 2. 迟到的旧窗口帧（带 win1 的 start/end，值 11）不得覆盖新窗口缓存（值 22）
      act(() => {
        sock.emitStats(
          { ...BASE_SUMMARY, totalDownload: 11 },
          {
            instance: "inst-1",
            start: "2026-12-19T07:00:00Z",
            end: "2026-12-19T08:00:00Z",
          },
        );
      });
      expect(
        qc.getQueryData<StatsSummary>(getSummaryQueryKey("inst-1", win2))
          ?.totalDownload,
      ).toBe(22);

      // 3. 归属明确的新窗口帧（带 win2 的 start/end，值 33）正常更新缓存
      act(() => {
        sock.emitStats(
          { ...BASE_SUMMARY, totalDownload: 33 },
          {
            instance: "inst-1",
            start: "2026-12-19T08:00:00Z",
            end: "2026-12-19T09:00:00Z",
          },
        );
      });
      expect(
        qc.getQueryData<StatsSummary>(getSummaryQueryKey("inst-1", win2))
          ?.totalDownload,
      ).toBe(33);
    } finally {
      vi.useRealTimers();
    }
  });

  it("isolates 7d day-bucket vs fallback minute-bucket frames while preserving same-window summary and 10->60 retention upgrades", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T09:00:00.000Z"));
    // 固定 UTC(0) 偏移验证零时区显式回显
    const tzSpy = vi
      .spyOn(Date.prototype, "getTimezoneOffset")
      .mockReturnValue(0);
    try {
      const range7d = {
        start: "2026-12-12T09:00:00.000Z",
        end: "2026-12-19T09:00:00.000Z",
      };
      const sparseDayPts = [
        { time: "2026-12-19T00:00:00Z", upload: 1, download: 11 },
      ];
      const minutePts = [
        { time: "2026-12-19T08:50:00Z", upload: 2, download: 22 },
      ];

      vi.spyOn(trafficApi, "getTrafficTrendAggregated").mockImplementation(
        async (_inst, _minutes, bucket) =>
          (bucket ?? 1) >= 1440 ? sparseDayPts : minutePts,
      );

      function SevenDayHarness() {
        const { setTimeRange } = useTrafficContext();
        return (
          <>
            <button
              type="button"
              data-testid="switch-7d"
              onClick={() => setTimeRange(range7d, "7d")}
            >
              7d
            </button>
            <TrafficOverviewPage />
          </>
        );
      }

      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });

      render(
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={["/traffic"]}>
            <Routes>
              <Route path="/traffic" element={<TrafficLayout />}>
                <Route index element={<SevenDayHarness />} />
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

      fireEvent.click(screen.getByTestId("switch-7d"));

      // 稀疏日桶自动回退至 10 分钟桶（trendMinutes=10080, trendBucketMinutes=10, tzOffsetMinutes=0）
      await waitFor(() => {
        expect(sock.lastSent()).toMatchObject({
          includeTrend: true,
          trendMinutes: 10080,
          trendBucketMinutes: 10,
          tzOffsetMinutes: 0,
        });
      });

      const minuteKey = getTrafficTrendQueryKey("inst-1", 10080, 10, range7d, 0);
      await waitFor(() => {
        expect(qc.getQueryData(minuteKey)).toEqual(minutePts);
      });

      // 1. 同范围旧日桶帧（envelope trendBucketMinutes=1440，值 11）：
      // 摘要属于同一已验证窗口应更新为 88，而分钟趋势缓存必须保持 22 不被污染
      act(() => {
        sock.emitStats(
          {
            ...BASE_SUMMARY,
            totalDownload: 88,
            trendStats: sparseDayPts,
          },
          {
            instance: "inst-1",
            start: "2026-12-12T09:00:00Z",
            end: "2026-12-19T09:00:00Z",
            trendMinutes: 10080,
            trendBucketMinutes: 1440,
            tzOffsetMinutes: 0,
          },
        );
      });
      expect(
        qc.getQueryData<StatsSummary>(getSummaryQueryKey("inst-1", range7d))
          ?.totalDownload,
      ).toBe(88);
      expect(qc.getQueryData(minuteKey)).toEqual(minutePts);

      // 2. 缺失趋势回显元数据的旧协议帧：拒绝写入趋势缓存（推进 1 秒越过 500ms 节流间隔）
      vi.setSystemTime(new Date("2026-12-19T09:00:01.000Z"));
      act(() => {
        sock.emitStats(
          {
            ...BASE_SUMMARY,
            totalDownload: 89,
            trendStats: [{ time: "2026-12-19T08:00:00Z", upload: 0, download: 1 }],
          },
          {
            instance: "inst-1",
            start: "2026-12-12T09:00:00Z",
            end: "2026-12-19T09:00:00Z",
          },
        );
      });
      expect(qc.getQueryData(minuteKey)).toEqual(minutePts);

      // 3. 合法保留期升桶（信封请求桶=10、tzOffsetMinutes=0，点上有效桶=60）：必须接受并保留有效桶标注
      vi.setSystemTime(new Date("2026-12-19T09:00:02.000Z"));
      const upgradedPts = [
        {
          time: "2026-12-12T09:00:00Z",
          upload: 5,
          download: 55,
          bucketMinutes: 60,
        },
      ];
      act(() => {
        sock.emitStats(
          {
            ...BASE_SUMMARY,
            totalDownload: 95,
            trendStats: upgradedPts,
          },
          {
            instance: "inst-1",
            start: "2026-12-12T09:00:00Z",
            end: "2026-12-19T09:00:00Z",
            trendMinutes: 10080,
            trendBucketMinutes: 10,
            tzOffsetMinutes: 0,
          },
        );
      });
      expect(qc.getQueryData(minuteKey)).toEqual(upgradedPts);
    } finally {
      tzSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it("keeps detail and chain-flow HTTP initial loads active until matching WS frames arrive, then honors WS precedence", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T10:00:15.000Z"));
    try {
      const summaryWithProxiesAndRules: StatsSummary = {
        ...BASE_SUMMARY,
        proxyStats: [
          {
            chain: "PROXY-A",
            totalUpload: 100,
            totalDownload: 500,
            totalConnections: 4,
            lastSeen: "2026-12-19T09:59:00Z",
          },
          {
            chain: "PROXY-B",
            totalUpload: 80,
            totalDownload: 400,
            totalConnections: 3,
            lastSeen: "2026-12-19T09:59:00Z",
          },
        ],
        ruleStats: [
          {
            rule: "RULE-A",
            finalProxy: "PROXY-A",
            totalUpload: 100,
            totalDownload: 500,
            totalConnections: 4,
            lastSeen: "2026-12-19T09:59:00Z",
          },
        ],
      };
      vi.spyOn(trafficApi, "getSummary").mockResolvedValue(
        summaryWithProxiesAndRules,
      );

      const proxyDomainsSpy = vi
        .spyOn(trafficApi, "getProxyDomains")
        .mockImplementation(async (chain) => [
          {
            domain: `${chain.toLowerCase()}-http.example.com`,
            ips: ["198.51.100.10"],
            totalUpload: 10,
            totalDownload: 20,
            totalConnections: 1,
            lastSeen: "2026-12-19T09:59:00Z",
            rules: ["MATCH"],
            chains: [chain],
          },
        ]);
      vi.spyOn(trafficApi, "getProxyIPs").mockResolvedValue([]);

      let resolveFlowHttp: ((val: RuleChainFlowAll) => void) | null = null;
      const chainFlowSpy = vi
        .spyOn(trafficApi, "getAllRuleChainFlows")
        .mockImplementation(
          () =>
            new Promise<RuleChainFlowAll>((resolve) => {
              resolveFlowHttp = resolve;
            }),
        );

      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });

      function NavSwitch() {
        const navigate = useNavigate();
        return (
          <button
            type="button"
            data-testid="goto-rules"
            onClick={() => navigate("/traffic/rules")}
          >
            rules
          </button>
        );
      }

      render(
        <ThemeProvider>
          <QueryClientProvider client={qc}>
            <MemoryRouter initialEntries={["/traffic/proxies"]}>
              <NavSwitch />
              <Routes>
                <Route path="/traffic" element={<TrafficLayout />}>
                  <Route path="proxies" element={<TrafficProxiesPage />} />
                  <Route path="rules" element={<TrafficRulesPage />} />
                </Route>
              </Routes>
            </MemoryRouter>
          </QueryClientProvider>
        </ThemeProvider>,
      );

      await waitFor(() => {
        expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
      });
      const sock = HarnessWebSocket.liveSockets()[0];
      act(() => {
        sock.open();
      });

      // 已处于 connected 状态且未收到 PROXY-B 详情帧时，切换选中 PROXY-B 必须触发真实 HTTP 初载
      const proxyBItems = await screen.findAllByText("PROXY-B");
      fireEvent.click(proxyBItems[0]);

      await waitFor(() => {
        expect(proxyDomainsSpy).toHaveBeenCalledWith(
          "PROXY-B",
          "inst-1",
          expect.objectContaining({ start: expect.any(String), end: expect.any(String) }),
        );
      });
      expect(
        (await screen.findAllByText("proxy-b-http.example.com")).length,
      ).toBeGreaterThan(0);

      // 收到匹配的 PROXY-B WS 帧后，由 WS 接管覆盖
      const sub = sock.lastSent()!;
      act(() => {
        sock.emitStats(
          {
            ...summaryWithProxiesAndRules,
            proxyDetailChain: "PROXY-B",
            proxyDomains: [
              {
                domain: "proxy-b-ws.example.com",
                ips: ["198.51.100.11"],
                totalUpload: 100,
                totalDownload: 999,
                totalConnections: 2,
                lastSeen: "2026-12-19T10:00:00Z",
                rules: ["MATCH"],
                chains: ["PROXY-B"],
              },
            ],
            proxyIPs: [],
          },
          {
            instance: "inst-1",
            start: String(sub.start),
            end: String(sub.end),
          },
        );
      });
      expect(
        (await screen.findAllByText("proxy-b-ws.example.com")).length,
      ).toBeGreaterThan(0);

      // 切到规则页时，即使 WS 已 connected，流向图仍启动 HTTP 首载；若先完成 HTTP 应正常展示，不被 connected 丢弃
      fireEvent.click(screen.getByTestId("goto-rules"));
      await waitFor(() => {
        expect(chainFlowSpy).toHaveBeenCalledTimes(1);
      });
      act(() => {
        resolveFlowHttp?.({
          nodes: [
            {
              name: "RULE-A",
              layer: 0,
              nodeType: "rule",
              totalUpload: 10,
              totalDownload: 20,
              totalConnections: 1,
              rules: ["RULE-A"],
            },
            {
              name: "PROXY-A",
              layer: 1,
              nodeType: "proxy",
              totalUpload: 10,
              totalDownload: 20,
              totalConnections: 1,
              rules: ["RULE-A"],
            },
          ],
          links: [{ source: 0, target: 1, rules: ["RULE-A"] }],
          rulePaths: {
            "RULE-A": { nodeIndices: [0, 1], linkIndices: [0] },
          },
          maxLayer: 1,
        });
      });
      expect(await screen.findByTestId("mock-react-flow")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("prevents late HTTP responses from rolling back newer WS pages and drops incompatible placeholder rows on own_service toggle", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T10:00:15.000Z"));
    try {
      let resolveDomainsInitial:
        | ((val: {
            data: Array<{
              domain: string;
              ips: string[];
              totalUpload: number;
              totalDownload: number;
              totalConnections: number;
              lastSeen: string;
              rules: string[];
              chains: string[];
            }>;
            total: number;
          }) => void)
        | null = null;
      let resolveOwnService:
        | ((val: { data: never[]; total: number }) => void)
        | null = null;
      let resolveIPsInitial:
        | ((val: {
            data: Array<{
              ip: string;
              domains: string[];
              totalUpload: number;
              totalDownload: number;
              totalConnections: number;
              lastSeen: string;
            }>;
            total: number;
          }) => void)
        | null = null;

      vi.spyOn(trafficApi, "getDomains").mockImplementation((_inst, params) => {
        if (params?.own_service) {
          return new Promise((resolve) => {
            resolveOwnService = resolve;
          });
        }
        return new Promise((resolve) => {
          resolveDomainsInitial = resolve;
        });
      });

      vi.spyOn(trafficApi, "getIPs").mockImplementation(
        () =>
          new Promise((resolve) => {
            resolveIPsInitial = resolve;
          }),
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
        expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
        expect(resolveDomainsInitial).not.toBeNull();
      });
      const sock = HarnessWebSocket.liveSockets()[0];
      act(() => {
        sock.open();
      });

      await waitFor(() => {
        expect(sock.lastSent()).toMatchObject({ includeDomainsPage: true });
      });
      const sub = sock.lastSent()!;
      const activeRange = {
        start: String(sub.start),
        end: String(sub.end),
      };

      // 1. 域名表：HTTP 已发未回 -> 匹配 WS 返回 total=12（含 outside.example.com） -> 旧 HTTP 迟到返回 total=10 -> 必须维持 12
      act(() => {
        sock.emitStats(
          {
            ...BASE_SUMMARY,
            domainsPage: {
              data: [
                {
                  domain: "outside.example.com",
                  ips: ["198.51.100.7"],
                  totalUpload: 50,
                  totalDownload: 120,
                  totalConnections: 2,
                  lastSeen: "2026-12-19T10:00:00Z",
                  rules: ["MATCH"],
                  chains: ["PROXY-HK"],
                  own_service: false,
                },
              ],
              total: 12,
            },
            domainsPageQuery: {
              offset: 0,
              limit: 10,
              sortBy: "totalDownload",
              sortOrder: "desc",
            },
          },
          {
            instance: "inst-1",
            start: activeRange.start,
            end: activeRange.end,
          },
        );
      });

      const domainsKey = getDomainsQueryKey(
        "inst-1",
        {
          offset: 0,
          limit: 10,
          sortBy: "totalDownload",
          sortOrder: "desc",
          search: undefined,
          ownServiceOnly: false,
        },
        activeRange,
      );
      expect(
        qc.getQueryData<{ total: number }>(domainsKey)?.total,
      ).toBe(12);

      // 迟到旧 HTTP 返回 total=10
      await act(async () => {
        resolveDomainsInitial?.({
          data: [
            {
              domain: "stale-http.example.com",
              ips: ["198.51.100.8"],
              totalUpload: 1,
              totalDownload: 10,
              totalConnections: 1,
              lastSeen: "2026-12-19T09:50:00Z",
              rules: ["MATCH"],
              chains: ["DIRECT"],
            },
          ],
          total: 10,
        });
        await Promise.resolve();
      });
      expect(
        qc.getQueryData<{ total: number }>(domainsKey)?.total,
      ).toBe(12);
      expect(screen.getAllByText("outside.example.com").length).toBeGreaterThan(0);

      // 2. 开启「仅自有」后新 HTTP 尚在途：不相容的 outside.example.com 必须立即消失，不得作为占位继续展示
      fireEvent.click(screen.getByTestId("own-service-filter-btn"));
      await waitFor(() => {
        expect(resolveOwnService).not.toBeNull();
      });
      expect(screen.queryByText("outside.example.com")).not.toBeInTheDocument();

      // 结束 own_service 挂起请求，切到 IP 表测试同样 WS 12 vs 迟到 HTTP 10
      await act(async () => {
        resolveOwnService?.({ data: [], total: 0 });
        await Promise.resolve();
      });

      const ipsTab = screen.getByRole("tab", { name: /IP/i });
      fireEvent.mouseDown(ipsTab);
      fireEvent.click(ipsTab);

      await waitFor(() => {
        expect(resolveIPsInitial).not.toBeNull();
      });

      // 匹配 WS 推送 IP 分页 total=12（推进 1 秒越过 500ms 节流间隔）
      vi.setSystemTime(new Date("2026-12-19T10:00:16.000Z"));
      act(() => {
        sock.emitStats(
          {
            ...BASE_SUMMARY,
            ipsPage: {
              data: [
                {
                  ip: "198.51.100.12",
                  domains: ["ws-ip.example.com"],
                  totalUpload: 10,
                  totalDownload: 200,
                  totalConnections: 3,
                  lastSeen: "2026-12-19T10:00:00Z",
                },
              ],
              total: 12,
            },
            ipsPageQuery: {
              offset: 0,
              limit: 10,
              sortBy: "totalDownload",
              sortOrder: "desc",
            },
          },
          {
            instance: "inst-1",
            start: activeRange.start,
            end: activeRange.end,
          },
        );
      });

      const ipsKey = getIPsQueryKey(
        "inst-1",
        {
          offset: 0,
          limit: 10,
          sortBy: "totalDownload",
          sortOrder: "desc",
          search: undefined,
        },
        activeRange,
      );
      expect(qc.getQueryData<{ total: number }>(ipsKey)?.total).toBe(12);

      // 迟到旧 HTTP 返回 total=10 -> 不得倒退
      await act(async () => {
        resolveIPsInitial?.({
          data: [
            {
              ip: "198.51.100.10",
              domains: ["stale-ip.example.com"],
              totalUpload: 1,
              totalDownload: 10,
              totalConnections: 1,
              lastSeen: "2026-12-19T09:50:00Z",
            },
          ],
          total: 10,
        });
        await Promise.resolve();
      });
      expect(qc.getQueryData<{ total: number }>(ipsKey)?.total).toBe(12);
    } finally {
      vi.useRealTimers();
    }
  });

  it("triggers one HTTP fallback for rule chain flow on normal WS 1006 disconnect and keeps WS precedence over late fallback", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T10:00:15.000Z"));
    try {
      const summaryWithRule: StatsSummary = {
        ...BASE_SUMMARY,
        ruleStats: [
          {
            rule: "RULE-A",
            finalProxy: "PROXY-A",
            totalUpload: 100,
            totalDownload: 500,
            totalConnections: 4,
            lastSeen: "2026-12-19T09:59:00Z",
          },
        ],
      };
      vi.spyOn(trafficApi, "getSummary").mockResolvedValue(summaryWithRule);
      vi.spyOn(trafficApi, "getGatewayProviders").mockResolvedValue({
        providers: {},
      });
      vi.spyOn(trafficApi, "getGatewayProxies").mockResolvedValue({
        proxies: {},
      });
      vi.spyOn(trafficApi, "getGatewayRules").mockResolvedValue({
        rules: [],
      });

      const makeFlow = (proxyName: string) => ({
        nodes: [
          {
            name: "RULE-A",
            layer: 0,
            nodeType: "rule" as const,
            totalUpload: 10,
            totalDownload: 20,
            totalConnections: 1,
            rules: ["RULE-A"],
          },
          {
            name: proxyName,
            layer: 1,
            nodeType: "proxy" as const,
            totalUpload: 10,
            totalDownload: 20,
            totalConnections: 1,
            rules: ["RULE-A"],
          },
        ],
        links: [{ source: 0, target: 1, rules: ["RULE-A"] }],
        rulePaths: {
          "RULE-A": { nodeIndices: [0, 1], linkIndices: [0] },
        },
        maxLayer: 1,
      });

      let resolveFallbackHttp: ((val: ReturnType<typeof makeFlow>) => void) | null =
        null;
      const chainFlowSpy = vi
        .spyOn(trafficApi, "getAllRuleChainFlows")
        .mockResolvedValueOnce(makeFlow("PROXY-INIT"))
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveFallbackHttp = resolve;
            }),
        );

      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });

      render(
        <ThemeProvider>
          <QueryClientProvider client={qc}>
            <MemoryRouter initialEntries={["/traffic/rules"]}>
              <Routes>
                <Route path="/traffic" element={<TrafficLayout />}>
                  <Route path="rules" element={<TrafficRulesPage />} />
                </Route>
              </Routes>
            </MemoryRouter>
          </QueryClientProvider>
        </ThemeProvider>,
      );

      await waitFor(() => {
        expect(HarnessWebSocket.liveSockets()).toHaveLength(1);
        expect(chainFlowSpy).toHaveBeenCalledTimes(1);
      });
      const sock = HarnessWebSocket.liveSockets()[0];
      act(() => {
        sock.open();
      });

      await waitFor(() => {
        expect(sock.lastSent()).toMatchObject({ includeRuleChainFlow: true });
      });
      const sub = sock.lastSent()!;
      const expectedRange = {
        start: String(sub.start),
        end: String(sub.end),
      };

      // WS 正常接管该作用域的规则流向
      act(() => {
        sock.emitStats(
          {
            ...summaryWithRule,
            ruleChainFlowAll: makeFlow("PROXY-WS-1"),
          },
          {
            instance: "inst-1",
            start: expectedRange.start,
            end: expectedRange.end,
          },
        );
      });
      expect(await screen.findByTestId("mock-react-flow")).toBeInTheDocument();

      chainFlowSpy.mockClear();

      // 模拟普通 1006 断线：必须以原实例和原窗口精确触发一次 HTTP 回退
      act(() => {
        sock.triggerClose(1006, "abnormal closure");
      });

      await waitFor(() => {
        expect(chainFlowSpy).toHaveBeenCalledTimes(1);
      });
      expect(chainFlowSpy).toHaveBeenCalledWith("inst-1", expectedRange);

      // 结束挂起的回退请求，确认不会二次轮询触发额外请求
      await act(async () => {
        resolveFallbackHttp?.(makeFlow("PROXY-FALLBACK"));
        await Promise.resolve();
      });
      expect(chainFlowSpy).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("normalizes UTC timezone offset to +0 and preserves non-zero timezone offsets for trend requests", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-19T10:00:15.000Z"));
    try {
      for (const { offsetFromGetTimezoneOffset, expectedTzOffset } of [
        { offsetFromGetTimezoneOffset: 0, expectedTzOffset: 0 },
        { offsetFromGetTimezoneOffset: -60, expectedTzOffset: 60 },
      ]) {
        const tzSpy = vi
          .spyOn(Date.prototype, "getTimezoneOffset")
          .mockReturnValue(offsetFromGetTimezoneOffset);
        const trendSpy = vi
          .spyOn(trafficApi, "getTrafficTrendAggregated")
          .mockResolvedValue([
            { time: "2026-12-19T09:50:00Z", upload: 10, download: 20 },
          ]);

        HarnessWebSocket.instances = [];
        const qc = new QueryClient({
          defaultOptions: { queries: { retry: false } },
        });
        const { unmount } = render(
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
            tzOffsetMinutes: expectedTzOffset,
          });
        });

        const btn30m = await screen.findByRole("button", {
          name: /30 min|30分钟/i,
        });
        fireEvent.click(btn30m);

        await waitFor(() => {
          expect(trendSpy).toHaveBeenCalled();
        });
        const call = trendSpy.mock.calls.find(
          (args) => args[0] === "inst-1" && args[1] === 30 && args[2] === 1,
        );
        expect(call).toBeDefined();
        expect(Object.is(call?.[4], expectedTzOffset)).toBe(true);

        unmount();
        tzSpy.mockRestore();
        trendSpy.mockRestore();
      }
    } finally {
      vi.useRealTimers();
    }
  });
});
