import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { ThemeProvider } from "@/components/providers/theme-provider";
import * as authModule from "@/lib/auth";
import * as trafficContextModule from "@/lib/traffic-context";
import { trafficApi } from "@/lib/api/traffic-api";
import type {
  DeviceDTO,
  DomainStats,
  IPStats,
  RuleChainFlowAll,
  TimeRange,
} from "@/lib/api/traffic-types";
import { DomainStatsTable } from "./domain-stats-table";
import { IPStatsTable } from "./ip-stats-table";
import { InteractiveRuleStats } from "./interactive-rule-stats";
import { InteractiveDeviceStats } from "./interactive-device-stats";
import { InteractiveProxyStats } from "./interactive-proxy-stats";
import TrafficOverviewPage from "@/pages/traffic/traffic-overview-page";

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ThemeProvider defaultTheme="light">
      <QueryClientProvider client={qc}>
        <MemoryRouter>{ui}</MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

const FIXED_RANGE: TimeRange = {
  start: "2026-12-18T00:00:00.000Z",
  end: "2026-12-19T00:00:00.000Z",
};

const SAMPLE_DOMAINS: DomainStats[] = Array.from({ length: 12 }, (_, idx) => {
  const rank = String(idx + 1).padStart(2, "0");
  return {
    domain: `d${rank}.example.com`,
    totalDownload: (12 - idx) * 1024 * 1024,
    totalUpload: (idx + 1) * 1024,
    totalConnections: (idx + 1) * 5,
    lastSeen: "2026-12-19T00:00:00Z",
    ips: [`198.51.100.${idx + 10}`],
    rules: ["MATCH"],
    chains: ["HK-Edge"],
  };
});

const SAMPLE_IPS: IPStats[] = Array.from({ length: 12 }, (_, idx) => ({
  ip: `198.51.100.${idx + 10}`,
  domains: [`host${idx + 1}.example.com`],
  totalDownload: (12 - idx) * 2048 * 1024,
  totalUpload: (idx + 1) * 512,
  totalConnections: (idx + 1) * 3,
  lastSeen: "2026-12-19T00:00:00Z",
  chains: ["HK-Edge"],
  geoIP: {
    countryCode: "US",
    countryName: "United States",
    city: "Los Angeles",
    asOrganization: "Example Net",
  },
}));

const SAMPLE_DEVICES: DeviceDTO[] = [
  {
    id: "dev-1",
    name: "Workstation",
    kind: "client",
    mac: "",
    ips: ["192.168.1.10"],
    notes: "",
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
  {
    id: "dev-2",
    name: "AppleTV",
    kind: "client",
    mac: "",
    ips: ["192.168.1.11"],
    notes: "",
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
  {
    id: "dev-3",
    name: "NAS-Box",
    kind: "host",
    mac: "",
    ips: ["198.51.100.10"],
    notes: "",
    created: "2026-12-19T00:00:00Z",
    updated: "2026-12-19T00:00:00Z",
  },
];

describe("Traffic interactive tables, chain flow, drilldowns, and trend contracts", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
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
    vi.spyOn(
      trafficContextModule,
      "useSharedTrafficWsSubscription",
    ).mockReturnValue("disconnected");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("paginates, sorts, searches, and expands DomainStatsTable with real detail queries", async () => {
    const ipDetailSpy = vi
      .spyOn(trafficApi, "getDomainIPDetails")
      .mockResolvedValue([
        {
          ip: "203.0.113.42",
          domains: ["d01.example.com"],
          totalDownload: 512 * 1024,
          totalUpload: 64 * 1024,
          totalConnections: 7,
          lastSeen: "2026-12-19T00:00:00Z",
          chains: ["HK-Edge"],
        },
      ]);
    const proxyDetailSpy = vi
      .spyOn(trafficApi, "getDomainProxyStats")
      .mockResolvedValue([
        {
          chain: "HK-Edge",
          totalDownload: 512 * 1024,
          totalUpload: 64 * 1024,
          totalConnections: 7,
        },
      ]);

    renderWithProviders(
      <DomainStatsTable
        domains={SAMPLE_DOMAINS}
        activeInstanceId="inst-1"
        timeRange={FIXED_RANGE}
        pageSize={10}
        richExpand
      />,
    );

    // Page 1 shows d01 (highest download), hides d12
    expect(screen.getAllByText("d01.example.com").length).toBeGreaterThan(0);
    expect(screen.queryByText("d12.example.com")).toBeNull();

    // Switch to page 2 -> shows d11 and d12
    const page2Buttons = screen.getAllByRole("button", { name: "2" });
    fireEvent.click(page2Buttons[page2Buttons.length - 1]);
    expect(screen.getByText("11-12 / 12")).toBeTruthy();
    expect(screen.getAllByText("d12.example.com").length).toBeGreaterThan(0);
    expect(screen.queryByText("d01.example.com")).toBeNull();

    // Sort by upload descending (default new column order is desc) -> d12 has highest upload, comes to page 1
    const page1Buttons = screen.getAllByRole("button", { name: "1" });
    fireEvent.click(page1Buttons[page1Buttons.length - 1]);
    expect(screen.getByText("1-10 / 12")).toBeTruthy();
    fireEvent.click(screen.getByText(i18n.t("traffic.domains.upload")));
    expect(screen.getAllByText("d12.example.com").length).toBeGreaterThan(0);

    // Search filters down to d01 and clicking row expands real IP & proxy details
    fireEvent.change(
      screen.getByPlaceholderText(i18n.t("traffic.domains.search")),
      { target: { value: "d01" } },
    );
    expect(screen.queryByText("d12.example.com")).toBeNull();

    const rowButtons = screen.getAllByRole("button");
    const d01Row = rowButtons.find((el) =>
      el.textContent?.includes("d01.example.com"),
    );
    expect(d01Row).toBeTruthy();
    fireEvent.click(d01Row!);

    await waitFor(() => {
      expect(ipDetailSpy).toHaveBeenCalledWith(
        "d01.example.com",
        "inst-1",
        FIXED_RANGE,
        undefined,
        undefined,
      );
      expect(proxyDetailSpy).toHaveBeenCalledWith(
        "d01.example.com",
        "inst-1",
        FIXED_RANGE,
        undefined,
        undefined,
      );
    });
    expect(
      (await screen.findAllByText("203.0.113.42")).length,
    ).toBeGreaterThan(0);
  });

  it("paginates, sorts, maps managed device names, and expands IPStatsTable details", async () => {
    const domainDetailSpy = vi
      .spyOn(trafficApi, "getIPDomainDetails")
      .mockResolvedValue([
        {
          domain: "mirror.example.com",
          totalDownload: 256 * 1024,
          totalUpload: 32 * 1024,
          totalConnections: 4,
          lastSeen: "2026-12-19T00:00:00Z",
          ips: ["198.51.100.10"],
          rules: ["MATCH"],
          chains: ["HK-Edge"],
        },
      ]);
    const proxyDetailSpy = vi
      .spyOn(trafficApi, "getIPProxyStats")
      .mockResolvedValue([
        {
          chain: "HK-Edge",
          totalDownload: 256 * 1024,
          totalUpload: 32 * 1024,
          totalConnections: 4,
        },
      ]);

    const deviceIPMap = new Map<string, DeviceDTO>([
      ["198.51.100.10", SAMPLE_DEVICES[2]],
    ]);

    renderWithProviders(
      <IPStatsTable
        ips={SAMPLE_IPS}
        activeInstanceId="inst-1"
        timeRange={FIXED_RANGE}
        pageSize={10}
        deviceIPMap={deviceIPMap}
        richExpand
      />,
    );

    // Managed device name shown alongside mapped IP
    expect(screen.getAllByText("NAS-Box").length).toBeGreaterThan(0);
    expect(screen.queryByText("198.51.100.21")).toBeNull();

    // Switch to page 2 -> shows 198.51.100.21
    const ipPage2Buttons = screen.getAllByRole("button", { name: "2" });
    fireEvent.click(ipPage2Buttons[ipPage2Buttons.length - 1]);
    expect(screen.getByText("11-12 / 12")).toBeTruthy();
    expect(screen.getAllByText("198.51.100.21").length).toBeGreaterThan(0);

    // Back to page 1 and expand 198.51.100.10 -> fetches IP domain details
    const ipPage1Buttons = screen.getAllByRole("button", { name: "1" });
    fireEvent.click(ipPage1Buttons[ipPage1Buttons.length - 1]);
    const ipRow = screen
      .getAllByRole("button")
      .find((el) => el.textContent?.includes("198.51.100.10"));
    expect(ipRow).toBeTruthy();
    fireEvent.click(ipRow!);

    await waitFor(() => {
      expect(domainDetailSpy).toHaveBeenCalledWith(
        "198.51.100.10",
        "inst-1",
        FIXED_RANGE,
        undefined,
        5000,
        undefined,
      );
      expect(proxyDetailSpy).toHaveBeenCalledWith(
        "198.51.100.10",
        "inst-1",
        FIXED_RANGE,
        undefined,
        undefined,
      );
    });
    expect(
      (await screen.findAllByText("mirror.example.com")).length,
    ).toBeGreaterThan(0);
  });

  it("selects rules in InteractiveRuleStats and renders UnifiedRuleChainFlow summary and details", async () => {
    const flowPayload: RuleChainFlowAll = {
      nodes: [
        {
          name: "DOMAIN-SUFFIX,alpha.example.com",
          layer: 0,
          nodeType: "rule",
          totalUpload: 1024,
          totalDownload: 8192,
          totalConnections: 12,
          rules: ["DOMAIN-SUFFIX,alpha.example.com"],
        },
        {
          name: "MATCH",
          layer: 0,
          nodeType: "rule",
          totalUpload: 512,
          totalDownload: 2048,
          totalConnections: 3,
          rules: ["MATCH"],
        },
        {
          name: "HK-01",
          layer: 1,
          nodeType: "proxy",
          totalUpload: 1536,
          totalDownload: 10240,
          totalConnections: 15,
          rules: ["DOMAIN-SUFFIX,alpha.example.com", "MATCH"],
        },
      ],
      links: [
        { source: 0, target: 2, rules: ["DOMAIN-SUFFIX,alpha.example.com"] },
        { source: 1, target: 2, rules: ["MATCH"] },
      ],
      rulePaths: {
        "DOMAIN-SUFFIX,alpha.example.com": {
          nodeIndices: [0, 2],
          linkIndices: [0],
        },
        MATCH: {
          nodeIndices: [1, 2],
          linkIndices: [1],
        },
      },
      maxLayer: 1,
    };

    const flowSpy = vi
      .spyOn(trafficApi, "getAllRuleChainFlows")
      .mockResolvedValue(flowPayload);
    const ruleDomainsSpy = vi
      .spyOn(trafficApi, "getRuleDomains")
      .mockImplementation(async (rule) => [
        {
          domain:
            rule === "MATCH"
              ? "match-target.example.com"
              : "alpha-target.example.com",
          totalDownload: 4096,
          totalUpload: 512,
          totalConnections: 5,
          lastSeen: "2026-12-19T00:00:00Z",
          ips: ["203.0.113.10"],
          rules: [rule],
          chains: ["HK-01"],
        },
      ]);
    vi.spyOn(trafficApi, "getRuleIPs").mockResolvedValue([]);

    renderWithProviders(
      <InteractiveRuleStats
        data={[
          {
            rule: "DOMAIN-SUFFIX,alpha.example.com",
            finalProxy: "HK-01",
            totalDownload: 8192,
            totalUpload: 1024,
            totalConnections: 12,
            lastSeen: "2026-12-19T00:00:00Z",
          },
          {
            rule: "MATCH",
            finalProxy: "HK-01",
            totalDownload: 2048,
            totalUpload: 512,
            totalConnections: 3,
            lastSeen: "2026-12-19T00:00:00Z",
          },
        ]}
        activeInstanceId="inst-1"
        gatewayEnabled={false}
        timeRange={FIXED_RANGE}
        autoRefresh={false}
      />,
    );

    // Default rule details load + lazy UnifiedRuleChainFlow mounts and fetches DAG
    expect(
      (await screen.findAllByText("alpha-target.example.com")).length,
    ).toBeGreaterThan(0);
    await waitFor(() => {
      expect(flowSpy).toHaveBeenCalledWith("inst-1", FIXED_RANGE);
    });
    expect(
      await screen.findByText(i18n.t("traffic.rules.chainFlow")),
    ).toBeTruthy();

    // Selecting second rule updates details and triggers show-all toggle safely
    const matchButton = screen
      .getAllByRole("button")
      .find((btn) => btn.textContent?.includes("MATCH"));
    expect(matchButton).toBeTruthy();
    fireEvent.click(matchButton!);

    await waitFor(() => {
      expect(ruleDomainsSpy).toHaveBeenCalledWith(
        "MATCH",
        "inst-1",
        FIXED_RANGE,
      );
    });
    expect(
      (await screen.findAllByText("match-target.example.com")).length,
    ).toBeGreaterThan(0);

    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("traffic.rules.showAll") }),
    );
    expect(screen.getByText(i18n.t("traffic.rules.chainFlow"))).toBeTruthy();
  });

  it("switches selected device and proxy in InteractiveDeviceStats and InteractiveProxyStats", async () => {
    const devDomainsSpy = vi
      .spyOn(trafficApi, "getDeviceDomains")
      .mockImplementation(async (ip) => [
        {
          domain:
            ip === "192.168.1.11"
              ? "stream.example.com"
              : "work.example.com",
          totalDownload: 2048,
          totalUpload: 256,
          totalConnections: 2,
          lastSeen: "2026-12-19T00:00:00Z",
          ips: ["198.51.100.55"],
          rules: ["MATCH"],
          chains: ["HK-01"],
        },
      ]);
    const devIPsSpy = vi.spyOn(trafficApi, "getDeviceIPs").mockResolvedValue([]);

    const deviceIPMap = new Map<string, DeviceDTO>([
      ["192.168.1.10", SAMPLE_DEVICES[0]],
      ["192.168.1.11", SAMPLE_DEVICES[1]],
    ]);

    renderWithProviders(
      <InteractiveDeviceStats
        data={[
          {
            sourceIP: "192.168.1.10",
            totalDownload: 10000,
            totalUpload: 2000,
            totalConnections: 20,
            lastSeen: "2026-12-19T00:00:00Z",
          },
          {
            sourceIP: "192.168.1.11",
            totalDownload: 4000,
            totalUpload: 1000,
            totalConnections: 8,
            lastSeen: "2026-12-19T00:00:00Z",
          },
        ]}
        managedDevices={SAMPLE_DEVICES}
        allowedKinds={["host", "client"]}
        deviceIPMap={deviceIPMap}
        activeInstanceId="inst-1"
        timeRange={FIXED_RANGE}
        autoRefresh={false}
      />,
    );

    expect(
      (await screen.findAllByText("work.example.com")).length,
    ).toBeGreaterThan(0);
    const appleTVItems = screen.getAllByText("AppleTV");
    fireEvent.click(appleTVItems[0]);

    await waitFor(() => {
      expect(devDomainsSpy).toHaveBeenCalledWith(
        "192.168.1.11",
        "inst-1",
        FIXED_RANGE,
      );
      expect(devIPsSpy).toHaveBeenCalledWith(
        "192.168.1.11",
        "inst-1",
        FIXED_RANGE,
      );
    });
    expect(
      (await screen.findAllByText("stream.example.com")).length,
    ).toBeGreaterThan(0);

    cleanup();

    const proxyDomainsSpy = vi
      .spyOn(trafficApi, "getProxyDomains")
      .mockImplementation(async (chain) => [
        {
          domain:
            chain === "DIRECT" ? "lan.example.com" : "edge.example.com",
          totalDownload: 4096,
          totalUpload: 512,
          totalConnections: 4,
          lastSeen: "2026-12-19T00:00:00Z",
          ips: ["198.51.100.66"],
          rules: ["MATCH"],
          chains: [chain],
        },
      ]);
    const proxyIPsSpy = vi
      .spyOn(trafficApi, "getProxyIPs")
      .mockResolvedValue([]);

    renderWithProviders(
      <InteractiveProxyStats
        data={[
          {
            chain: "HK-01",
            totalDownload: 8000,
            totalUpload: 1000,
            totalConnections: 15,
            lastSeen: "2026-12-19T00:00:00Z",
          },
          {
            chain: "DIRECT",
            totalDownload: 3000,
            totalUpload: 500,
            totalConnections: 6,
            lastSeen: "2026-12-19T00:00:00Z",
          },
        ]}
        activeInstanceId="inst-1"
        timeRange={FIXED_RANGE}
        autoRefresh={false}
      />,
    );

    expect(
      (await screen.findAllByText("edge.example.com")).length,
    ).toBeGreaterThan(0);
    const directItems = screen.getAllByText("DIRECT");
    fireEvent.click(directItems[0]);

    await waitFor(() => {
      expect(proxyDomainsSpy).toHaveBeenCalledWith(
        "DIRECT",
        "inst-1",
        FIXED_RANGE,
      );
      expect(proxyIPsSpy).toHaveBeenCalledWith(
        "DIRECT",
        "inst-1",
        FIXED_RANGE,
      );
    });
    expect(
      (await screen.findAllByText("lan.example.com")).length,
    ).toBeGreaterThan(0);
  });

  it("passes exact bucketMinutes and tzOffsetMinutes across 24h, local 30m, and 7d trend windows", async () => {
    const expectedTzOffset = -new Date().getTimezoneOffset() || 0;
    const trendSpy = vi
      .spyOn(trafficApi, "getTrafficTrendAggregated")
      .mockResolvedValue([
        {
          time: "2026-12-18T23:50:00Z",
          upload: 1024,
          download: 4096,
        },
        {
          time: "2026-12-19T00:00:00Z",
          upload: 2048,
          download: 8192,
        },
      ]);

    const contextSpy = vi
      .spyOn(trafficContextModule, "useTrafficContext")
      .mockReturnValue({
        instances: [],
        activeInstanceId: "inst-1",
        activeInstance: undefined,
        setActiveInstanceId: vi.fn(),
        timePreset: "24h",
        timeRange: FIXED_RANGE,
        stableRange: FIXED_RANGE,
        setTimeRange: vi.fn(),
        autoRefresh: false,
        setAutoRefresh: vi.fn(),
        backendStatus: "healthy",
        wsStatus: "disconnected",
        wsGrantedKeys: new Set(),
        summary: {
          totalConnections: 10,
          totalUpload: 3072,
          totalDownload: 12288,
          totalDomains: 2,
          totalIPs: 2,
          totalProxies: 1,
          topDomains: [],
          topIPs: [],
          proxyStats: [],
          ruleStats: [],
          countryStats: [],
        },
        countryData: [],
        summaryError: null,
        isLoading: false,
        isRefreshing: false,
        refreshNow: vi.fn(),
        registerWsSubscription: () => () => {},
        managedDevices: [],
        allowedDeviceKinds: [],
        deviceIPMap: new Map(),
      });

    renderWithProviders(<TrafficOverviewPage />);

    // Initial 24h range -> 1440 minutes, 10-minute buckets, local tzOffsetMinutes
    await waitFor(() => {
      expect(trendSpy).toHaveBeenCalledWith(
        "inst-1",
        1440,
        10,
        FIXED_RANGE,
        expectedTzOffset,
      );
    });

    // Switch local trend quick button to 30m -> 30 minutes, 1-minute buckets, same tzOffsetMinutes
    fireEvent.click(screen.getByRole("button", { name: "30分钟" }));
    await waitFor(() => {
      expect(trendSpy).toHaveBeenCalledWith(
        "inst-1",
        30,
        1,
        {
          start: "2026-12-18T23:30:00.000Z",
          end: "2026-12-19T00:00:00.000Z",
        },
        expectedTzOffset,
      );
    });

    // Multi-day 7d range -> daily 1440-minute buckets and local tzOffsetMinutes
    cleanup();
    trendSpy.mockClear();
    const sevenDayRange: TimeRange = {
      start: "2026-12-12T00:00:00.000Z",
      end: "2026-12-19T00:00:00.000Z",
    };
    contextSpy.mockReturnValue({
      instances: [],
      activeInstanceId: "inst-1",
      activeInstance: undefined,
      setActiveInstanceId: vi.fn(),
      timePreset: "7d",
      timeRange: sevenDayRange,
      stableRange: sevenDayRange,
      setTimeRange: vi.fn(),
      autoRefresh: false,
      setAutoRefresh: vi.fn(),
      backendStatus: "healthy",
      wsStatus: "disconnected",
      wsGrantedKeys: new Set(),
      summary: null,
      countryData: [],
      summaryError: null,
      isLoading: false,
      isRefreshing: false,
      refreshNow: vi.fn(),
      registerWsSubscription: () => () => {},
      managedDevices: [],
      allowedDeviceKinds: [],
      deviceIPMap: new Map(),
    });

    renderWithProviders(<TrafficOverviewPage />);

    await waitFor(() => {
      expect(trendSpy).toHaveBeenCalledWith(
        "inst-1",
        10080,
        1440,
        sevenDayRange,
        expectedTzOffset,
      );
    });
  });
});
