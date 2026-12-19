import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import "@/i18n";
import { netdiagApi } from "@/lib/api/netdiag-api";
import { systemApi } from "@/lib/api/system-api";
import * as authModule from "@/lib/auth";
import { exposureApi } from "@/lib/api/exposure-api";
import { acmeApi } from "@/lib/api/acme-api";
import {
  saveTrafficInstanceId,
  selectDefaultMihomoInstance,
} from "@/lib/queries/mihomo-queries";
import { useRollingTimeRange } from "@/lib/hooks/use-stable-time-range";
import { getSummaryQueryKey } from "@/lib/queries/stats-query-keys";
import { trafficApi } from "@/lib/api/traffic-api";
import { tunnelApi } from "@/lib/api/tunnel-api";
import * as wsModule from "@/lib/hooks/use-traffic-ws";
import { OverviewPage } from "./overview-page";
import { TrafficLayout } from "./traffic/traffic-layout";
import type { MihomoInstanceDTO, StatsSummary } from "@/lib/api/traffic-types";

const INST_DISABLED: MihomoInstanceDTO = {
  id: "inst-disabled",
  name: "disabled-node",
  controller_url: "http://127.0.0.1:9091",
  secret: "",
  config_path: "",
  reload_path: "",
  manage_config: false,
  auto_apply_owned: false,
  collect_traffic: false,
  enabled: false,
  created: "2026-12-10T00:00:00Z",
  updated: "2026-12-10T00:00:00Z",
};

const INST_ENABLED_ONLY: MihomoInstanceDTO = {
  id: "inst-enabled",
  name: "enabled-only",
  controller_url: "http://127.0.0.1:9092",
  secret: "",
  config_path: "",
  reload_path: "",
  manage_config: false,
  auto_apply_owned: false,
  collect_traffic: false,
  enabled: true,
  created: "2026-12-11T00:00:00Z",
  updated: "2026-12-11T00:00:00Z",
};

const INST_COLLECTING: MihomoInstanceDTO = {
  id: "inst-collecting",
  name: "collecting-node",
  controller_url: "http://127.0.0.1:9093",
  secret: "",
  config_path: "",
  reload_path: "",
  manage_config: false,
  auto_apply_owned: false,
  collect_traffic: true,
  enabled: true,
  created: "2026-12-12T00:00:00Z",
  updated: "2026-12-12T00:00:00Z",
};

const SUMMARY_24H: StatsSummary = {
  totalUpload: 2048,
  totalDownload: 16384,
  totalConnections: 42,
  totalDomains: 5,
  totalIPs: 4,
  totalProxies: 2,
  totalRules: 2,
  topDomains: [],
  topIPs: [],
  proxyStats: [],
  countryStats: [],
  deviceStats: [],
};

describe("Overview and Traffic shared selection and cache policy", () => {
  beforeEach(() => {
    window.localStorage.clear();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-12-19T10:15:32.000Z"));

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

    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "ok",
      data: {
        version: "v1.0.0",
        commit: "abc1234",
        build_time: "2026-12-19T00:00:00Z",
      },
    });
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue({
      current_version: "v1.0.0",
      commit: "abc1234",
      build_time: "2026-12-19T00:00:00Z",
      deployment: "systemd",
      update_policy: "manual",
      update_available: false,
    });
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
    vi.spyOn(exposureApi, "listExposures").mockResolvedValue({ items: [] });
    vi.spyOn(tunnelApi, "listServers").mockResolvedValue({ items: [] });
    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: false,
      items: [],
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: [INST_DISABLED, INST_ENABLED_ONLY],
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(trafficApi, "getSummary").mockResolvedValue(SUMMARY_24H);
    vi.spyOn(trafficApi, "getCountries").mockResolvedValue([]);
    vi.spyOn(wsModule, "useTrafficWebSocket").mockReturnValue({
      status: "disconnected",
      lastUpdatedAt: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("selects default mihomo instance deterministically without hijacking explicit valid selections", () => {
    // Empty collection -> undefined
    expect(selectDefaultMihomoInstance([], "inst-enabled")).toBeUndefined();

    // Valid saved selection wins even when an enabled+collecting instance exists
    expect(
      selectDefaultMihomoInstance(
        [INST_DISABLED, INST_ENABLED_ONLY, INST_COLLECTING],
        "inst-disabled",
      )?.id,
    ).toBe("inst-disabled");

    // Stale saved ID falls back to enabled && collect_traffic -> enabled -> first
    expect(
      selectDefaultMihomoInstance(
        [INST_DISABLED, INST_ENABLED_ONLY, INST_COLLECTING],
        "inst-deleted",
      )?.id,
    ).toBe("inst-collecting");

    expect(
      selectDefaultMihomoInstance(
        [INST_DISABLED, INST_ENABLED_ONLY],
        "inst-deleted",
      )?.id,
    ).toBe("inst-enabled");

    expect(
      selectDefaultMihomoInstance([INST_DISABLED], "inst-deleted")?.id,
    ).toBe("inst-disabled");
  });

  it("picks the same enabled instance and reuses 24h summary and managed devices cache between Overview and Traffic", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const first = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/"]}>
          <OverviewPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(trafficApi.getSummary).toHaveBeenCalledTimes(1);
    });
    expect(trafficApi.getSummary).toHaveBeenCalledWith("inst-enabled", {
      start: "2026-12-18T10:15:00.000Z",
      end: "2026-12-19T10:15:00.000Z",
    });
    expect(trafficApi.listManagedDevices).toHaveBeenCalledTimes(1);

    first.unmount();

    // Mounting TrafficLayout in the same minute window must hit the same summary & devices cache
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/traffic"]}>
          <Routes>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route index element={<div data-testid="traffic-child" />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(trafficApi.getCountries).toHaveBeenCalledWith("inst-enabled", 50, {
        start: "2026-12-18T10:15:00.000Z",
        end: "2026-12-19T10:15:00.000Z",
      });
    });

    expect(trafficApi.getSummary).toHaveBeenCalledTimes(1);
    expect(trafficApi.listManagedDevices).toHaveBeenCalledTimes(1);

    // Advancing past the minute boundary isolates cache and requests the new minute window
    await act(async () => {
      vi.advanceTimersByTime(28_000); // 10:15:32 -> 10:16:00
    });

    await waitFor(() => {
      expect(trafficApi.getSummary).toHaveBeenCalledWith("inst-enabled", {
        start: "2026-12-18T10:16:00.000Z",
        end: "2026-12-19T10:16:00.000Z",
      });
    });

    // Different windows remain isolated in QueryClient cache
    const cached1015 = qc.getQueryData(
      getSummaryQueryKey("inst-enabled", {
        start: "2026-12-18T10:15:00.000Z",
        end: "2026-12-19T10:15:00.000Z",
      }),
    );
    const cached1016 = qc.getQueryData(
      getSummaryQueryKey("inst-enabled", {
        start: "2026-12-18T10:16:00.000Z",
        end: "2026-12-19T10:16:00.000Z",
      }),
    );
    expect(cached1015).toBeDefined();
    expect(cached1016).toBeDefined();
  });

  it("preserves explicit saved instance across background instance list refresh", async () => {
    saveTrafficInstanceId("inst-enabled");
    const listSpy = vi
      .spyOn(trafficApi, "listMihomoInstances")
      .mockResolvedValue({
        items: [INST_DISABLED, INST_ENABLED_ONLY, INST_COLLECTING],
      });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/"]}>
          <OverviewPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(trafficApi.getSummary).toHaveBeenCalledWith(
        "inst-enabled",
        expect.anything(),
      );
    });
    expect(listSpy).toHaveBeenCalledTimes(1);
  });

  it("does not drift paused or custom rolling time ranges across minute boundaries", () => {
    const { result, rerender } = renderHook(
      ({ autoRefresh }) =>
        useRollingTimeRange({ initialPreset: "24h", autoRefresh }),
      { initialProps: { autoRefresh: false } },
    );

    const initialStable = result.current.stableRange;
    expect(initialStable).toEqual({
      start: "2026-12-18T10:15:00.000Z",
      end: "2026-12-19T10:15:00.000Z",
    });

    act(() => {
      vi.advanceTimersByTime(120_000);
    });
    expect(result.current.stableRange).toEqual(initialStable);

    // Enabling autoRefresh resumes minute-boundary advancement
    rerender({ autoRefresh: true });
    act(() => {
      vi.advanceTimersByTime(30_000); // crosses next minute boundary
    });
    expect(result.current.stableRange?.end).not.toBe(initialStable?.end);

    // Custom range stays frozen even with autoRefresh enabled
    const customRange = {
      start: "2026-12-10T00:00:00.000Z",
      end: "2026-12-11T00:00:00.000Z",
    };
    act(() => {
      result.current.setTimeRange(customRange, "custom");
    });
    act(() => {
      vi.advanceTimersByTime(180_000);
    });
    expect(result.current.stableRange).toEqual(customRange);
  });
});
