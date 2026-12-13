import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import userEvent from "@testing-library/user-event";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/traffic-api";
import * as proxyApi from "@/lib/proxy-api";
import * as wsModule from "@/lib/use-traffic-ws";
import type { MihomoInstanceDTO } from "@/lib/traffic-types";
import { ProxyLayout } from "@/pages/proxy/proxy-layout";
import { useProxyContext } from "@/pages/proxy/proxy-context";
import { TrafficLayout } from "@/pages/traffic/traffic-layout";
import { useTrafficContext } from "@/pages/traffic/traffic-context";
import { MIHOMO_INSTANCES_QUERY_KEY } from "./mihomo-queries";

const SAMPLE_INSTANCES: MihomoInstanceDTO[] = [
  {
    id: "inst-alpha",
    name: "edge-gateway",
    controller_url: "http://127.0.0.1:9090",
    secret: "sec-demo",
    config_path: "/data/mihomo/config.yaml",
    reload_path: "/root/.config/mihomo/config.yaml",
    manage_config: true,
    auto_apply_owned: true,
    proxy_mode: "full",
    auto_apply_subscriptions: false,
    collect_traffic: true,
    enabled: true,
    created: "2026-12-11T08:00:00Z",
    updated: "2026-12-11T08:00:00Z",
  },
];

function ProxyProbe() {
  const { instanceId, instances } = useProxyContext();
  return (
    <div>
      <span data-testid="proxy-probe">
        proxy:{instanceId}:{instances.length}
      </span>
      <Link to="/traffic">go-traffic</Link>
    </div>
  );
}

function TrafficProbe() {
  const { activeInstanceId, instances } = useTrafficContext();
  return (
    <div>
      <span data-testid="traffic-probe">
        traffic:{activeInstanceId}:{instances.length}
      </span>
      <Link to="/proxy">go-proxy</Link>
    </div>
  );
}

describe("mihomoInstancesQueryOptions cache shape consistency", () => {
  beforeEach(() => {
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u-admin",
        email: "admin@example.com",
        name: "admin",
        role: "admin",
      },
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: SAMPLE_INSTANCES,
    });
    vi.spyOn(trafficApi, "getSummary").mockResolvedValue({
      totalUpload: 0,
      totalDownload: 0,
      totalConnections: 0,
      totalDomains: 0,
      totalIPs: 0,
      totalRules: 0,
      totalProxies: 0,
      topDomains: [],
      topIPs: [],
      hourlyStats: [],
      ruleStats: [],
      proxyStats: [],
      countryStats: [],
      deviceStats: [],
    });
    vi.spyOn(trafficApi, "getCountries").mockResolvedValue([]);
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
      instance_id: "inst-alpha",
      instance_name: "edge-gateway",
      manage_config: true,
      proxy_mode: "full",
      auto_apply_subscriptions: false,
      last_proxy_apply_sha256: "abc",
      current_config_sha256: "abc",
      externally_modified: false,
      can_enable_full: true,
      latest_import_id: "imp-1",
      latest_import_at: "2026-12-11T09:00:00Z",
      latest_round_trip_ok: true,
      counts: {
        manual_nodes: 0,
        sources: 0,
        groups: 0,
        rule_providers: 0,
        rules: 0,
        managed_rules: 0,
      },
      has_pending_changes: false,
    });
    vi.spyOn(wsModule, "useTrafficWebSocket").mockReturnValue({
      status: "connected",
      lastUpdatedAt: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("shares canonical { items } shape seamlessly when navigating Proxy -> Traffic -> Proxy", async () => {
    const user = userEvent.setup();
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/proxy"]}>
          <Routes>
            <Route path="/proxy" element={<ProxyLayout />}>
              <Route index element={<ProxyProbe />} />
            </Route>
            <Route path="/traffic" element={<TrafficLayout />}>
              <Route index element={<TrafficProbe />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // 首先在 /proxy 加载实例列表
    await waitFor(() => {
      expect(screen.getByTestId("proxy-probe")).toHaveTextContent(
        "proxy:inst-alpha:1",
      );
    });

    // 验证缓存中保存的是规范对象 { items: [...] } 而非裸数组
    const cached = qc.getQueryData<{ items: MihomoInstanceDTO[] }>(
      MIHOMO_INSTANCES_QUERY_KEY,
    );
    expect(Array.isArray(cached)).toBe(false);
    expect(cached?.items).toHaveLength(1);
    expect(cached?.items[0]?.id).toBe("inst-alpha");

    // 跳转到 /traffic，共享同一 QueryClient 不会发生结构冲突
    await user.click(screen.getByText("go-traffic"));
    await waitFor(() => {
      expect(screen.getByTestId("traffic-probe")).toHaveTextContent(
        "traffic:inst-alpha:1",
      );
    });

    // 再切回 /proxy，依然正常工作
    await user.click(screen.getByText("go-proxy"));
    await waitFor(() => {
      expect(screen.getByTestId("proxy-probe")).toHaveTextContent(
        "proxy:inst-alpha:1",
      );
    });
  });
});
