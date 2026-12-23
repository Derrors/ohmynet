import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import { deviceApi } from "@/lib/api/device-api";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import DevicesPage from "./devices-page";
import { DeviceDetailDialog } from "./device-detail-dialog";
import DeviceTopologyPage from "./device-topology-page";
import DiscoverySettingsPage from "../settings/discovery-settings-page";

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Devices, Discovery, ONT Detail, and Topology UI", () => {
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
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([]);
    vi.spyOn(deviceApi, "getTopology").mockResolvedValue({
      generated_at: "2026-12-20T00:00:00Z",
      nat_type: "unknown",
      nodes: [],
      edges: [],
      subnets: [],
      summary: {
        total_devices: 0,
        confirmed_devices: 0,
        pending_devices: 0,
        online_devices: 0,
        offline_devices: 0,
        has_ont: false,
        has_router: false,
        nat_type: "unknown",
      },
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders confirmed, pending, and ignored MAC tabs with confirm/merge/ignore workflows", async () => {
    const confirmedDev: DeviceDTO = {
      id: "dev-nas",
      name: "Home NAS",
      kind: "host",
      mac: "00:00:5e:00:53:01",
      alias_macs: [],
      ips: ["192.168.1.10"],
      discovered_ips: [],
      source: "manual",
      confirmed: true,
      notes: "",
      created: "2026-12-12T01:00:00Z",
      updated: "2026-12-12T01:00:00Z",
    };
    const pendingDev: DeviceDTO = {
      id: "dev-pend-1",
      name: "LivingTV",
      kind: "client",
      mac: "02:00:00:00:00:11",
      alias_macs: [],
      ips: [],
      discovered_ips: [
        {
          ip: "192.168.1.55",
          family: 4,
          last_seen: "2026-12-12T02:00:00Z",
          sources: ["neighbor", "mdns"],
        },
      ],
      source: "discovered",
      confirmed: false,
      hostname: "LivingTV",
      mac_randomized: true,
      notes: "",
      created: "2026-12-12T02:00:00Z",
      updated: "2026-12-12T02:00:00Z",
    };

    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [confirmedDev, pendingDev],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: ["192.168.1.222"],
    });
    vi.spyOn(deviceApi, "listIgnoredMACs").mockResolvedValue({
      items: [
        {
          id: "ign-1",
          mac: "02:00:00:00:00:99",
          note: "guest phone",
          created: "2026-12-12T02:00:00Z",
        },
      ],
    });
    const confirmSpy = vi
      .spyOn(deviceApi, "confirmDevice")
      .mockResolvedValue({ ...pendingDev, confirmed: true });
    const unignoreSpy = vi
      .spyOn(deviceApi, "removeIgnoredMAC")
      .mockResolvedValue(undefined);

    renderWithProviders(<DevicesPage />);

    // 确认页显示已确认设备与未匹配流量 IP 提示
    const confirmedTable = await screen.findByRole("table");
    expect(within(confirmedTable).getByText("Home NAS")).toBeTruthy();
    expect(screen.getByText(/192\.168\.1\.222/)).toBeTruthy();

    // 切换到「待确认」标签，确认待确认设备
    fireEvent.click(screen.getByRole("button", { name: /待确认/ }));
    expect((await screen.findAllByText("LivingTV")).length).toBeGreaterThan(0);
    const pendingTable = screen.getByRole("table");
    fireEvent.click(within(pendingTable).getByRole("button", { name: "确认" }));
    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledWith("dev-pend-1");
    });

    // 切换到「已忽略 MAC」标签并取消忽略
    fireEvent.click(screen.getByRole("button", { name: /已忽略 MAC/ }));
    expect(await screen.findByText("02:00:00:00:00:99")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "取消忽略" }));
    await waitFor(() => {
      expect(unignoreSpy).toHaveBeenCalledWith("ign-1");
    });
  });

  it("renders DeviceDetailDialog with alias MAC removal, restore auto OUI, and ONT card/config", async () => {
    const ontDevice: DeviceDTO = {
      id: "dev-ont-1",
      name: "ZTE ONT",
      kind: "ont",
      mac: "00:00:5e:00:53:02",
      alias_macs: ["02:00:00:00:00:aa", "02:00:00:00:00:bb"],
      ips: ["192.168.1.1"],
      discovered_ips: [
        {
          ip: "2001:db8::1",
          family: 6,
          last_seen: "2026-12-12T03:00:00Z",
          sources: ["neighbor"],
        },
      ],
      hostname: "zte-ont",
      vendor: "",
      vendor_source: "manual",
      adapter: "zte-ont-web",
      adapter_config: {
        adapter: "zte-ont-web",
        address: "http://192.168.1.1",
        username: "admin",
        password_set: true,
        poll_interval_sec: 300,
        low_rx_power_threshold_dbm: -27,
        enabled: true,
      },
      adapter_status: {
        state: "auth_failed",
        auto_poll_paused: true,
        error_category: "auth_failed",
        pon_status: "O5",
        pon_registered: true,
        rx_power_dbm: -28.5,
        tx_power_dbm: 2.1,
        wan_ipv4: "198.51.100.42",
        wan_ipv6: "2001:db8::42",
        uptime_seconds: 90061,
      },
      notes: "",
      created: "2026-12-12T01:00:00Z",
      updated: "2026-12-12T03:00:00Z",
    };

    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({
      items: [
        {
          id: "obs-1",
          mac: "00:00:5e:00:53:02",
          ip: "192.168.1.1",
          source: "neighbor",
          last_seen: "2026-12-12T03:00:00Z",
        },
      ],
    });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([
      {
        id: "sub-ont-1",
        name: "Home Proxy Sub",
        instance: "inst-1",
        instance_name: "Home Mihomo",
        token_prefix: "ohm_1234",
        format: "mihomo_profile",
        enabled: true,
        fetch_count: 5,
      },
    ]);
    const updateSpy = vi
      .spyOn(trafficApi, "updateManagedDevice")
      .mockResolvedValue(ontDevice);
    const refreshSpy = vi
      .spyOn(deviceApi, "refreshONTAdapter")
      .mockResolvedValue({ status: ontDevice.adapter_status!, cached: false });
    const configSpy = vi
      .spyOn(deviceApi, "configureONTAdapter")
      .mockResolvedValue(ontDevice);

    renderWithProviders(
      <DeviceDetailDialog
        device={ontDevice}
        open={true}
        onOpenChange={vi.fn()}
        isAdmin={true}
      />,
    );

    // 验证附属 MAC 显示与移除调用
    expect(screen.getByText("02:00:00:00:00:aa")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: /移除附属 MAC 02:00:00:00:00:aa/ }),
    );
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("dev-ont-1", {
        alias_macs: ["02:00:00:00:00:bb"],
      });
    });

    // 验证「恢复自动识别」调用 reset_vendor_auto: true
    fireEvent.click(screen.getByRole("button", { name: /恢复自动识别/ }));
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("dev-ont-1", {
        reset_vendor_auto: true,
      });
    });

    // 验证关联订阅展示
    await waitFor(() => {
      expect(screen.getByText("Home Proxy Sub")).toBeTruthy();
    });
    expect(screen.getByText(/ohm_1234/)).toBeTruthy();

    // 验证光猫状态卡片（auth_failed 暂停提示、低光功率数值、WAN IPv4、立即刷新按钮）
    expect(screen.getByText(/已自动暂停轮询/)).toBeTruthy();
    expect(screen.getByText(/-28\.5/)).toBeTruthy();
    expect(screen.getByText("198.51.100.42")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /立即刷新/ }));
    await waitFor(() => {
      expect(refreshSpy).toHaveBeenCalledWith("dev-ont-1");
    });

    // 验证密码输入框永不预填密码，且账号角色默认 user 并支持切换提交
    const pwdInput = screen.getByLabelText(/密码/) as HTMLInputElement;
    expect(pwdInput.value).toBe("");
    const roleSelect = screen.getByLabelText(/账号角色/) as HTMLSelectElement;
    expect(roleSelect.value).toBe("user");
    fireEvent.change(roleSelect, { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: /保存配置/ }));
    await waitFor(() => {
      expect(configSpy).toHaveBeenCalledWith(
        "dev-ont-1",
        expect.objectContaining({ account_type: "admin" }),
      );
    });
  });

  it("renders non-paused session_expired notice for ONT adapter", async () => {
    const ontDevice: DeviceDTO = {
      id: "dev-ont-session",
      name: "China Unicom ONT",
      kind: "ont",
      kind_source: "manual",
      name_source: "manual",
      mac: "00:00:5e:00:53:09",
      ips: ["192.168.1.1"],
      source: "manual",
      confirmed: true,
      adapter: "zte-ont-web",
      adapter_config: {
        adapter: "zte-ont-web",
        address: "http://192.168.1.1",
        username: "user",
        password_set: true,
        poll_interval_sec: 300,
        low_rx_power_threshold_dbm: -27,
        enabled: true,
      },
      adapter_status: {
        state: "session_expired",
        auto_poll_paused: false,
        error_category: "session_expired",
        error_message: "ONT session expired during read",
      },
      notes: "",
      created: "2026-12-15T01:00:00Z",
      updated: "2026-12-15T03:00:00Z",
    };

    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({ items: [] });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([]);

    renderWithProviders(
      <DeviceDetailDialog
        device={ontDevice}
        open={true}
        onOpenChange={vi.fn()}
        isAdmin={true}
        onEdit={vi.fn()}
      />,
    );

    expect(screen.getByText(/自动轮询未暂停/)).toBeTruthy();
    expect(screen.getByText(/连续 3 次会话失效/)).toBeTruthy();
    expect(screen.queryByText(/已自动暂停轮询/)).toBeNull();
    expect(screen.getByText(/状态: 会话失效/)).toBeTruthy();
  });

  it("renders escalated pause notice after 3 consecutive session expirations", async () => {
    const ontDevice: DeviceDTO = {
      id: "dev-ont-escalated",
      name: "China Unicom ONT",
      kind: "ont",
      kind_source: "manual",
      name_source: "manual",
      mac: "00:00:5e:00:53:10",
      ips: ["192.168.1.1"],
      source: "manual",
      confirmed: true,
      adapter: "zte-ont-web",
      adapter_config: {
        adapter: "zte-ont-web",
        address: "http://192.168.1.1",
        username: "user",
        password_set: true,
        poll_interval_sec: 300,
        low_rx_power_threshold_dbm: -27,
        enabled: true,
      },
      adapter_status: {
        state: "auth_failed",
        auto_poll_paused: true,
        consecutive_session_expired: 3,
        error_category: "auth_failed",
        error_message:
          "ONT session expired 3 consecutive times; escalated to auth_failed and paused automatic polling",
      },
      notes: "",
      created: "2026-12-15T01:00:00Z",
      updated: "2026-12-15T03:00:00Z",
    };

    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({ items: [] });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([]);

    renderWithProviders(
      <DeviceDetailDialog
        device={ontDevice}
        open={true}
        onOpenChange={vi.fn()}
        isAdmin={true}
        onEdit={vi.fn()}
      />,
    );

    expect(screen.getByText(/连续 3 次出现会话失效/)).toBeTruthy();
    expect(screen.getByText(/状态: 认证失败/)).toBeTruthy();
  });

  it("renders paused notice when ONT web login is rate_limited", async () => {
    const ontDevice: DeviceDTO = {
      id: "dev-ont-ratelimited",
      name: "China Unicom ONT",
      kind: "ont",
      kind_source: "manual",
      name_source: "manual",
      mac: "00:00:5e:00:53:10",
      ips: ["192.168.1.1"],
      source: "manual",
      confirmed: true,
      adapter: "zte-ont-web",
      adapter_config: {
        adapter: "zte-ont-web",
        address: "http://192.168.1.1",
        username: "user",
        password_set: true,
        poll_interval_sec: 300,
        low_rx_power_threshold_dbm: -27,
        enabled: true,
      },
      adapter_status: {
        state: "rate_limited",
        auto_poll_paused: true,
        consecutive_session_expired: 2,
        error_category: "rate_limited",
        error_message: "ONT web login is temporarily locked",
      },
      notes: "",
      created: "2026-12-15T01:00:00Z",
      updated: "2026-12-15T03:00:00Z",
    };

    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({ items: [] });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([]);

    renderWithProviders(
      <DeviceDetailDialog
        device={ontDevice}
        open={true}
        onOpenChange={vi.fn()}
        isAdmin={true}
        onEdit={vi.fn()}
      />,
    );

    expect(screen.getByText(/光猫网页登录已触发锁定或限流/)).toBeTruthy();
    expect(screen.getByText(/状态: 已限流/)).toBeTruthy();
  });

  it("renders DeviceTopologyPage with name+IP device cards, animations, path highlight, and detail drawer", async () => {
    vi.spyOn(deviceApi, "getTopology").mockResolvedValue({
      generated_at: "2026-12-12T03:00:00Z",
      nat_type: "double_nat",
      subnets: [
        {
          cidr: "192.168.1.0/24",
          label: "192.168.1.0/24",
          device_count: 3,
          online_count: 2,
          pending_count: 1,
        },
      ],
      summary: {
        total_devices: 4,
        confirmed_devices: 3,
        pending_devices: 1,
        online_devices: 3,
        offline_devices: 1,
        has_ont: true,
        has_router: true,
        nat_type: "double_nat",
      },
      nodes: [
        {
          id: "ont-1",
          role: "ont",
          label: "ZTE ONT",
          subtitle: "O5 · -19.5 dBm",
          status: "ok",
          confirmed: true,
          online: true,
          device_id: "dev-ont-1",
          ips: ["192.168.1.254"],
          meta: { rx_power_dbm: -19.5 },
        },
        {
          id: "router",
          role: "router",
          label: "Home Router",
          subtitle: "ModelX-9000",
          status: "ok",
          confirmed: true,
          online: true,
          ips: ["2001:db8::1", "192.168.1.1"],
        },
        {
          id: "subnet",
          role: "subnet",
          label: "192.168.1.0/24",
          status: "ok",
          confirmed: true,
          online: true,
        },
        {
          id: "nas",
          role: "nas",
          label: "ohmynet NAS",
          subtitle: "eth0 · 192.168.1.2",
          status: "ok",
          confirmed: true,
          online: true,
          ips: ["192.168.1.2"],
        },
        {
          id: "dev-pend",
          role: "device",
          label: "NewPhone",
          subtitle: "Acme Mobile",
          status: "warn",
          confirmed: false,
          online: true,
          device_id: "dev-pend-1",
          ips: ["192.168.1.66"],
        },
        {
          id: "dev-off",
          role: "device",
          label: "OldTablet",
          subtitle: "Legacy Vendor",
          status: "offline",
          confirmed: true,
          online: false,
          device_id: "dev-off-1",
          ips: ["192.168.1.77"],
        },
      ],
      edges: [
        { id: "e1", source: "ont-1", target: "router", label: "WAN" },
        { id: "e2", source: "router", target: "subnet", label: "LAN" },
        { id: "e3", source: "subnet", target: "nas" },
        { id: "e4", source: "subnet", target: "dev-pend", label: "pending", dashed: true },
        { id: "e5", source: "subnet", target: "dev-off" },
      ],
    });

    const { container } = renderWithProviders(<DeviceTopologyPage />);

    expect(await screen.findByText(/双重 NAT/)).toBeTruthy();

    const svg = container.querySelector('svg[role="img"]');
    expect(svg).toBeTruthy();
    expect(svg?.getAttribute("data-animations-enabled")).toBe("true");

    // 每个设备节点仅展示「设备名称 + IP」（优先 IPv4），不展示厂商/型号/接口/光功率或角标文字
    const textOfNode = (id: string) =>
      Array.from(
        container.querySelectorAll(`g[data-node-id="${id}"] text`),
      ).map((el) => el.textContent);

    expect(textOfNode("ont-1")).toEqual(["ZTE ONT", "192.168.1.254"]);
    expect(textOfNode("router")).toEqual(["Home Router", "192.168.1.1"]);
    expect(textOfNode("nas")).toEqual(["ohmynet NAS", "192.168.1.2"]);
    expect(textOfNode("dev-pend")).toEqual(["NewPhone", "192.168.1.66"]);
    expect(textOfNode("dev-off")).toEqual(["OldTablet", "192.168.1.77"]);
    expect(textOfNode("subnet")).toEqual(["192.168.1.0/24", "3 台设备"]);

    expect(screen.queryByText("O5 · -19.5 dBm")).toBeNull();
    expect(screen.queryByText("ModelX-9000")).toBeNull();
    expect(screen.queryByText("eth0 · 192.168.1.2")).toBeNull();
    expect(screen.queryByText("Acme Mobile")).toBeNull();
    expect(screen.queryByText("pending")).toBeNull();

    // 默认开启动效：活跃链路有流动脉冲，在线节点有状态波纹，离线链路无脉冲
    expect(container.querySelectorAll('[data-edge-pulse="true"]').length).toBeGreaterThan(0);
    expect(container.querySelectorAll('[data-node-pulse="true"]').length).toBeGreaterThan(0);
    expect(
      container.querySelector('g[data-edge-id="e5"] [data-edge-pulse="true"]'),
    ).toBeNull();
    expect(
      container.querySelector('g[data-node-id="dev-off"] [data-node-pulse="true"]'),
    ).toBeNull();

    // 悬停设备节点时高亮完整祖先链路，同级节点不高亮
    const pendNode = container.querySelector('g[data-node-id="dev-pend"]');
    expect(pendNode).toBeTruthy();
    fireEvent.mouseEnter(pendNode!);
    expect(pendNode?.getAttribute("data-highlighted")).toBe("true");
    expect(
      container.querySelector('g[data-node-id="ont-1"]')?.getAttribute("data-highlighted"),
    ).toBe("true");
    expect(
      container.querySelector('g[data-edge-id="e4"]')?.getAttribute("data-highlighted"),
    ).toBe("true");
    expect(
      container.querySelector('g[data-node-id="nas"]')?.getAttribute("data-highlighted"),
    ).toBe("false");
    fireEvent.mouseLeave(pendNode!);

    // 点击节点查看底部详情面板（仍保留完整副标题与双栈 IP）
    fireEvent.click(screen.getByText("Home Router"));
    expect(await screen.findByText("ModelX-9000")).toBeTruthy();
    expect(screen.getByText("2001:db8::1")).toBeTruthy();

    // 切换关闭动效后所有脉冲与流动层停止渲染
    const motionToggle = screen.getByRole("button", { name: "动效已开" });
    fireEvent.click(motionToggle);
    expect(screen.getByRole("button", { name: "动效已关" })).toBeTruthy();
    expect(svg?.getAttribute("data-animations-enabled")).toBe("false");
    expect(container.querySelectorAll('[data-edge-pulse="true"]').length).toBe(0);
    expect(container.querySelectorAll('[data-node-pulse="true"]').length).toBe(0);
  });

  it("renders DiscoverySettingsPage with default-off switch, save settings, and run now", async () => {
    vi.spyOn(deviceApi, "getDiscoveryStatus").mockResolvedValue({
      settings: {
        enabled: false,
        neighbor_enabled: true,
        mdns_enabled: true,
        ssdp_enabled: true,
        traffic_enabled: true,
        neighbor_interval_sec: 60,
        active_interval_sec: 300,
        ipv4_ttl_hours: 24,
        ipv6_ttl_hours: 2,
        interface: "",
      },
      running: false,
      total_rejected_ssdp_locations: 3,
      total_runs: 10,
      total_active_rounds: 2,
      available_interfaces: ["eth0"],
      default_egress_interface: "eth0",
    });
    const saveSpy = vi
      .spyOn(deviceApi, "updateDiscoverySettings")
      .mockResolvedValue({
        enabled: true,
        neighbor_enabled: true,
        mdns_enabled: true,
        ssdp_enabled: true,
        traffic_enabled: true,
        neighbor_interval_sec: 60,
        active_interval_sec: 300,
        ipv4_ttl_hours: 24,
        ipv6_ttl_hours: 2,
        interface: "",
      });

    vi.spyOn(deviceApi, "getPortMappingSettings").mockResolvedValue({
      enabled: false,
      lease_seconds: 3600,
    });
    vi.spyOn(deviceApi, "listPortMappings").mockResolvedValue({
      items: [],
      router_orphans: [],
    });
    renderWithProviders(<DiscoverySettingsPage />);

    expect(await screen.findByText("设备发现设置")).toBeTruthy();
    expect(
      await screen.findByText(/开启总开关后，下方已启用的发现源将按计划运行/),
    ).toBeTruthy();
    expect(screen.getByRole("switch", { name: /启用设备发现/ })).toHaveAttribute(
      "aria-checked",
      "false",
    );
    expect(await screen.findByText(/默认网关的 DNS 查询局域网设备的反向解析/)).toBeTruthy();
    const ptrSwitch = screen.getByRole("switch", { name: /PTR/ });
    expect(ptrSwitch).toHaveAttribute("aria-checked", "false");
    const subnetScanSwitch = screen.getByRole("switch", { name: /低频主动子网发现/ });
    expect(subnetScanSwitch).toHaveAttribute("aria-checked", "false");

    // 校验主动子网发现间隔低于 600 秒时拒绝提交
    const subnetScanIntervalInput = screen.getByLabelText(/主动子网发现间隔/);
    fireEvent.change(subnetScanIntervalInput, { target: { value: "300" } });
    fireEvent.submit(subnetScanIntervalInput.closest("form")!);
    expect(
      await screen.findByText(/主动子网发现间隔不得小于 600 秒/),
    ).toBeTruthy();
    expect(saveSpy).not.toHaveBeenCalled();

    // 修正间隔并开启总开关、PTR 反查与主动子网发现后保存
    fireEvent.change(subnetScanIntervalInput, { target: { value: "1200" } });
    fireEvent.click(screen.getByRole("switch", { name: /启用设备发现/ }));
    fireEvent.click(ptrSwitch);
    fireEvent.click(subnetScanSwitch);
    fireEvent.click(screen.getByRole("button", { name: /^保存$/ }));
    await waitFor(() => {
      expect(saveSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          enabled: true,
          ptr_enabled: true,
          subnet_scan_enabled: true,
          subnet_scan_interval_sec: 1200,
        }),
      );
    });
  });

  it("supports click-to-edit popover for name, model & hostname, pending edit button, and restore auto model/hostname", async () => {
    const pendingDevice: DeviceDTO = {
      id: "dev-pend-mbp",
      name: "MacBook-Pro",
      kind: "client",
      mac: "02:00:00:00:00:22",
      alias_macs: [],
      ips: [],
      discovered_ips: [
        {
          ip: "192.168.1.70",
          family: 4,
          last_seen: "2026-12-13T02:00:00Z",
          sources: ["neighbor", "mdns"],
        },
      ],
      source: "discovered",
      confirmed: false,
      hostname: "MacBook-Pro",
      vendor: "Apple",
      vendor_source: "mdns",
      model: 'MacBook Pro 14" (M3 Pro)',
      model_source: "mdns",
      mac_randomized: true,
      notes: "",
      created: "2026-12-13T02:00:00Z",
      updated: "2026-12-13T02:00:00Z",
    };

    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [pendingDevice],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
      unmatched_traffic_ips: [],
    });
    const updateSpy = vi
      .spyOn(trafficApi, "updateManagedDevice")
      .mockResolvedValue({
        ...pendingDevice,
        name: "My Work MacBook",
        model: "MacBook Pro 14 M3 Pro",
        model_source: "manual",
      });

    renderWithProviders(<DevicesPage />);

    // 切到待确认标签，验证去重副标题包含厂商与型号且不重复主机名
    fireEvent.click(await screen.findByRole("button", { name: /待确认/ }));
    const pendingTable = await screen.findByRole("table");
    const triggerBtn = within(pendingTable).getByTitle(
      "点击编辑名称、型号和主机名",
    );
    expect(triggerBtn.textContent).toContain("MacBook-Pro");
    expect(triggerBtn.textContent).toContain('Apple · MacBook Pro 14" (M3 Pro)');

    // 点击名称单元格打开快速编辑 Popover，同时修改名称、型号与主机名并保存
    fireEvent.click(triggerBtn);
    const quickNameInput = (await screen.findByLabelText("设备名称")) as HTMLInputElement;
    const quickModelInput = screen.getByLabelText("设备型号（可选）") as HTMLInputElement;
    const quickHostnameInput = screen.getByLabelText("主机名（可选）") as HTMLInputElement;
    expect(quickNameInput.value).toBe("MacBook-Pro");
    expect(quickModelInput.value).toBe('MacBook Pro 14" (M3 Pro)');
    expect(quickHostnameInput.value).toBe("MacBook-Pro");

    fireEvent.change(quickNameInput, { target: { value: "My Work MacBook" } });
    fireEvent.change(quickModelInput, { target: { value: "MacBook Pro 14 M3 Pro" } });
    fireEvent.change(quickHostnameInput, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: /^保存$/ }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("dev-pend-mbp", {
        name: "My Work MacBook",
        model: "MacBook Pro 14 M3 Pro",
        hostname: "",
      });
    });

    // 验证待确认列表也有完整编辑按钮（编辑设备）
    fireEvent.click(
      within(pendingTable).getByRole("button", { name: "编辑设备" }),
    );
    expect(await screen.findByText("编辑设备")).toBeTruthy();

    // 验证 DeviceDetailDialog 在手动型号与手动主机名时可分别点击恢复自动识别
    cleanup();
    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({ items: [] });
    const manualModelDev: DeviceDTO = {
      ...pendingDevice,
      confirmed: true,
      model: "Custom Model",
      model_source: "manual",
      hostname: "custom-host",
      hostname_source: "manual",
    };
    const resetModelSpy = vi
      .spyOn(trafficApi, "updateManagedDevice")
      .mockResolvedValue(pendingDevice);

    renderWithProviders(
      <DeviceDetailDialog
        device={manualModelDev}
        open={true}
        onOpenChange={vi.fn()}
        isAdmin={true}
      />,
    );

    expect(screen.getAllByText(/Custom Model/).length).toBeGreaterThan(0);
    // 手动主机名仅展示一次，不再重复渲染为「发现的主机名建议」
    expect(screen.getAllByText("custom-host")).toHaveLength(1);
    expect(screen.queryByText(/发现的主机名建议/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /恢复自动识别型号/ }));
    await waitFor(() => {
      expect(resetModelSpy).toHaveBeenCalledWith("dev-pend-mbp", {
        reset_model_auto: true,
      });
    });

    fireEvent.click(screen.getByRole("button", { name: /恢复自动识别主机名/ }));
    await waitFor(() => {
      expect(resetModelSpy).toHaveBeenCalledWith("dev-pend-mbp", {
        reset_hostname_auto: true,
      });
    });
  });
});
