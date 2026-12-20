import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { deviceApi } from "@/lib/api/device-api";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import DevicesPage from "./devices-page";
import { DeviceFormDialog, DeviceMergeDialog } from "./device-action-dialogs";
import { DeviceDetailDialog } from "./device-detail-dialog";

describe("DevicesPage linked subscriptions", () => {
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
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-phone-1",
          name: "Phone-A",
          kind: "client",
          ips: ["192.168.1.50"],
          mac: "",
          notes: "daily phone",
          created: "2026-12-11T08:00:00Z",
          updated: "2026-12-11T08:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });
    vi.spyOn(deviceApi, "getTopology").mockResolvedValue({
      generated_at: "2026-12-20T00:00:00Z",
      nat_type: "double_nat",
      nodes: [
        {
          id: "router",
          role: "router",
          label: "Router",
          confirmed: true,
          online: true,
          status: "ok",
          meta: { wan_ipv4: "192.168.1.2" },
        },
      ],
      edges: [],
      subnets: [],
      summary: {
        total_devices: 1,
        confirmed_devices: 1,
        pending_devices: 0,
        online_devices: 1,
        offline_devices: 0,
        has_ont: false,
        has_router: true,
        nat_type: "double_nat",
      },
    });
    vi.spyOn(proxySubApi, "listDeviceLinkedSubscriptions").mockResolvedValue([
      {
        id: "sub-linked-1",
        instance: "inst-1",
        instance_name: "nas-mihomo",
        name: "Phone-A-Sub",
        token_prefix: "p12345",
        enabled: true,
        format: "mihomo_profile",
        last_fetched_at: "2026-12-11T09:00:00Z",
        fetch_count: 7,
      },
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders linked device subscriptions with token prefix and link to subscriptions page", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const table = await screen.findByRole("table");
    expect(within(table).getByText("Phone-A")).toBeInTheDocument();
    const subLink = await within(table).findByRole("link", {
      name: /Phone-A-Sub/,
    });
    expect(subLink).toHaveAttribute(
      "href",
      "/proxy/subscriptions?instance=inst-1",
    );
    expect(within(table).getByText("p12345…")).toBeInTheDocument();
  });

  it("DeviceMergeDialog preserves selected target B when candidate A updates and clears target without silently switching when B disappears", async () => {
    const source: DeviceDTO = {
      id: "src-pending",
      name: "Pending-Device",
      kind: "client",
      ips: ["192.168.1.90"],
      mac: "02:00:00:00:00:01",
      notes: "",
      created: "2026-12-19T08:00:00Z",
      updated: "2026-12-19T08:00:00Z",
    };
    const devA: DeviceDTO = {
      id: "dev-a",
      name: "Target-A",
      kind: "client",
      ips: ["192.168.1.11"],
      mac: "02:00:00:00:00:0a",
      notes: "",
      created: "2026-12-19T08:00:00Z",
      updated: "2026-12-19T08:00:00Z",
    };
    const devB: DeviceDTO = {
      id: "dev-b",
      name: "Target-B",
      kind: "client",
      ips: ["192.168.1.12"],
      mac: "02:00:00:00:00:0b",
      notes: "",
      created: "2026-12-19T08:00:00Z",
      updated: "2026-12-19T08:00:00Z",
    };
    const onConfirm = vi.fn();

    const { rerender } = render(
      <DeviceMergeDialog
        merging={source}
        confirmedDevices={[devA, devB]}
        isPending={false}
        onClose={vi.fn()}
        onConfirm={onConfirm}
      />,
    );

    // 手动选择 Target-B
    fireEvent.click(screen.getByRole("combobox"));
    fireEvent.click(await screen.findByRole("option", { name: /Target-B/ }));

    // 仅更新候选 A 的名字（产生新数组引用）：必须保留用户已选的 dev-b，绝不静默重置为 dev-a
    rerender(
      <DeviceMergeDialog
        merging={source}
        confirmedDevices={[{ ...devA, name: "Target-A-Renamed" }, devB]}
        isPending={false}
        onClose={vi.fn()}
        onConfirm={onConfirm}
      />,
    );

    const confirmBtn = screen.getByRole("button", { name: "确认合并" });
    expect(confirmBtn).toBeEnabled();
    fireEvent.click(confirmBtn);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(onConfirm).toHaveBeenLastCalledWith("src-pending", "dev-b");

    // 若已选目标 B 从候选列表中消失：必须置空并禁用确认按钮，要求用户重新选择，不得静默改成 A
    rerender(
      <DeviceMergeDialog
        merging={source}
        confirmedDevices={[{ ...devA, name: "Target-A-Renamed" }]}
        isPending={false}
        onClose={vi.fn()}
        onConfirm={onConfirm}
      />,
    );
    expect(screen.getByRole("button", { name: "确认合并" })).toBeDisabled();
  });

  it("offers quick-add ONT button prefilled with inferred double-NAT upstream IP", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const addOntBtn = await screen.findByRole("button", {
      name: /快速添加光猫（192\.168\.1\.1）/,
    });
    fireEvent.click(addOntBtn);

    const nameInput = (await screen.findByLabelText("设备名称")) as HTMLInputElement;
    expect(nameInput.value).toBe("光猫");
    expect(screen.getByText("192.168.1.1")).toBeInTheDocument();
  });

  it("DeviceFormDialog edits/clears hostname, manages alias MACs, pins discovered IPs, and supports reset_hostname_auto", async () => {
    const onUpdate = vi.fn();
    const editingDevice: DeviceDTO = {
      id: "dev-router-1",
      name: "主路由器",
      kind: "router",
      mac: "00:00:5e:00:53:01",
      alias_macs: ["02:00:00:00:00:aa"],
      ips: ["192.168.1.1"],
      discovered_ips: [
        {
          ip: "192.168.1.254",
          family: 4,
          last_seen: "2026-12-20T00:00:00Z",
          sources: ["neighbor", "ssdp"],
        },
      ],
      hostname: "ZXSLC SR7310 V1.0",
      hostname_source: "ssdp",
      vendor: "ZTE",
      vendor_source: "oui",
      model: "SR7310",
      model_source: "manual",
      notes: "",
      created: "2026-12-20T00:00:00Z",
      updated: "2026-12-20T00:00:00Z",
    };

    const { rerender } = render(
      <DeviceFormDialog
        open={true}
        onOpenChange={vi.fn()}
        editing={editingDevice}
        allowedKinds={["ont", "router", "switch", "host", "client"]}
        isSaving={false}
        submitError=""
        onClearSubmitError={vi.fn()}
        onCreate={vi.fn()}
        onUpdate={onUpdate}
      />,
    );

    // 清空主机名、新增一个附属 MAC、固定自动发现 IP 并勾选恢复自动识别型号
    const hostnameInput = screen.getByLabelText("主机名（可选）") as HTMLInputElement;
    expect(hostnameInput.value).toBe("ZXSLC SR7310 V1.0");
    fireEvent.change(hostnameInput, { target: { value: "" } });

    const aliasInput = screen.getByLabelText("附属 MAC 列表（可选）");
    fireEvent.change(aliasInput, { target: { value: "02-00-00-00-00-BB" } });
    fireEvent.click(screen.getByRole("button", { name: "添加 MAC" }));

    fireEvent.click(screen.getByRole("button", { name: "固定为手动 IP" }));
    fireEvent.click(screen.getByRole("button", { name: "恢复自动" }));

    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(onUpdate).toHaveBeenCalledTimes(1);
    expect(onUpdate).toHaveBeenCalledWith("dev-router-1", {
      mac: "00:00:5e:00:53:01",
      ips: ["192.168.1.1", "192.168.1.254"],
      notes: "",
      hostname: "",
      reset_model_auto: true,
      alias_macs: ["02:00:00:00:00:aa", "02:00:00:00:00:bb"],
    });

    // 关闭再以手动主机名状态重新打开：勾选恢复自动主机名
    rerender(
      <DeviceFormDialog
        open={false}
        onOpenChange={vi.fn()}
        editing={null}
        allowedKinds={["ont", "router", "switch", "host", "client"]}
        isSaving={false}
        submitError=""
        onClearSubmitError={vi.fn()}
        onCreate={vi.fn()}
        onUpdate={onUpdate}
      />,
    );
    rerender(
      <DeviceFormDialog
        open={true}
        onOpenChange={vi.fn()}
        editing={{
          ...editingDevice,
          model_source: "ssdp",
          hostname: "custom-router",
          hostname_source: "manual",
        }}
        allowedKinds={["ont", "router", "switch", "host", "client"]}
        isSaving={false}
        submitError=""
        onClearSubmitError={vi.fn()}
        onCreate={vi.fn()}
        onUpdate={onUpdate}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "恢复自动" }));
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(onUpdate).toHaveBeenLastCalledWith(
      "dev-router-1",
      expect.objectContaining({ reset_hostname_auto: true }),
    );
  });

  it("renders status column, neutral randomized MAC badge, hides empty notes column, and collapses confirmed admin actions into a dropdown menu", async () => {
    const user = userEvent.setup();
    const recent = new Date(Date.now() - 2 * 60 * 1000).toISOString();
    const stale = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();

    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-online",
          name: "Online-Laptop",
          kind: "client",
          ips: ["192.168.1.21"],
          mac: "02:00:00:00:00:21",
          mac_randomized: true,
          confirmed: true,
          last_seen: recent,
          notes: "",
          created: recent,
          updated: recent,
        },
        {
          id: "dev-offline",
          name: "Offline-Box",
          kind: "host",
          ips: ["192.168.1.22"],
          mac: "02:00:00:00:00:22",
          confirmed: true,
          last_seen: stale,
          notes: "",
          created: stale,
          updated: stale,
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const table = await screen.findByRole("table");
    expect(within(table).getByText("Online-Laptop")).toBeInTheDocument();

    // 状态列存在且在线/离线文案正确
    expect(
      within(table).getByRole("columnheader", { name: "状态" }),
    ).toBeInTheDocument();
    expect(within(table).getByText("在线")).toBeInTheDocument();
    expect(within(table).getByText("离线")).toBeInTheDocument();

    // 备注列全空时自动隐藏；关联订阅列保留
    expect(
      within(table).queryByRole("columnheader", { name: "备注" }),
    ).not.toBeInTheDocument();
    expect(
      within(table).getByRole("columnheader", { name: "关联订阅" }),
    ).toBeInTheDocument();

    // 随机 MAC 表格 badge 去警告化（无 amber）
    const randBadge = within(table).getByText("随机 MAC");
    expect(randBadge).not.toHaveClass("border-amber-500");
    expect(randBadge).not.toHaveClass("text-amber-600");
    expect(randBadge).toHaveClass("text-muted-foreground");

    // 已确认行管理员初始不平铺「编辑设备」「删除设备」，但保留品牌橙「详情」与 ⋯ 菜单触发器
    expect(
      screen.queryByRole("button", { name: "编辑设备" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "删除设备" }),
    ).not.toBeInTheDocument();

    const onlineRow = within(table).getByText("Online-Laptop").closest("tr")!;
    const detailBtn = within(onlineRow).getByRole("button", { name: "详情" });
    expect(detailBtn).toHaveClass("text-brand-700");

    // 点击 ⋯ 打开菜单，验证包含「查看流量」「编辑设备」「删除设备」，点删除触发确认对话框
    const moreBtn = within(onlineRow).getByRole("button", { name: "操作" });
    await user.click(moreBtn);

    const trafficItem = await screen.findByRole("menuitem", {
      name: /查看流量/,
    });
    expect(trafficItem).toHaveAttribute(
      "href",
      "/traffic/devices?ip=192.168.1.21",
    );
    expect(
      screen.getByRole("menuitem", { name: /编辑设备/ }),
    ).toBeInTheDocument();
    const deleteItem = screen.getByRole("menuitem", { name: /删除设备/ });
    await user.click(deleteItem);

    // 删除仍走原 AlertDialog 确认流
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
  });

  it("renders direct traffic link without dropdown menu for non-admin viewer, keeps pending queue buttons explicit, and uses EmptyState when empty", async () => {
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u-viewer",
        email: "viewer@example.com",
        name: "Viewer",
        role: "viewer",
      },
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-v1",
          name: "Viewer-Device",
          kind: "client",
          ips: ["192.168.1.30"],
          mac: "02:00:00:00:00:30",
          confirmed: true,
          notes: "有备注显示列",
          created: "2026-12-20T00:00:00Z",
          updated: "2026-12-20T00:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const viewerTable = await screen.findByRole("table");
    expect(within(viewerTable).getByText("Viewer-Device")).toBeInTheDocument();
    expect(
      within(viewerTable).getByRole("columnheader", { name: "备注" }),
    ).toBeInTheDocument();
    const row = within(viewerTable).getByText("Viewer-Device").closest("tr")!;
    expect(
      within(row).queryByRole("button", { name: "操作" }),
    ).not.toBeInTheDocument();
    expect(
      within(row).getByRole("link", { name: /查看流量/ }),
    ).toHaveAttribute("href", "/traffic/devices?ip=192.168.1.30");
    unmount();

    // 空列表渲染 EmptyState，且不含重复「添加设备」按钮
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });
    const qcEmpty = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { container } = render(
      <QueryClientProvider client={qcEmpty}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByText("尚未添加任何受管设备");
    const emptyEl = container.querySelector('[data-slot="empty-state"]');
    expect(emptyEl).not.toBeNull();
    expect(
      within(emptyEl as HTMLElement).queryByRole("button", {
        name: /添加设备/,
      }),
    ).not.toBeInTheDocument();
  });

  it("renders info-toned randomized MAC notice instead of amber warning inside DeviceDetailDialog", async () => {
    vi.spyOn(deviceApi, "listObservations").mockResolvedValue({ items: [] });
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DeviceDetailDialog
            device={{
              id: "dev-rand-1",
              name: "Phone-Rand",
              kind: "client",
              ips: ["192.168.1.44"],
              mac: "02:00:00:00:00:44",
              mac_randomized: true,
              notes: "",
              created: "2026-12-20T00:00:00Z",
              updated: "2026-12-20T00:00:00Z",
            }}
            open={true}
            onOpenChange={vi.fn()}
            isAdmin={true}
            onEdit={vi.fn()}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const hintText = await screen.findByText(/本地管理随机 MAC/);
    const banner = hintText.closest("div")!;
    expect(banner).toHaveClass("bg-info-soft", "text-info");
    expect(banner).not.toHaveClass("bg-amber-500/10");
  });

  it("renders responsive card list below lg with matching confirmed admin/viewer actions and status details", async () => {
    const user = userEvent.setup();
    const recent = new Date(Date.now() - 2 * 60 * 1000).toISOString();

    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-card-1",
          name: "Mobile-Phone",
          kind: "client",
          vendor: "Example Mobile",
          ips: ["192.168.1.61"],
          discovered_ips: [
            {
              ip: "2001:db8::61",
              family: 6,
              last_seen: recent,
              sources: ["neighbor"],
            },
          ],
          mac: "0a:00:00:00:00:61",
          mac_randomized: true,
          confirmed: true,
          last_seen: recent,
          notes: "主力手机备注",
          created: recent,
          updated: recent,
        },
        {
          id: "dev-card-2",
          name: "Silent-Box",
          kind: "host",
          ips: ["192.168.1.62"],
          mac: "02:00:00:00:00:62",
          confirmed: true,
          last_seen: new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString(),
          notes: "",
          created: recent,
          updated: recent,
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByRole("table");
    const tableWrapper = screen.getByTestId("device-table-wrapper");
    expect(tableWrapper).toHaveClass("hidden", "lg:block");

    const cardList = screen.getByTestId("device-card-list");
    expect(cardList).toHaveClass("lg:hidden");

    expect(within(cardList).getByText("Mobile-Phone")).toBeInTheDocument();
    expect(within(cardList).getByText("Silent-Box")).toBeInTheDocument();
    expect(within(cardList).getByText("在线")).toBeInTheDocument();
    expect(within(cardList).getByText("离线")).toBeInTheDocument();
    expect(within(cardList).getByText("0a:00:00:00:00:61")).toBeInTheDocument();
    expect(within(cardList).getByText("192.168.1.61")).toBeInTheDocument();
    expect(within(cardList).getByText("2001:db8::61")).toBeInTheDocument();
    expect(within(cardList).getByText("主力手机备注")).toBeInTheDocument();

    const randBadge = within(cardList).getByText("随机 MAC");
    expect(randBadge).toHaveClass("text-muted-foreground");
    expect(randBadge).not.toHaveClass("border-amber-500");

    // 卡片中复用关联订阅
    const subLinks = await within(cardList).findAllByRole("link", {
      name: /Phone-A-Sub/,
    });
    expect(subLinks.length).toBeGreaterThan(0);

    // 第一张卡：品牌橙「详情」+ ⋯ 菜单（流量/编辑/删除）
    const firstCard = cardList.firstElementChild as HTMLElement;
    const detailBtn = within(firstCard).getByRole("button", { name: "详情" });
    expect(detailBtn).toHaveClass("text-brand-700", "h-9");

    const moreBtn = within(firstCard).getByRole("button", { name: "操作" });
    expect(moreBtn).toHaveClass("h-9", "w-9");
    await user.click(moreBtn);

    const trafficItem = await screen.findByRole("menuitem", {
      name: /查看流量/,
    });
    expect(trafficItem).toHaveAttribute(
      "href",
      "/traffic/devices?ip=192.168.1.61",
    );
    expect(
      screen.getByRole("menuitem", { name: /编辑设备/ }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("menuitem", { name: /删除设备/ }));
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
    unmount();

    // 非管理员 viewer：卡片直接展示「查看流量」，无 ⋯ 菜单
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u-viewer",
        email: "viewer@example.com",
        name: "Viewer",
        role: "viewer",
      },
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    const qcViewer = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qcViewer}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const viewerCards = await screen.findByTestId("device-card-list");
    const viewerFirstCard = viewerCards.firstElementChild as HTMLElement;
    expect(
      within(viewerFirstCard).queryByRole("button", { name: "操作" }),
    ).not.toBeInTheDocument();
    expect(
      within(viewerFirstCard).getByRole("link", { name: /查看流量/ }),
    ).toHaveAttribute("href", "/traffic/devices?ip=192.168.1.61");
  });

  it("renders wrapped pending workflow buttons in narrow card list and invokes confirm/merge/ignore actions", async () => {
    const user = userEvent.setup();
    const recent = new Date(Date.now() - 60 * 1000).toISOString();
    const confirmSpy = vi.spyOn(deviceApi, "confirmDevice").mockResolvedValue({
      id: "dev-pend-1",
      name: "New-Guest-Phone",
      kind: "client",
      ips: ["192.168.1.99"],
      mac: "0a:00:00:00:00:99",
      confirmed: true,
      notes: "",
      created: recent,
      updated: recent,
    });

    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "dev-conf-1",
          name: "Existing-NAS",
          kind: "host",
          ips: ["192.168.1.10"],
          mac: "02:00:00:00:00:10",
          confirmed: true,
          last_seen: recent,
          notes: "",
          created: recent,
          updated: recent,
        },
        {
          id: "dev-pend-1",
          name: "New-Guest-Phone",
          kind: "client",
          ips: ["192.168.1.99"],
          mac: "0a:00:00:00:00:99",
          mac_randomized: true,
          confirmed: false,
          last_seen: recent,
          notes: "",
          created: recent,
          updated: recent,
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: /待确认/ }));

    const cardList = await screen.findByTestId("device-card-list");
    const pendingCard = cardList.firstElementChild as HTMLElement;
    expect(within(pendingCard).getByText("New-Guest-Phone")).toBeInTheDocument();

    const confirmBtn = within(pendingCard).getByRole("button", { name: "确认" });
    const actionsRow = confirmBtn.parentElement;
    expect(actionsRow).toHaveClass("flex-wrap");
    expect(confirmBtn).toHaveClass("h-9");
    expect(
      within(pendingCard).getByRole("button", { name: "详情" }),
    ).toBeInTheDocument();
    expect(
      within(pendingCard).getByRole("button", { name: "编辑设备" }),
    ).toBeInTheDocument();
    expect(
      within(pendingCard).getByRole("button", { name: "合并" }),
    ).toBeInTheDocument();
    expect(
      within(pendingCard).getByRole("button", { name: "忽略" }),
    ).toBeInTheDocument();

    await user.click(confirmBtn);
    expect(confirmSpy).toHaveBeenCalledWith("dev-pend-1");

    await user.click(within(pendingCard).getByRole("button", { name: "合并" }));
    expect(await screen.findByRole("button", { name: "确认合并" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "取消" }));

    await user.click(within(pendingCard).getByRole("button", { name: "忽略" }));
    expect(await screen.findByRole("button", { name: "确认忽略" })).toBeInTheDocument();
  });
});
