import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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

    await screen.findByText("Phone-A");
    const subLink = await screen.findByRole("link", { name: /Phone-A-Sub/ });
    expect(subLink).toHaveAttribute(
      "href",
      "/proxy/subscriptions?instance=inst-1",
    );
    expect(screen.getByText("p12345…")).toBeInTheDocument();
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
});
