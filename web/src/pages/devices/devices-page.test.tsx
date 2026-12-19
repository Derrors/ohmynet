import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxySubApi from "@/lib/api/proxy-subscription-api";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import DevicesPage from "./devices-page";
import { DeviceMergeDialog } from "./device-action-dialogs";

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
});
