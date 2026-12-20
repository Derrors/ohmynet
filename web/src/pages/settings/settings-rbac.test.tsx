import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import i18n from "@/i18n";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import { SettingsLayout } from "./settings-layout";
import MihomoSettingsPage from "./mihomo-settings-page";
import TrafficSettingsPage from "./traffic-settings-page";
import DevicesPage from "@/pages/devices/devices-page";

function mockRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: `u-${role}`,
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function makeQC() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
}

describe("Settings & Devices RBAC + Privacy Controls", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("hides mihomo and traffic tabs from viewer in SettingsLayout", () => {
    mockRole("viewer");
    render(
      <MemoryRouter initialEntries={["/settings/appearance"]}>
        <SettingsLayout />
      </MemoryRouter>,
    );

    // 桌面分组左导航与移动端横向 pill 条均在 DOM 中按断点显隐
    expect(screen.getAllByText(/外观|Appearance/).length).toBeGreaterThanOrEqual(
      2,
    );
    expect(screen.queryByText(/mihomo 实例|mihomo Instances/)).toBeNull();
    expect(screen.queryByText(/流量与 GeoIP|Traffic & GeoIP/)).toBeNull();
  });

  it("renders 403 guard for viewer directly visiting /settings/mihomo and /settings/traffic without calling admin APIs", () => {
    mockRole("viewer");
    const listMihomoSpy = vi.spyOn(trafficApi, "listMihomoInstances");
    const getTrafficSettingsSpy = vi.spyOn(trafficApi, "getTrafficSettings");

    const { unmount } = render(
      <QueryClientProvider client={makeQC()}>
        <MemoryRouter initialEntries={["/settings/mihomo"]}>
          <MihomoSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText(/403/)).toBeInTheDocument();
    expect(listMihomoSpy).not.toHaveBeenCalled();
    unmount();

    render(
      <QueryClientProvider client={makeQC()}>
        <MemoryRouter initialEntries={["/settings/traffic"]}>
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText(/403/)).toBeInTheDocument();
    expect(getTrafficSettingsSpy).not.toHaveBeenCalled();
  });

  it("shows GeoIP online privacy warning and requires explicit confirmation before enabling favicon proxy", async () => {
    mockRole("admin");
    const user = userEvent.setup();

    vi.spyOn(trafficApi, "getTrafficSettings").mockResolvedValue({
      retention_minute_days: 7,
      retention_hourly_days: 30,
      retention_cumulative_days: 90,
      auto_cleanup: true,
      geoip_mode: "local_first",
      geoip_mmdb_dir: "/tmp/geoip",
      geoip_online_api_url: "https://api.example.com/geoip",
      geoip_auto_download: false,
      geoip_download_source: "maxmind",
      geoip_maxmind_account_id: "",
      geoip_maxmind_license_secret: "",
      geoip_custom_city_url: "",
      geoip_custom_asn_url: "",
      geoip_custom_country_url: "",
      favicon_provider: "off",
      geoip_status: {
        configured_mode: "local_first",
        effective_mode: "local_first",
        mmdb_dir: "/tmp/geoip",
        local_mmdb_ready: false,
        missing_mmdb_files: ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"],
        online_api_url: "https://api.example.com/geoip",
        auto_download: false,
      },
    });
    vi.spyOn(trafficApi, "getTrafficStatus").mockResolvedValue({
      instances: [],
      writer: {
        flush_count: 5,
        failed_flushes: 0,
        slow_flush_count: 0,
        last_duration_ms: 12,
        p95_duration_ms: 18,
        max_duration_ms: 25,
        last_lock_wait_ms: 1,
        p95_lock_wait_ms: 2,
        max_lock_wait_ms: 3,
      },
      geoip: {
        configured_mode: "local_first",
        effective_mode: "local_first",
        mmdb_dir: "/tmp/geoip",
        local_mmdb_ready: false,
        missing_mmdb_files: ["GeoLite2-City.mmdb"],
        online_api_url: "https://api.example.com/geoip",
        auto_download: false,
      },
      ws_clients: 1,
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });

    render(
      <QueryClientProvider client={makeQC()}>
        <MemoryRouter initialEntries={["/settings/traffic"]}>
          <TrafficSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Prominent GeoIP online warning visible for local_first
    const warning = await screen.findByRole("alert");
    expect(warning.textContent).toMatch(/第三方|third[- ]party/i);

    // Clicking favicon.im opens explicit privacy confirmation modal
    const faviconImRadio = screen.getByLabelText(/favicon\.im/i);
    await user.click(faviconImRadio);

    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(/favicon\.im/i);
    expect(dialog.textContent).toMatch(
      /访问过的域名会发送给|visited domains will be sent to/i,
    );

    // Cancelling keeps favicon_provider off
    const cancelBtn = screen.getByRole("button", { name: /取消|Cancel/ });
    await user.click(cancelBtn);
    await waitFor(() => {
      expect(screen.queryByRole("alertdialog")).toBeNull();
    });
    expect(screen.getByLabelText(/关闭|Off/)).toHaveAttribute(
      "data-state",
      "checked",
    );
  });

  it("renders DevicesPage read-only for viewer and writable for admin", async () => {
    vi.spyOn(trafficApi, "listManagedDevices").mockResolvedValue({
      items: [
        {
          id: "d1",
          name: "Router Main",
          kind: "router",
          mac: "02:00:00:00:00:01",
          ips: ["192.0.2.1"],
          notes: "Gateway",
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
      allowed_kinds: ["ont", "router", "switch", "host", "client"],
    });

    mockRole("viewer");
    const { unmount } = render(
      <QueryClientProvider client={makeQC()}>
        <MemoryRouter initialEntries={["/devices"]}>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // 桌面表格与窄屏卡片列表均在 DOM 中按断点显隐
    expect(
      (await screen.findAllByText("Router Main")).length,
    ).toBeGreaterThanOrEqual(2);
    expect(screen.queryByRole("button", { name: /添加设备|Add Device/ })).toBeNull();
    unmount();

    mockRole("admin");
    render(
      <QueryClientProvider client={makeQC()}>
        <MemoryRouter initialEntries={["/devices"]}>
          <DevicesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(
      (await screen.findAllByText("Router Main")).length,
    ).toBeGreaterThanOrEqual(2);
    expect(
      screen.getByRole("button", { name: /添加设备|Add Device/ }),
    ).toBeInTheDocument();
  });

  it("backfills, edits, and saves retention_cumulative_days including explicit 0 in both zh and en", async () => {
    mockRole("admin");
    const user = userEvent.setup();
    const baseSettings = {
      retention_minute_days: 7,
      retention_hourly_days: 30,
      retention_cumulative_days: 90,
      auto_cleanup: true,
      geoip_mode: "local_first" as const,
      geoip_mmdb_dir: "/tmp/geoip",
      geoip_online_api_url: "https://api.example.com/geoip",
      geoip_auto_download: false,
      geoip_download_source: "maxmind" as const,
      geoip_maxmind_account_id: "",
      geoip_maxmind_license_secret: "",
      geoip_custom_city_url: "",
      geoip_custom_asn_url: "",
      geoip_custom_country_url: "",
      favicon_provider: "off" as const,
      geoip_status: {
        configured_mode: "local_first" as const,
        effective_mode: "local_first" as const,
        mmdb_dir: "/tmp/geoip",
        local_mmdb_ready: false,
        missing_mmdb_files: ["GeoLite2-City.mmdb"],
        online_api_url: "https://api.example.com/geoip",
        auto_download: false,
      },
    };
    const baseStatus = {
      instances: [],
      writer: {
        flush_count: 1,
        failed_flushes: 0,
        slow_flush_count: 0,
        last_duration_ms: 5,
        p95_duration_ms: 8,
        max_duration_ms: 10,
        last_lock_wait_ms: 0,
        p95_lock_wait_ms: 0,
        max_lock_wait_ms: 0,
      },
      geoip: baseSettings.geoip_status,
      ws_clients: 0,
    };

    const prevLang = i18n.language;
    try {
      for (const lang of ["zh", "en"] as const) {
        await i18n.changeLanguage(lang);
        vi.restoreAllMocks();
        mockRole("admin");
        vi.spyOn(trafficApi, "getTrafficStatus").mockResolvedValue(baseStatus);
        vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });

        // 1. GET 回填默认 90 -> 改为 0 -> 保存 PUT 携带精确数字 0 -> 保存后回填保持 "0"
        const getSpy = vi
          .spyOn(trafficApi, "getTrafficSettings")
          .mockResolvedValue({ ...baseSettings, retention_cumulative_days: 90 });
        const putSpy = vi
          .spyOn(trafficApi, "updateTrafficSettings")
          .mockImplementation(async (body) => ({
            ...baseSettings,
            ...body,
            retention_cumulative_days: body.retention_cumulative_days ?? 90,
          }));

        const { unmount } = render(
          <QueryClientProvider client={makeQC()}>
            <MemoryRouter initialEntries={["/settings/traffic"]}>
              <TrafficSettingsPage />
            </MemoryRouter>
          </QueryClientProvider>,
        );

        const cumInput = (await screen.findByLabelText(
          lang === "zh"
            ? /累计统计保留天数/
            : /Cumulative Stats Retention Days/,
        )) as HTMLInputElement;
        await waitFor(() => {
          expect(cumInput.value).toBe("90");
        });
        expect(
          screen.getByText(
            lang === "zh" ? /last_seen/ : /never truncate active rows/i,
          ),
        ).toBeInTheDocument();

        await user.clear(cumInput);
        await user.type(cumInput, "0");
        expect(cumInput.value).toBe("0");

        const saveBtn = screen.getByRole("button", {
          name: lang === "zh" ? "保存设置" : "Save Settings",
        });
        await user.click(saveBtn);

        await waitFor(() => {
          expect(putSpy).toHaveBeenCalledTimes(1);
        });
        expect(putSpy.mock.calls[0][0].retention_cumulative_days).toBe(0);
        await waitFor(() => {
          expect(cumInput.value).toBe("0");
        });
        unmount();

        // 2. 服务端已存 0 时，GET 打开页面必须直接回填 "0"，绝不能被 || 90 覆盖
        getSpy.mockResolvedValue({
          ...baseSettings,
          retention_cumulative_days: 0,
        });
        const renderedZero = render(
          <QueryClientProvider client={makeQC()}>
            <MemoryRouter initialEntries={["/settings/traffic"]}>
              <TrafficSettingsPage />
            </MemoryRouter>
          </QueryClientProvider>,
        );
        const zeroInput = (await screen.findByLabelText(
          lang === "zh"
            ? /累计统计保留天数/
            : /Cumulative Stats Retention Days/,
        )) as HTMLInputElement;
        await waitFor(() => {
          expect(zeroInput.value).toBe("0");
        });
        renderedZero.unmount();
      }
    } finally {
      await i18n.changeLanguage(prevLang);
    }
  });
});
