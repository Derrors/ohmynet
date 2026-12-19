import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import { netdiagApi } from "./api/netdiag-api";
import * as authModule from "./auth";
import { ApiError } from "./http-client";
import { formatApiError, LocalizedClientError } from "./format-api-error";
import { formatReconcileError } from "./reconcile-warnings";
import { formatTunnelAPIError } from "@/pages/reachability/frp-dialog-shared";
import { formatDDNSAPIError } from "@/pages/reachability/ddns-helpers";
import { DiagnosticsPage } from "@/pages/diagnostics/diagnostics-page";
import { LoginPage } from "@/pages/login-page";
import { ThemeProvider } from "@/components/providers/theme-provider";

describe("formatApiError unified localization and leak prevention", () => {
  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("localizes known structured codes with params in zh and en", async () => {
    const errWithParams = new ApiError(
      "raw missing mmdb /var/lib/ohmynet/geoip",
      400,
      undefined,
      { missing_mmdb_files: ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"] },
    );

    await i18n.changeLanguage("zh");
    const zhMsg = formatApiError(i18n.t, errWithParams);
    expect(zhMsg).toContain("GeoLite2-City.mmdb, GeoLite2-ASN.mmdb");
    expect(zhMsg).not.toContain("/var/lib/ohmynet");

    await i18n.changeLanguage("en");
    const enMsg = formatApiError(i18n.t, errWithParams);
    expect(enMsg).toContain("Missing required local MMDB database files");
    expect(enMsg).toContain("GeoLite2-City.mmdb");

    // Reconciler error_code with error_params preserves structured params and manual actions
    const reconcileErr = new ApiError("raw verify failed", 502, undefined, {
      error_code: "mihomo.verify_missing_direct_rules",
      error_params: { missing: "r3.example.com" },
      result: {
        manual_actions: [
          {
            reason: "fallback",
            code: "mihomo.manual_rollback_external_edit",
            params: { snapshot_id: "snap-1" },
          },
        ],
      },
    });
    await i18n.changeLanguage("zh");
    const parsed = formatReconcileError(i18n.t, reconcileErr);
    expect(parsed.summary).toContain("r3.example.com");
    expect(parsed.summary).not.toContain("raw verify failed");
    expect(parsed.manualActions[0]).toContain("snap-1");
  });

  it("delegates tunnel reason, DDNS referencing records, and agent fingerprint mismatch", async () => {
    await i18n.changeLanguage("zh");

    const tunnelConflict = new ApiError("raw port conflict", 409, undefined, {
      reason: "validation_port_conflict",
      params: { name: "web-8080" },
    });
    expect(formatTunnelAPIError(tunnelConflict, i18n.t)).toContain("web-8080");
    expect(formatApiError(i18n.t, tunnelConflict)).toContain("web-8080");

    const ddnsRef = new ApiError("raw ddns in use", 409, undefined, {
      referencing_records: [
        { id: "r1", zone: "example.com", name: "home.example.com", type: "ddns" },
      ],
    });
    expect(
      formatDDNSAPIError(ddnsRef, "ddns.providers.inUseError", i18n.t),
    ).toContain("home.example.com");

    const spkiErr = new ApiError("raw spki error", 502, undefined, {
      code: "fingerprint_mismatch",
      expected_spki: "sha256:aaa",
      actual_spki: "sha256:bbb",
    });
    expect(formatApiError(i18n.t, spkiErr)).toContain("SPKI");
  });

  it("handles 429 Retry-After, 5xx, unknown codes, and network failures without leaking raw responses/credentials/paths", async () => {
    const leakyRaw =
      "sqlite error at /var/lib/ohmynet/data.db https://user:SUPER_SECRET_PASS@sub.example.com/path?token=TOK_LEAK_999";

    const err429 = new ApiError(leakyRaw, 429, 30);
    const err500 = new ApiError(leakyRaw, 500, undefined, {
      code: "internal_error",
    });
    const errUnknownCode = new ApiError(leakyRaw, 400, undefined, {
      code: "some_future_unknown_code",
    });
    const errNoCode = new ApiError(leakyRaw, 502);
    const networkErr = new TypeError("Failed to fetch " + leakyRaw);

    for (const lang of ["zh", "en"] as const) {
      await i18n.changeLanguage(lang);
      const msgs = [
        formatApiError(i18n.t, err429),
        formatApiError(i18n.t, err500),
        formatApiError(i18n.t, errUnknownCode),
        formatApiError(i18n.t, errNoCode),
        formatApiError(i18n.t, networkErr),
      ];
      expect(msgs[0]).toContain("30");
      for (const m of msgs) {
        expect(m.length).toBeGreaterThan(0);
        expect(m).not.toContain("/var/lib/ohmynet");
        expect(m).not.toContain("SUPER_SECRET_PASS");
        expect(m).not.toContain("TOK_LEAK_999");
        expect(m).not.toContain("some_future_unknown_code");
        expect(m).not.toContain("Failed to fetch");
      }
    }
  });

  it("preserves explicit LocalizedClientError client validation messages verbatim", async () => {
    await i18n.changeLanguage("zh");
    const clientErr = new LocalizedClientError("名称不能为空");
    expect(formatApiError(i18n.t, clientErr)).toBe("名称不能为空");
  });

  it("renders localized toast error in DiagnosticsPage and localized inline error in LoginPage without leaking raw backend messages", async () => {
    await i18n.changeLanguage("zh");
    const toastSpy = vi.spyOn(toast, "error").mockImplementation(() => "");

    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: {
        id: "u1",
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
    vi.spyOn(netdiagApi, "latest").mockResolvedValue({ report: null });
    vi.spyOn(netdiagApi, "getSettings").mockResolvedValue({
      settings: {
        echo_sources_v4: [],
        echo_sources_v6: [],
        dns_upstreams: [],
        interval_minutes: 30,
      },
      warnings: [],
    });
    vi.spyOn(netdiagApi, "run").mockRejectedValue(
      new ApiError("raw internal stack https://u:pw@host.invalid?token=abc", 429, 15),
    );

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <DiagnosticsPage />
      </QueryClientProvider>,
    );

    fireEvent.click(await screen.findByRole("button", { name: "立即诊断" }));
    await waitFor(() => {
      expect(toastSpy).toHaveBeenCalled();
    });
    const toastText = String(toastSpy.mock.calls[0]?.[0] ?? "");
    expect(toastText).toContain("15");
    expect(toastText).not.toContain("raw internal stack");
    expect(toastText).not.toContain("token=abc");

    cleanup();

    // Inline error in LoginPage
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: true,
      user: null,
      loading: false,
      login: vi
        .fn()
        .mockRejectedValue(
          new ApiError("Failed to authenticate: raw sql detail", 401),
        ),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });

    render(
      <ThemeProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </ThemeProvider>,
    );

    fireEvent.change(screen.getByLabelText("邮箱地址"), {
      target: { value: "admin@example.com" },
    });
    fireEvent.change(screen.getByLabelText("密码"), {
      target: { value: "wrong-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: "登录" }));

    await waitFor(() => {
      expect(screen.getByText("邮箱或密码错误")).toBeInTheDocument();
    });
    expect(screen.queryByText(/raw sql detail/)).not.toBeInTheDocument();
  });
});
