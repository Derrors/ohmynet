import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import { authApi } from "./api/auth-api";
import { netdiagApi } from "./api/netdiag-api";
import * as authModule from "./auth";
import { ApiError } from "./http-client";
import { formatApiError, LocalizedClientError } from "./format-api-error";
import { formatReconcileError } from "./reconcile-warnings";
import { formatTunnelAPIError } from "@/pages/reachability/frp-dialog-shared";
import { formatDDNSAPIError } from "@/pages/reachability/ddns-helpers";
import { DiagnosticsPage } from "@/pages/diagnostics/diagnostics-page";
import { LoginPage } from "@/pages/login-page";
import { SetupPage } from "@/pages/setup-page";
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

  it("handles real authApi 403 setup errors neutrally and preserves Retry-After on auth 429 in zh and en", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    // 1. Setup 403（无效令牌或已完成初始化，均无字符串 code）：经由真实 authApi.setup -> request
    for (const rawServerMsg of [
      "invalid setup token",
      "system is already initialized",
    ]) {
      fetchSpy.mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            status: 403,
            message: rawServerMsg,
            data: {},
          }),
          {
            status: 403,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      let caught: unknown;
      try {
        await authApi.setup({
          token: "bad-token",
          email: "admin@example.com",
          password: "password123",
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);

      await i18n.changeLanguage("zh");
      const zhMsg = formatApiError(i18n.t, caught, {
        domain: "auth",
        authAction: "setup",
      });
      expect(zhMsg).toContain("初始化");
      expect(zhMsg).not.toContain("仅管理员");
      expect(zhMsg).not.toContain(rawServerMsg);

      await i18n.changeLanguage("en");
      const enMsg = formatApiError(i18n.t, caught, {
        domain: "auth",
        authAction: "setup",
      });
      expect(enMsg).toContain("Initialization");
      expect(enMsg).not.toContain("Administrator");
      expect(enMsg).not.toContain(rawServerMsg);
    }

    // 2. Login 429 带 Retry-After: 37（真实 authApi.login -> request）
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          code: 429,
          message: "too many login attempts",
          retry_after: 37,
        }),
        {
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "37",
          },
        },
      ),
    );
    let login429Err: unknown;
    try {
      await authApi.login({
        email: "admin@example.com",
        password: "wrong-password",
      });
    } catch (err) {
      login429Err = err;
    }
    expect(login429Err).toBeInstanceOf(ApiError);
    expect((login429Err as ApiError).retryAfter).toBe(37);

    // 同时验证显式 rate_limited code 路径也保留 retryAfter
    const codedRateLimitErr = new ApiError("raw limit", 429, 37, {
      code: "rate_limited",
    });

    for (const lang of ["zh", "en"] as const) {
      await i18n.changeLanguage(lang);
      const fromHttp = formatApiError(i18n.t, login429Err, {
        domain: "auth",
        authAction: "login",
      });
      const fromCode = formatApiError(i18n.t, codedRateLimitErr, {
        domain: "auth",
        authAction: "login",
      });
      expect(fromHttp).toContain("37");
      expect(fromCode).toContain("37");
      expect(fromHttp).not.toContain("too many login attempts");
      expect(fromCode).not.toContain("raw limit");
    }

    // 3. SetupPage 端到端渲染 403 提示，不出现“仅管理员”误导文案
    await i18n.changeLanguage("zh");
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: false,
      user: null,
      loading: false,
      login: vi.fn(),
      setup: vi
        .fn()
        .mockRejectedValue(new ApiError("invalid setup token", 403)),
      logout: vi.fn(),
      refresh: vi.fn(),
    });
    render(
      <ThemeProvider>
        <MemoryRouter initialEntries={["/setup?token=tok-1"]}>
          <SetupPage />
        </MemoryRouter>
      </ThemeProvider>,
    );
    fireEvent.change(screen.getByLabelText("邮箱地址"), {
      target: { value: "admin@example.com" },
    });
    fireEvent.change(screen.getByLabelText("密码"), {
      target: { value: "password123" },
    });
    fireEvent.change(screen.getByLabelText("确认密码"), {
      target: { value: "password123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "创建管理员并进入" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("初始化被拒绝");
    expect(alert.textContent).not.toContain("仅管理员");
  });

  it("keeps formatTunnelAPIError and formatApiError strictly aligned for owner_conflict with or without metadata", async () => {
    for (const lang of ["zh", "en"] as const) {
      await i18n.changeLanguage(lang);

      // 无 rich metadata 的 owner_conflict：两处入口都返回通用冲突提示，不输出双 "—"
      const bareConflict = new ApiError("raw owner conflict", 409, undefined, {
        reason: "owner_conflict",
      });
      const bareViaTunnel = formatTunnelAPIError(bareConflict, i18n.t);
      const bareViaUnified = formatApiError(i18n.t, bareConflict, {
        domain: "tunnel",
      });
      const bareRollbackViaTunnel = formatTunnelAPIError(bareConflict, i18n.t, {
        context: "snapshot_rollback",
      });
      expect(bareViaTunnel).toBe(bareViaUnified);
      expect(bareRollbackViaTunnel).toBe(bareViaUnified);
      expect(bareViaTunnel).not.toContain("—");

      // 带具名元数据的 owner_conflict：保留目标名、归属者、冲突 ID 与 snapshot_rollback 上下文
      const richConflict = new ApiError("raw rich conflict", 409, undefined, {
        reason: "owner_conflict",
        conflict_name: "web-https",
        conflict_owner: "exposure:nas-web",
        conflict_id: "exp-42",
      });
      const richEditViaTunnel = formatTunnelAPIError(richConflict, i18n.t, {
        context: "edit",
      });
      const richEditViaUnified = formatApiError(i18n.t, richConflict, {
        domain: "tunnel",
        tunnelContext: "edit",
      });
      expect(richEditViaTunnel).toBe(richEditViaUnified);
      expect(richEditViaTunnel).toContain("web-https");
      expect(richEditViaTunnel).toContain("exposure:nas-web");
      expect(richEditViaTunnel).toContain("exp-42");

      const richRollbackViaTunnel = formatTunnelAPIError(richConflict, i18n.t, {
        context: "snapshot_rollback",
      });
      const richRollbackViaUnified = formatApiError(i18n.t, richConflict, {
        domain: "tunnel",
        tunnelContext: "snapshot_rollback",
      });
      expect(richRollbackViaTunnel).toBe(richRollbackViaUnified);
      expect(richRollbackViaTunnel).not.toBe(richEditViaTunnel);
      expect(richRollbackViaTunnel).toContain("web-https");
      expect(richRollbackViaTunnel).toContain("exp-42");
    }
  });
});
