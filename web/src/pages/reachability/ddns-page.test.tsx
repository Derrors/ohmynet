import { describe, expect, it, vi, afterEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { toast } from "sonner";
import { authApi } from "@/lib/api/auth-api";
import { ddnsApi } from "@/lib/api/ddns-api";
import { APIError } from "@/lib/http-client";
import { secretsApi } from "@/lib/api/secrets-api";
import { AuthProvider } from "@/lib/auth";
import { DDNSPage } from "./ddns-page";

function renderDDNS() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <DDNSPage />
      </AuthProvider>
    </QueryClientProvider>,
  );
}

describe("DDNSPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("previews Plan with overwrite warning before applying record creation", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(ddnsApi, "meta").mockResolvedValue({
      fake_provider_enabled: false,
      provider_types: ["cloudflare", "aliyun"],
      ip_source_kinds: ["interface", "upnp_wan", "http_echo", "neighbor", "static"],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "p1",
          name: "cf-main",
          type: "cloudflare",
          credential: "sec1",
          credential_name: "cf-token",
          enabled: true,
          created: "2026-12-09T10:00:00Z",
          updated: "2026-12-09T10:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({
      items: [
        {
          id: "s1",
          name: "nas-v6",
          kind: "interface",
          family: 6,
          params: {},
          created: "2026-12-09T10:00:00Z",
          updated: "2026-12-09T10:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listRecords").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec1",
          name: "cf-token",
          kind: "cloudflare",
          description: "",
          key_version: 1,
          created: "2026-12-09T10:00:00Z",
          updated: "2026-12-09T10:00:00Z",
        },
      ],
    });

    const planSpy = vi.spyOn(ddnsApi, "planCreateRecord").mockResolvedValue({
      plan_id: "ddns-plan-123",
      action: "create",
      expires_at: "2026-12-09T15:00:00Z",
      desired_ip: "2001:db8:1::10",
      overwrite_existing: true,
      existing_remote: {
        id: "rem-1",
        zone: "example.com",
        name: "nas.example.com",
        type: "AAAA",
        value: "2001:db8:99::1",
        ttl: 300,
      },
      plan: {
        id: "ddns-plan-123",
        source: "ddns:create:nas.example.com",
        warns: ["将覆盖现有记录 2001:db8:99::1 → 2001:db8:1::10"],
        changes: [
          {
            module: "ddns",
            target: "dns:cloudflare:nas.example.com/AAAA",
            op: "update",
            before: { value: "2001:db8:99::1" },
            after: { value: "2001:db8:1::10" },
            reversible: true,
          },
        ],
      },
    });
    const applySpy = vi.spyOn(ddnsApi, "applyPlan").mockResolvedValue({
      success: true,
      action: "create",
      record: {
        id: "rec-1",
        provider: "p1",
        zone: "example.com",
        name: "nas.example.com",
        type: "AAAA",
        source: "s1",
        ttl: 300,
        proxied: false,
        owned_by: "",
        enabled: true,
        verify_ns: false,
        last_ip: "2001:db8:1::10",
        last_sync: "2026-12-09T14:55:00Z",
        last_error: "",
        remote_id: "rem-1",
        next_retry_at: "",
        fail_count: 0,
        created: "2026-12-09T14:55:00Z",
        updated: "2026-12-09T14:55:00Z",
      },
    });

    await i18n.changeLanguage("zh");
    renderDDNS();

    await waitFor(() => {
      expect(screen.getByText("新建记录")).toBeInTheDocument();
    });

    // 打开新建记录表单 -> 填写并生成 Plan 预览
    fireEvent.click(screen.getByText("新建记录"));
    fireEvent.change(screen.getByLabelText("主域名（Zone）"), {
      target: { value: "example.com" },
    });
    fireEvent.change(screen.getByLabelText("记录名称（子域、@ 或完整域名）"), {
      target: { value: "nas" },
    });
    fireEvent.click(screen.getByText("生成变更预览（Plan）"));

    await waitFor(() => {
      expect(planSpy).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByText("确认变更计划（Reconciler Plan）")).toBeInTheDocument();
    expect(screen.getByRole("alert").textContent).toContain("2001:db8:99::1");
    expect(screen.getByRole("alert").textContent).toContain("2001:db8:1::10");

    // 点击确认执行 -> 调用 apply API
    fireEvent.click(screen.getByText("确认执行"));
    await waitFor(() => {
      expect(applySpy).toHaveBeenCalledWith("ddns-plan-123");
    });
  });

  it("translates ACME certificate reference type when DNS provider deletion returns 409 (S2-5)", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "test-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u1",
      email: "admin@example.com",
      name: "Admin",
      role: "admin",
    });
    vi.spyOn(ddnsApi, "meta").mockResolvedValue({
      fake_provider_enabled: false,
      provider_types: ["cloudflare", "aliyun"],
      ip_source_kinds: ["interface"],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "p1",
          name: "cf-main",
          type: "cloudflare",
          credential: "sec1",
          credential_name: "cf-token",
          enabled: true,
          created: "2026-12-09T10:00:00Z",
          updated: "2026-12-09T10:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(ddnsApi, "listRecords").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });

    vi.spyOn(ddnsApi, "deleteProvider").mockRejectedValue(
      new APIError("cannot delete", 409, undefined, {
        referencing_records: [
          {
            id: "cert-1",
            zone: "",
            name: "app.example.com",
            type: "acme_certificate",
          },
        ],
      }),
    );
    const toastErrSpy = vi.spyOn(toast, "error").mockImplementation(() => "");

    await i18n.changeLanguage("zh");
    renderDDNS();

    fireEvent.click(await screen.findByRole("button", { name: /DNS 服务商/ }));
    await waitFor(() => {
      expect(screen.getAllByText("cf-main").length).toBeGreaterThan(0);
    });

    const delBtns = screen.getAllByRole("button", { name: /删除/ });
    fireEvent.click(delBtns[0]);
    const confirmBtn = await screen.findByRole("button", { name: /确认删除|删除/ });
    fireEvent.click(confirmBtn);

    await waitFor(() => expect(toastErrSpy).toHaveBeenCalled());
    const msg = String(toastErrSpy.mock.calls[0][0]);
    expect(msg).toContain("ACME 证书");
    expect(msg).toContain("app.example.com");
    expect(msg).not.toContain("acme_certificate");
    expect(msg).not.toContain("DDNS 记录");
  });

  it("does not prefetch secrets for viewer role while still loading read-only DDNS lists", async () => {
    window.localStorage.setItem("ohmynet-auth-token", "viewer-tok");
    vi.spyOn(authApi, "authStatus").mockResolvedValue({ initialized: true });
    vi.spyOn(authApi, "me").mockResolvedValue({
      id: "u2",
      email: "viewer@example.com",
      name: "Viewer",
      role: "viewer",
    });
    vi.spyOn(ddnsApi, "meta").mockResolvedValue({
      fake_provider_enabled: false,
      provider_types: ["cloudflare", "aliyun"],
      ip_source_kinds: ["interface"],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({ items: [] });
    vi.spyOn(ddnsApi, "listIPSources").mockResolvedValue({ items: [] });
    vi.spyOn(ddnsApi, "listRecords").mockResolvedValue({
      items: [
        {
          id: "rec-v1",
          provider: "p1",
          zone: "example.com",
          name: "view.example.com",
          type: "AAAA",
          source: "s1",
          ttl: 300,
          proxied: false,
          owned_by: "",
          enabled: true,
          verify_ns: false,
          last_ip: "2001:db8:1::2",
          last_sync: "2026-12-09T14:55:00Z",
          last_error: "",
          remote_id: "rem-1",
          next_retry_at: "",
          fail_count: 0,
          created: "2026-12-09T14:55:00Z",
          updated: "2026-12-09T14:55:00Z",
        },
      ],
    });
    const listSecretsSpy = vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [],
    });

    await i18n.changeLanguage("zh");
    renderDDNS();

    await waitFor(() => {
      expect(screen.getAllByText("view.example.com").length).toBeGreaterThan(0);
    });
    expect(listSecretsSpy).not.toHaveBeenCalled();
    expect(screen.queryByText("新建记录")).not.toBeInTheDocument();
  });
});
