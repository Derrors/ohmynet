import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import "@/i18n";
import { ddnsApi } from "@/lib/api/ddns-api";
import * as authModule from "@/lib/auth";
import { acmeApi } from "@/lib/api/acme-api";
import CertificatesPage from "./certificates-page";

function renderCertificates() {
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

  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CertificatesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("CertificatesPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders certificate statuses, errors, issue preview, and in-use delete warning", async () => {
    const user = userEvent.setup();

    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "cert-valid",
          domains: ["app.example.com", "*.app.example.com"],
          account: "acc-1",
          account_ca: "custom",
          dns_provider: "prov-1",
          dns_provider_name: "fake-pebble",
          dns_provider_type: "fake",
          key_type: "ec256",
          status: "valid",
          not_after: "2027-03-01T00:00:00Z",
          fail_count: 0,
          daily_attempts: 1,
          deploy_ingress: true,
          ingress_routes: ["app.example.com"],
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
        {
          id: "cert-failed",
          domains: ["broken.example.com"],
          account: "acc-1",
          account_ca: "letsencrypt_staging",
          dns_provider: "prov-1",
          dns_provider_name: "cf-main",
          dns_provider_type: "cloudflare",
          key_type: "ec256",
          status: "failed",
          last_error: "TXT propagation timed out on ns1.example.com",
          fail_count: 2,
          daily_attempts: 2,
          deploy_ingress: false,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
        {
          id: "cert-expired",
          domains: ["old.example.com"],
          account: "acc-1",
          account_ca: "letsencrypt",
          dns_provider: "prov-1",
          dns_provider_name: "cf-main",
          dns_provider_type: "cloudflare",
          key_type: "ec256",
          status: "expired",
          not_after: "2026-01-01T00:00:00Z",
          fail_count: 0,
          daily_attempts: 0,
          deploy_ingress: true,
          created: "2025-10-01T00:00:00Z",
          updated: "2026-01-01T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      export_enabled: true,
      items: [],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({ items: [] });

    const previewSpy = vi
      .spyOn(acmeApi, "previewCertificateIssue")
      .mockResolvedValue({
        plan_id: "acme-plan-7",
        expires_at: "2026-12-10T18:00:00Z",
        certificate_id: "cert-valid",
        domains: ["app.example.com", "*.app.example.com"],
        ca: "custom",
        directory_url: "https://127.0.0.1:14000/dir",
        dns_provider_id: "prov-1",
        dns_provider_name: "fake-pebble",
        dns_provider_type: "fake",
        challenge_records: ["_acme-challenge.app.example.com"],
        deploy_ingress: true,
        warnings: [
          { code: "acme.le_production_rate_limit" },
          {
            code: "acme.export_root_not_set",
            params: {
              export_dir: "app-cert",
              env_var: "OHMYNET_CERT_EXPORT_ROOT",
            },
          },
        ],
      });

    renderCertificates();

    // Renders domains and statuses
    expect(await screen.findByText("app.example.com")).toBeInTheDocument();
    expect(screen.getByText("*.app.example.com")).toBeInTheDocument();
    expect(screen.getByText("broken.example.com")).toBeInTheDocument();
    expect(
      screen.getByText("TXT propagation timed out on ns1.example.com"),
    ).toBeInTheDocument();
    expect(screen.getByText(/有效|Valid/)).toBeInTheDocument();
    expect(screen.getByText(/失败|Failed/)).toBeInTheDocument();
    expect(screen.getByText(/已过期|Expired/)).toBeInTheDocument();

    // Preview issue displays temporary _acme-challenge TXT record and translated structured warnings
    const previewBtns = screen.getAllByRole("button", {
      name: /预览签发|Preview Issue/,
    });
    await user.click(previewBtns[0]);
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("cert-valid"));
    expect(
      await screen.findByText(/TXT _acme-challenge\.app\.example\.com/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/OHMYNET_CERT_EXPORT_ROOT/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/rate limits|速率限制/i),
    ).toBeInTheDocument();

    // Close preview modal
    await user.click(screen.getByRole("button", { name: /取消|Cancel/ }));

    // Delete cert referenced by ingress route shows explicit in-use warning
    const deleteBtns = screen.getAllByRole("button", {
      name: /删除|Delete/,
    });
    await user.click(deleteBtns[0]);

    const alertDialog = await screen.findByRole("alertdialog");
    expect(alertDialog.textContent).toContain("app.example.com");
    expect(alertDialog.textContent).toMatch(/路由|routes/i);
  });

  it("shows effective-on-next-issue banner with Reissue Now button after editing key_type", async () => {
    const user = userEvent.setup();

    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "cert-1",
          domains: ["app.example.com"],
          account: "acc-1",
          account_ca: "custom",
          dns_provider: "prov-1",
          dns_provider_name: "fake-pebble",
          dns_provider_type: "fake",
          key_type: "ec256",
          status: "valid",
          not_after: "2027-03-01T00:00:00Z",
          fail_count: 0,
          daily_attempts: 1,
          deploy_ingress: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "acc-1",
          ca: "custom",
          directory_url: "https://127.0.0.1:14000/dir",
          email: "ops@example.com",
          key: "sec-acc",
          registration_uri: "https://127.0.0.1:14000/acct/1",
          has_ca_bundle: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov-1",
          name: "fake-pebble",
          type: "fake",
          credential: "",
          credential_name: "",
          enabled: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    vi.spyOn(acmeApi, "updateCertificate").mockResolvedValue({
      id: "cert-1",
      domains: ["app.example.com"],
      account: "acc-1",
      dns_provider: "prov-1",
      key_type: "ec384",
      status: "valid",
      fail_count: 0,
      daily_attempts: 1,
      deploy_ingress: true,
      effective_on_next_issue: true,
      created: "2026-12-10T00:00:00Z",
      updated: "2026-12-10T00:01:00Z",
    });

    const previewSpy = vi
      .spyOn(acmeApi, "previewCertificateIssue")
      .mockResolvedValue({
        plan_id: "reissue-plan-1",
        expires_at: "2026-12-10T18:00:00Z",
        certificate_id: "cert-1",
        domains: ["app.example.com"],
        ca: "custom",
        directory_url: "https://127.0.0.1:14000/dir",
        dns_provider_id: "prov-1",
        dns_provider_name: "fake-pebble",
        dns_provider_type: "fake",
        challenge_records: ["_acme-challenge.app.example.com"],
        deploy_ingress: true,
      });

    renderCertificates();

    const editBtn = await screen.findByRole("button", {
      name: /编辑证书|Edit Certificate/,
    });
    await user.click(editBtn);
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));

    const statusBanner = await screen.findByRole("status");
    expect(statusBanner.textContent).toMatch(/下次签发时生效|next issuance/i);

    await user.click(
      screen.getByRole("button", { name: /立即重新签发|Reissue Now/ }),
    );
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("cert-1"));
  });

  it("displays generalized ingress reload warning returned from certificate update and delete", async () => {
    const user = userEvent.setup();

    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "cert-w1",
          domains: ["warn.example.com"],
          account: "acc-1",
          account_ca: "custom",
          dns_provider: "prov-1",
          dns_provider_name: "fake-pebble",
          dns_provider_type: "fake",
          key_type: "ec256",
          status: "valid",
          not_after: "2027-03-01T00:00:00Z",
          fail_count: 0,
          daily_attempts: 1,
          deploy_ingress: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "acc-1",
          ca: "custom",
          directory_url: "https://127.0.0.1:14000/dir",
          email: "ops@example.com",
          key: "sec-acc",
          registration_uri: "https://127.0.0.1:14000/acct/1",
          has_ca_bundle: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov-1",
          name: "fake-pebble",
          type: "fake",
          credential: "",
          credential_name: "",
          enabled: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "updateCertificate").mockResolvedValue({
      id: "cert-w1",
      domains: ["warn.example.com"],
      account: "acc-1",
      dns_provider: "prov-1",
      key_type: "ec256",
      status: "valid",
      fail_count: 0,
      daily_attempts: 1,
      deploy_ingress: false,
      warnings: [
        {
          code: "acme.ingress_reload_failed",
          params: { error: "update reload refused" },
        },
      ],
      created: "2026-12-10T00:00:00Z",
      updated: "2026-12-10T00:01:00Z",
    });
    vi.spyOn(acmeApi, "deleteCertificate").mockResolvedValue({
      deleted: true,
      used_by_ingress_routes: [],
      warnings: [
        {
          code: "acme.ingress_reload_failed",
          params: { error: "delete reload refused" },
        },
      ],
    });

    renderCertificates();

    await user.click(
      await screen.findByRole("button", { name: /编辑证书|Edit Certificate/ }),
    );
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));

    const updateWarn = await screen.findByTestId(
      "certificate-operation-warnings",
    );
    expect(updateWarn.textContent).toContain("update reload refused");
    expect(updateWarn.textContent).toMatch(/证书变更已保存|Certificate change was saved/);

    await user.click(
      screen.getByRole("button", { name: /删除|Delete/ }),
    );
    const alertDialog = await screen.findByRole("alertdialog");
    const confirmDel = Array.from(alertDialog.querySelectorAll("button")).pop()!;
    await user.click(confirmDel);

    await waitFor(() => {
      expect(
        screen.getByTestId("certificate-operation-warnings").textContent,
      ).toContain("delete reload refused");
    });
  });

  it("surfaces issue/renew step warnings and clears banner after clean renew or create", async () => {
    const user = userEvent.setup();

    vi.spyOn(acmeApi, "listCertificates").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "cert-ir1",
          domains: ["issue-warn.example.com"],
          account: "acc-1",
          account_ca: "custom",
          dns_provider: "prov-1",
          dns_provider_name: "fake-pebble",
          dns_provider_type: "fake",
          key_type: "ec256",
          status: "valid",
          not_after: "2027-03-01T00:00:00Z",
          fail_count: 0,
          daily_attempts: 1,
          deploy_ingress: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      export_enabled: true,
      items: [
        {
          id: "acc-1",
          ca: "custom",
          directory_url: "https://127.0.0.1:14000/dir",
          email: "ops@example.com",
          key: "sec-acc",
          registration_uri: "https://127.0.0.1:14000/acct/1",
          has_ca_bundle: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(ddnsApi, "listProviders").mockResolvedValue({
      items: [
        {
          id: "prov-1",
          name: "fake-pebble",
          type: "fake",
          credential: "",
          credential_name: "",
          enabled: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });
    vi.spyOn(acmeApi, "previewCertificateIssue").mockResolvedValue({
      plan_id: "issue-plan-warn",
      expires_at: "2026-12-10T18:00:00Z",
      certificate_id: "cert-ir1",
      domains: ["issue-warn.example.com"],
      ca: "custom",
      directory_url: "https://127.0.0.1:14000/dir",
      dns_provider_id: "prov-1",
      dns_provider_name: "fake-pebble",
      dns_provider_type: "fake",
      challenge_records: ["_acme-challenge.issue-warn.example.com"],
      deploy_ingress: true,
    });
    vi.spyOn(acmeApi, "applyCertificateIssue").mockResolvedValue({
      plan_id: "issue-plan-warn",
      success: true,
      steps: [
        {
          status: "applied",
          warning_codes: [
            {
              code: "acme.ingress_reload_failed",
              params: { error: "issue reload refused" },
            },
          ],
        },
      ],
    });
    const toastWarnSpy = vi.spyOn(toast, "warning");
    const createSpy = vi.spyOn(acmeApi, "createCertificate").mockResolvedValue({
      id: "cert-new",
      domains: ["fresh.example.com"],
      account: "acc-1",
      dns_provider: "prov-1",
      key_type: "ec256",
      status: "pending",
      fail_count: 0,
      daily_attempts: 0,
      deploy_ingress: true,
      created: "2026-12-10T00:00:00Z",
      updated: "2026-12-10T00:00:00Z",
    });
    const renewSpy = vi
      .spyOn(acmeApi, "renewCertificateNow")
      .mockResolvedValueOnce({
        plan_id: "renew-plan-warn",
        success: true,
        steps: [
          {
            status: "applied",
            warning_codes: [
              {
                code: "acme.export_failed",
                params: { error: "export permission denied" },
              },
            ],
          },
        ],
      })
      .mockResolvedValueOnce({
        plan_id: "renew-plan-clean",
        success: true,
        steps: [{ status: "applied" }],
      })
      .mockResolvedValueOnce({
        plan_id: "renew-plan-warn-2",
        success: true,
        steps: [
          {
            status: "applied",
            warning_codes: [
              {
                code: "acme.ingress_reload_failed",
                params: { error: "stale before create" },
              },
            ],
          },
        ],
      });

    renderCertificates();

    // 1. 签发预览并应用：步骤告警必须呈现在顶部 operationWarnings 横幅并触发告警 Toast。
    await user.click(
      await screen.findByRole("button", { name: /预览签发|Preview Issue/ }),
    );
    await user.click(
      await screen.findByRole("button", { name: /确认签发|Confirm & Issue/ }),
    );
    const issueWarnBanner = await screen.findByTestId(
      "certificate-operation-warnings",
    );
    expect(issueWarnBanner.textContent).toContain("issue reload refused");
    expect(toastWarnSpy).toHaveBeenCalledWith(
      expect.stringContaining("issue reload refused"),
    );

    // 2. 立即续签返回导出失败告警：更新顶部横幅为新的告警内容并触发告警 Toast。
    const renewBtn = screen.getByRole("button", { name: /立即续签|Renew Now/ });
    await user.click(renewBtn);
    await waitFor(() => {
      expect(
        screen.getByTestId("certificate-operation-warnings").textContent,
      ).toContain("export permission denied");
    });
    expect(toastWarnSpy).toHaveBeenCalledWith(
      expect.stringContaining("export permission denied"),
    );

    // 3. 再次立即续签且无告警：清空旧横幅。
    await user.click(renewBtn);
    await waitFor(() => {
      expect(renewSpy).toHaveBeenCalledTimes(2);
      expect(
        screen.queryByTestId("certificate-operation-warnings"),
      ).not.toBeInTheDocument();
    });

    // 4. 再次产生告警后，新建证书成功也必须清空旧横幅。
    await user.click(renewBtn);
    await waitFor(() => {
      expect(
        screen.getByTestId("certificate-operation-warnings").textContent,
      ).toContain("stale before create");
    });
    await user.click(
      screen.getByRole("button", { name: /新增证书|New Certificate/ }),
    );
    await user.type(
      screen.getByPlaceholderText(/example\.com/),
      "fresh.example.com",
    );
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));
    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledTimes(1);
      expect(
        screen.queryByTestId("certificate-operation-warnings"),
      ).not.toBeInTheDocument();
    });
  });
});
