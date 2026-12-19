import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import { secretsApi } from "@/lib/api/secrets-api";
import * as authModule from "@/lib/auth";
import { ingressApi } from "@/lib/api/ingress-api";
import IngressPage from "./ingress-page";
import { validateIngressRouteForm } from "./ingress-validation";

function renderIngress() {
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
        <IngressPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("IngressPage & route validation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("validates hostname, upstream scheme, credentials, basic_auth secret, and allow_admin_ui confirmation", () => {
    expect(
      validateIngressRouteForm({
        hostname: "192.0.2.10",
        upstream: "http://127.0.0.1:8080",
        access: "public",
        basicAuth: "",
        allowAdminUI: false,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.hostnameInvalid");

    expect(
      validateIngressRouteForm({
        hostname: "*.*.example.com",
        upstream: "http://127.0.0.1:8080",
        access: "public",
        basicAuth: "",
        allowAdminUI: false,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.hostnameInvalid");

    expect(
      validateIngressRouteForm({
        hostname: "app.example.com",
        upstream: "ftp://127.0.0.1:21",
        access: "public",
        basicAuth: "",
        allowAdminUI: false,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.upstreamInvalidScheme");

    expect(
      validateIngressRouteForm({
        hostname: "app.example.com",
        upstream: "http://user:pass@127.0.0.1:8080",
        access: "public",
        basicAuth: "",
        allowAdminUI: false,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.upstreamNoCredentials");

    expect(
      validateIngressRouteForm({
        hostname: "app.example.com",
        upstream: "http://127.0.0.1:8080",
        access: "basic_auth",
        basicAuth: "",
        allowAdminUI: false,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.basicAuthRequired");

    expect(
      validateIngressRouteForm({
        hostname: "app.example.com",
        upstream: "http://127.0.0.1:8090",
        access: "public",
        basicAuth: "",
        allowAdminUI: true,
        allowAdminUIConfirmed: false,
      }),
    ).toBe("ingress.validation.adminUIConfirmRequired");

    expect(
      validateIngressRouteForm({
        hostname: "app.example.com",
        upstream: "http://127.0.0.1:8080",
        access: "basic_auth",
        basicAuth: "sec-basic-1",
        allowAdminUI: true,
        allowAdminUIConfirmed: true,
      }),
    ).toBeNull();
  });

  it("highlights missing/expired cert badges in red and enforces form validation in route dialog", async () => {
    const user = userEvent.setup();

    vi.spyOn(ingressApi, "getStatus").mockResolvedValue({
      settings: {
        direct_listen: ["127.0.0.1:8443"],
        frp_listen: "127.0.0.1:18443",
      },
      listeners: [
        {
          type: "direct",
          address: "127.0.0.1:8443",
          listening: true,
          bound_addr: "127.0.0.1:8443",
        },
        {
          type: "frp",
          address: "127.0.0.1:18443",
          listening: true,
          bound_addr: "127.0.0.1:18443",
        },
      ],
      loaded_certs: 1,
      route_count: 2,
    });

    vi.spyOn(ingressApi, "listRoutes").mockResolvedValue({
      items: [
        {
          id: "r1",
          hostname: "ok.example.com",
          upstream: "http://127.0.0.1:8080",
          upstream_tls_skip_verify: false,
          access: "public",
          allow_admin_ui: false,
          enabled: true,
          cert_status: "valid",
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
        {
          id: "r2",
          hostname: "nocert.example.com",
          upstream: "http://127.0.0.1:8081",
          upstream_tls_skip_verify: false,
          access: "lan_only",
          allow_admin_ui: false,
          enabled: true,
          cert_status: "missing",
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec-ba",
          name: "portal-basic",
          kind: "basic_auth",
          description: "",
          key_version: 1,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    const createSpy = vi.spyOn(ingressApi, "createRoute").mockResolvedValue({
      id: "r3",
      hostname: "admin.example.com",
      upstream: "http://127.0.0.1:8090",
      upstream_tls_skip_verify: true,
      access: "public",
      allow_admin_ui: true,
      enabled: true,
      cert_status: "missing",
      created: "2026-12-10T00:00:00Z",
      updated: "2026-12-10T00:00:00Z",
    });

    renderIngress();

    // Missing cert route displays red alert badge and lan_only host-network notice
    expect(await screen.findByText("nocert.example.com")).toBeInTheDocument();
    const missingBadge = screen.getByText(/缺少证书|No Certificate/);
    expect(missingBadge).toHaveAttribute("data-cert-alert", "red");
    expect(screen.getByText(/network_mode: host/)).toBeInTheDocument();

    // Open New Route dialog
    await user.click(
      screen.getByRole("button", { name: /新建路由|New Route/ }),
    );

    // Submitting invalid hostname + invalid upstream blocks submission and shows alert
    await user.type(
      screen.getByLabelText(/域名|Hostname/),
      "192.0.2.5",
    );
    await user.type(
      screen.getByLabelText(/上游地址|Upstream URL/),
      "ftp://127.0.0.1:21",
    );
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));

    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(createSpy).not.toHaveBeenCalled();

    // Fix hostname & upstream, toggle upstream_tls_skip_verify (warning appears) and allow_admin_ui (requires confirmation)
    await user.clear(screen.getByLabelText(/域名|Hostname/));
    await user.type(screen.getByLabelText(/域名|Hostname/), "admin.example.com");
    await user.clear(screen.getByLabelText(/上游地址|Upstream URL/));
    await user.type(
      screen.getByLabelText(/上游地址|Upstream URL/),
      "http://127.0.0.1:8090",
    );

    await user.click(
      screen.getByLabelText(/跳过上游 HTTPS 证书校验|Skip Upstream HTTPS/),
    );
    expect(
      screen.getByText(/MITM|不再校验上游服务的 TLS 证书/),
    ).toBeInTheDocument();

    await user.click(screen.getByLabelText(/allow_admin_ui/));
    // Trying to submit without checking the secondary confirmation fails
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));
    expect(createSpy).not.toHaveBeenCalled();

    // Check explicit confirmation box and submit -> succeeds!
    await user.click(
      screen.getByLabelText(/我已了解风险|I understand the security risk/),
    );
    await user.click(screen.getByRole("button", { name: /^保存$|^Save$/ }));

    await waitFor(() =>
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          hostname: "admin.example.com",
          upstream: "http://127.0.0.1:8090",
          upstream_tls_skip_verify: true,
          allow_admin_ui: true,
        }),
      ),
    );
    expect(
      screen.queryByTestId("ingress-fallback-uplink-warning"),
    ).not.toBeInTheDocument();
  });

  it("displays distinct warning banners for veth vs macvlan/ipvlan fallback uplinks", async () => {
    const baseStatus = {
      settings: {
        direct_listen: ["[::]:8443"],
        frp_listen: "",
      },
      listeners: [
        {
          type: "direct" as const,
          address: "[::]:8443",
          listening: true,
          bound_addr: "[::]:8443",
        },
      ],
      loaded_certs: 0,
      route_count: 0,
    };

    vi.spyOn(ingressApi, "listRoutes").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });

    const statusSpy = vi
      .spyOn(ingressApi, "getStatus")
      .mockResolvedValue({
        ...baseStatus,
        fallback_uplink_warning: {
          code: "fallback_uplink_veth",
          uplink_kind: "veth",
          interface: "eth0",
          message: "veth fallback",
        },
      });

    const first = renderIngress();
    const vethBanner = await screen.findByTestId(
      "ingress-fallback-uplink-warning",
    );
    expect(vethBanner).toHaveAttribute(
      "data-warning-code",
      "fallback_uplink_veth",
    );
    expect(vethBanner.textContent).toMatch(/veth/);
    expect(vethBanner.textContent).toMatch(/eth0/);
    expect(vethBanner.textContent).toMatch(
      /同一桥接网络中的其他容器|other containers on the same bridge network/,
    );
    expect(vethBanner.textContent).toMatch(/LXC/);
    first.unmount();

    statusSpy.mockResolvedValue({
      ...baseStatus,
      fallback_uplink_warning: {
        code: "fallback_uplink_l2_virtual",
        uplink_kind: "macvlan",
        interface: "eth0",
        message: "macvlan fallback",
      },
    });

    renderIngress();
    const l2Banner = await screen.findByTestId(
      "ingress-fallback-uplink-warning",
    );
    expect(l2Banner).toHaveAttribute(
      "data-warning-code",
      "fallback_uplink_l2_virtual",
    );
    expect(l2Banner.textContent).toMatch(/macvlan/);
    expect(l2Banner.textContent).toMatch(
      /保留对端原始源 IP|preserves peer source IPs/,
    );
    expect(l2Banner.textContent).not.toMatch(/改写为 172|rewrite external IPs/);
  });

  it("displays cert_load_error alert banner when ingress certificate loading fails", async () => {
    vi.spyOn(ingressApi, "listRoutes").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(ingressApi, "getStatus").mockResolvedValue({
      settings: {
        direct_listen: ["[::]:8443"],
        frp_listen: "",
      },
      listeners: [],
      loaded_certs: 0,
      cert_load_error: "decrypt private key failed: keyring locked",
      route_count: 0,
    });

    renderIngress();
    const banner = await screen.findByTestId("ingress-cert-load-error");
    expect(banner.textContent).toContain(
      "decrypt private key failed: keyring locked",
    );
  });
});
