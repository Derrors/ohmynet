import { describe, expect, it, vi, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import { secretsApi } from "@/lib/api/secrets-api";
import { systemApi } from "@/lib/api/system-api";
import * as authModule from "@/lib/auth";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { SecretsPage } from "./secrets-page";
import { SetupPage } from "@/pages/setup-page";

describe("SecretsPage master key mismatch warning", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows alert banner and disables create button when secrets_key_mismatch is true", async () => {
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

    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.1.0",
        commit: "abc1234",
        build_time: "2026-12-09T15:00:00Z",
        secrets_key_mismatch: true,
      },
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <SecretsPage />
      </QueryClientProvider>,
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toBeInTheDocument();

    const createBtn = screen.getByRole("button", { name: /新建密钥|New Secret/ });
    await waitFor(() => {
      expect(createBtn).toBeDisabled();
    });
  });

  it("locks kind and value inputs when editing system-managed tls_key secret", async () => {
    const user = userEvent.setup();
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
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.1.0",
        commit: "abc1234",
        build_time: "2026-12-09T15:00:00Z",
        secrets_key_mismatch: false,
      },
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec-tls-1",
          name: "acme-tls-key-1",
          kind: "tls_key",
          description: "managed cert key",
          key_version: 1,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <SecretsPage />
      </QueryClientProvider>,
    );

    const editBtns = await screen.findAllByRole("button", {
      name: /编辑密钥|Edit Secret/,
    });
    await user.click(editBtns[0]);

    expect(
      await screen.findByText(/系统托管|System-managed/),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/密文值|Secret Value/)).toBeDisabled();
  });

  it("renders system-generated badge only for secrets with system_owner", async () => {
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
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.1.0",
        commit: "abc1234",
        build_time: "2026-12-09T15:00:00Z",
        secrets_key_mismatch: false,
      },
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec-sys-1",
          name: "agent-vps1-frps-token-a1b2c3d4",
          kind: "frp",
          description: "Restored by agent frps rollback",
          system_owner: "agent:ag1",
          key_version: 1,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
        {
          id: "sec-usr-1",
          name: "user-frp-token",
          kind: "frp",
          description: "User created",
          key_version: 1,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <SecretsPage />
      </QueryClientProvider>,
    );

    const badges = await screen.findAllByText(/系统生成|System generated/);
    // 桌面表格与移动端卡片各渲染 1 个（仅 sec-sys-1 有，sec-usr-1 无）
    expect(badges).toHaveLength(2);
    for (const badge of badges) {
      expect(badge).toHaveAttribute("title", "agent:ag1");
    }
  });
});

describe("SetupPage token query param", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("prefills setup token input from ?token query parameter", () => {
    vi.spyOn(authModule, "useAuth").mockReturnValue({
      initialized: false,
      user: null,
      loading: false,
      login: vi.fn(),
      setup: vi.fn(),
      logout: vi.fn(),
      refresh: vi.fn(),
    });

    render(
      <ThemeProvider defaultTheme="light">
        <MemoryRouter initialEntries={["/setup?token=demo-one-time-token"]}>
          <SetupPage />
        </MemoryRouter>
      </ThemeProvider>,
    );

    const input = screen.getByLabelText(/初始化令牌|Setup Token/) as HTMLInputElement;
    expect(input.value).toBe("demo-one-time-token");
  });
});
