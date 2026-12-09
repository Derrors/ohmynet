import { describe, expect, it, vi, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import { api } from "@/lib/api";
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

    vi.spyOn(api, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.1.0",
        commit: "abc1234",
        build_time: "2026-12-09T15:00:00Z",
        secrets_key_mismatch: true,
      },
    });
    vi.spyOn(api, "listSecrets").mockResolvedValue({ items: [] });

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
