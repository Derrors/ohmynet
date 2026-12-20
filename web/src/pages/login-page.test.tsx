import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { APIError } from "@/lib/http-client";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { LoginPage } from "./login-page";

type LoginFn = (email: string, password: string) => Promise<void>;

function mockAuth(login = vi.fn<LoginFn>().mockResolvedValue(undefined)) {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: null,
    loading: false,
    login,
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
  return login;
}

function renderLoginPage(login?: ReturnType<typeof vi.fn<LoginFn>>) {
  const loginSpy = mockAuth(login);
  const view = render(
    <ThemeProvider>
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<div data-testid="home-target">home</div>} />
        </Routes>
      </MemoryRouter>
    </ThemeProvider>,
  );
  return { ...view, loginSpy };
}

describe("LoginPage branding and auth flow", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders brand mark, wordmark, single h1 without Lock icon, and restrained radial glow", () => {
    const { container } = renderLoginPage();

    const logo = container.querySelector('img[src="/favicon.svg"]');
    expect(logo).not.toBeNull();
    expect(logo).toHaveAttribute("alt", "ohmynet");

    expect(screen.getByText("ohmynet")).toBeInTheDocument();

    const headings = screen.getAllByRole("heading", { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent("登录 ohmynet");
    expect(headings[0].querySelector("svg")).toBeNull();

    expect(
      screen.getByText("使用账号凭据访问家庭网络控制面"),
    ).toBeInTheDocument();

    const glow = container.querySelector('[data-slot="login-brand-glow"]');
    expect(glow).not.toBeNull();
    expect(glow).toHaveClass("pointer-events-none");
    expect(glow?.className).not.toMatch(/\banimate-/);

    expect(screen.getByLabelText("邮箱地址")).toBeInTheDocument();
    expect(screen.getByLabelText("密码")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "登录" })).toBeInTheDocument();
  });

  it("submits trimmed credentials via useAuth().login and navigates to /", async () => {
    const { loginSpy } = renderLoginPage();

    fireEvent.change(screen.getByLabelText("邮箱地址"), {
      target: { value: "  admin@example.com  " },
    });
    fireEvent.change(screen.getByLabelText("密码"), {
      target: { value: "example-pass-8" },
    });
    fireEvent.click(screen.getByRole("button", { name: "登录" }));

    await waitFor(() => {
      expect(loginSpy).toHaveBeenCalledWith(
        "admin@example.com",
        "example-pass-8",
      );
    });
    expect(await screen.findByTestId("home-target")).toBeInTheDocument();
  });

  it("shows inline alert when login rejects", async () => {
    const login = vi
      .fn<LoginFn>()
      .mockRejectedValue(new APIError("invalid credentials", 401));
    renderLoginPage(login);

    fireEvent.change(screen.getByLabelText("邮箱地址"), {
      target: { value: "admin@example.com" },
    });
    fireEvent.change(screen.getByLabelText("密码"), {
      target: { value: "wrong-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: "登录" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("邮箱或密码错误");
  });

  it("aligns index.html theme-color meta tags with light/dark canvas tokens", () => {
    const indexHtmlPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../../index.html",
    );
    const html = readFileSync(indexHtmlPath, "utf-8");

    expect(html).toContain(
      '<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F4F6F8" />',
    );
    expect(html).toContain(
      '<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0C0F15" />',
    );
  });
});
