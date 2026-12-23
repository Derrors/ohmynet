import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { systemApi } from "@/lib/api/system-api";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { AppShell } from "./app-shell";
import { Header } from "./header";
import { Navigation } from "./navigation";

function renderNavigation(initialPath: string, isAdmin = true) {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <Navigation
        healthStatus="healthy"
        userEmail="admin@example.com"
        isAdmin={isAdmin}
        onLogout={vi.fn()}
      />
    </MemoryRouter>,
  );
}

describe("Navigation sidebar active states and RBAC", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("uses soft brand tint + left indicator bar on active parent item without solid primary pill", () => {
    renderNavigation("/devices");
    const mainNav = screen.getByRole("navigation", { name: "主导航" });
    const devicesLink = within(mainNav).getByRole("link", { name: "设备" });

    expect(devicesLink).toHaveAttribute("aria-current", "page");
    expect(devicesLink).toHaveClass("bg-brand-soft", "text-brand-700");
    expect(devicesLink).not.toHaveClass("bg-primary");
    expect(devicesLink).not.toHaveClass("text-primary-foreground");
    expect(
      devicesLink.querySelector('[data-slot="nav-active-indicator"]'),
    ).not.toBeNull();
  });

  it("distinguishes parent brand-soft tint and neutral secondary child active state", () => {
    renderNavigation("/devices/topology");
    const mainNav = screen.getByRole("navigation", { name: "主导航" });
    const parentLink = within(mainNav).getByRole("link", { name: "设备" });
    const childLink = within(mainNav).getByRole("link", { name: "逻辑拓扑" });

    expect(parentLink).toHaveClass("bg-brand-soft", "text-brand-700");
    expect(childLink).toHaveAttribute("aria-current", "page");
    expect(childLink).toHaveClass("bg-secondary", "text-foreground");
    expect(childLink).not.toHaveClass("bg-brand-soft");
  });

  it("hides admin-only child links when isAdmin is false", () => {
    renderNavigation("/proxy/console", false);
    const mainNav = screen.getByRole("navigation", { name: "主导航" });

    expect(
      within(mainNav).queryByRole("link", { name: "设备订阅" }),
    ).not.toBeInTheDocument();
    expect(
      within(mainNav).getByRole("link", { name: "控制台" }),
    ).toBeInTheDocument();
  });

  it("renders topbar breadcrumb without duplicate h1/h2 headings", () => {
    const { container, unmount } = render(
      <ThemeProvider>
        <MemoryRouter initialEntries={["/devices/topology"]}>
          <Header
            healthStatus="healthy"
            userEmail="admin@example.com"
            onLogout={vi.fn()}
          />
        </MemoryRouter>
      </ThemeProvider>,
    );

    const breadcrumb = screen.getByRole("navigation", { name: "breadcrumb" });
    expect(
      within(breadcrumb).getByRole("link", { name: "设备" }),
    ).toHaveAttribute("href", "/devices");
    expect(within(breadcrumb).getByText("逻辑拓扑")).toBeInTheDocument();
    expect(container.querySelector("header h1, header h2")).toBeNull();
    unmount();

    render(
      <ThemeProvider>
        <MemoryRouter initialEntries={["/settings/mihomo"]}>
          <Header
            healthStatus="healthy"
            userEmail="admin@example.com"
            onLogout={vi.fn()}
          />
        </MemoryRouter>
      </ThemeProvider>,
    );
    const settingsCrumb = screen.getByRole("navigation", {
      name: "breadcrumb",
    });
    expect(
      within(settingsCrumb).getByRole("link", { name: "设置" }),
    ).toHaveAttribute("href", "/settings");
    expect(within(settingsCrumb).getByText("mihomo 实例")).toBeInTheDocument();
  });

  it("applies safe-area bottom padding and scrolls active mobile nav item into center", () => {
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    const scrollIntoViewMock = vi.fn();
    Object.defineProperty(Element.prototype, "scrollIntoView", {
      configurable: true,
      writable: true,
      value: scrollIntoViewMock,
    });

    try {
      renderNavigation("/settings");
      const mobileNav = screen.getByRole("navigation", { name: "移动端导航" });
      expect(mobileNav).toHaveClass("pb-[env(safe-area-inset-bottom)]");

      const scrollBar = mobileNav.firstElementChild;
      expect(scrollBar).toHaveClass("h-16", "scroll-smooth");

      const activeLink = within(mobileNav).getByRole("link", { name: "设置" });
      expect(activeLink).toHaveAttribute("aria-current", "page");
      expect(scrollIntoViewMock).toHaveBeenCalledTimes(1);
      expect(scrollIntoViewMock.mock.instances[0]).toBe(activeLink);
      expect(scrollIntoViewMock).toHaveBeenCalledWith({
        behavior: "smooth",
        inline: "center",
        block: "nearest",
      });
    } finally {
      Object.defineProperty(Element.prototype, "scrollIntoView", {
        configurable: true,
        writable: true,
        value: originalScrollIntoView,
      });
    }
  });

  it("uses auto scroll behavior when prefers-reduced-motion is enabled", () => {
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    const scrollIntoViewMock = vi.fn();
    Object.defineProperty(Element.prototype, "scrollIntoView", {
      configurable: true,
      writable: true,
      value: scrollIntoViewMock,
    });
    vi.spyOn(window, "matchMedia").mockImplementation(
      (query: string) =>
        ({
          matches: query === "(prefers-reduced-motion: reduce)",
          media: query,
          onchange: null,
          addListener: vi.fn(),
          removeListener: vi.fn(),
          addEventListener: vi.fn(),
          removeEventListener: vi.fn(),
          dispatchEvent: vi.fn(),
        }) as unknown as MediaQueryList,
    );

    try {
      renderNavigation("/settings");
      expect(scrollIntoViewMock).toHaveBeenCalledTimes(1);
      expect(scrollIntoViewMock).toHaveBeenCalledWith({
        behavior: "auto",
        inline: "center",
        block: "nearest",
      });
    } finally {
      Object.defineProperty(Element.prototype, "scrollIntoView", {
        configurable: true,
        writable: true,
        value: originalScrollIntoView,
      });
    }
  });

  it("handles missing scrollIntoView in jsdom without throwing", () => {
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Object.defineProperty(Element.prototype, "scrollIntoView", {
      configurable: true,
      writable: true,
      value: undefined,
    });

    try {
      expect(() => renderNavigation("/settings/mihomo")).not.toThrow();
      const mobileNav = screen.getByRole("navigation", { name: "移动端导航" });
      expect(
        within(mobileNav).getByRole("link", { name: "设置" }),
      ).toHaveAttribute("aria-current", "page");
    } finally {
      Object.defineProperty(Element.prototype, "scrollIntoView", {
        configurable: true,
        writable: true,
        value: originalScrollIntoView,
      });
    }
  });

  it("reserves safe-area bottom clearance in AppShell content container", () => {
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
    vi.spyOn(systemApi, "health").mockResolvedValue({
      code: 0,
      message: "ok",
      data: {
        version: "0.1.7",
        commit: "abcdef0",
        build_time: "2026-12-20T00:00:00Z",
      },
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <MemoryRouter initialEntries={["/"]}>
            <Routes>
              <Route element={<AppShell />}>
                <Route
                  path="/"
                  element={<div data-testid="shell-outlet">content</div>}
                />
              </Route>
            </Routes>
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>,
    );

    const outlet = screen.getByTestId("shell-outlet");
    const contentWrapper = outlet.parentElement;
    expect(contentWrapper).toHaveClass(
      "pb-[calc(5.25rem+env(safe-area-inset-bottom))]",
      "lg:pb-6",
    );
    expect(contentWrapper).not.toHaveClass("pb-24");
    expect(screen.queryByText("0.1.7")).not.toBeInTheDocument();
  });
});
