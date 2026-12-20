import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { ThemeProvider } from "@/components/providers/theme-provider";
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
            version="v0.1.7"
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
            version="v0.1.7"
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
});
