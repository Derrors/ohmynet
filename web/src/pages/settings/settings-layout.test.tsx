import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { SettingsLayout } from "./settings-layout";

function mockRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: `u-${role}`,
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderSettings(initialPath: string, role: "admin" | "viewer") {
  mockRole(role);
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <Routes>
        <Route path="/settings" element={<SettingsLayout />}>
          <Route
            path="mihomo"
            element={<div data-testid="mihomo-outlet">mihomo</div>}
          />
          <Route
            path="appearance"
            element={<div data-testid="appearance-outlet">appearance</div>}
          />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

describe("SettingsLayout grouped desktop nav and RBAC", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders all 4 groups, desktop sticky nav + mobile pill nav, and active mihomo link for admin", () => {
    const { container } = renderSettings("/settings/mihomo", "admin");

    expect(
      screen.getByRole("heading", { level: 1, name: "设置" }),
    ).toBeInTheDocument();

    const desktopNav = screen.getByRole("navigation", { name: "设置" });
    expect(within(desktopNav).getByText("连接与代理")).toBeInTheDocument();
    expect(within(desktopNav).getByText("安全与证书")).toBeInTheDocument();
    expect(within(desktopNav).getByText("观测与自动化")).toBeInTheDocument();
    expect(within(desktopNav).getByText("系统")).toBeInTheDocument();

    const activeDesktopLink = within(desktopNav).getByRole("link", {
      name: "mihomo 实例",
    });
    expect(activeDesktopLink).toHaveAttribute("aria-current", "page");
    expect(activeDesktopLink).toHaveClass("bg-brand-soft", "text-brand-700");

    // 移动端与 1024px 窄桌面端使用横向 pill 条（xl:hidden，≥1280px 隐藏）
    const mobileBar = container.querySelector(".xl\\:hidden");
    expect(mobileBar).not.toBeNull();
    expect(container.querySelector(".lg\\:hidden")).toBeNull();
    expect(
      within(mobileBar as HTMLElement).getByRole("link", {
        name: "mihomo 实例",
      }),
    ).toHaveAttribute("aria-current", "page");

    // 纵向分组导航仅在 xl（≥1280px）显示，且外层网格不隐藏 <Outlet />
    expect(desktopNav).toHaveClass("hidden", "xl:block", "sticky");
    expect(desktopNav).not.toHaveClass("lg:block");
    const gridWrapper = desktopNav.parentElement;
    expect(gridWrapper).toHaveClass(
      "xl:grid",
      "xl:grid-cols-[208px_minmax(0,1fr)]",
      "xl:gap-6",
      "xl:items-start",
    );
    expect(gridWrapper).not.toHaveClass("hidden", "lg:grid");
    expect(screen.getByTestId("mihomo-outlet")).toBeInTheDocument();
  });

  it("hides admin-only entries for viewer while keeping non-admin groups accessible", () => {
    renderSettings("/settings/appearance", "viewer");
    const desktopNav = screen.getByRole("navigation", { name: "设置" });

    expect(
      within(desktopNav).queryByRole("link", { name: "mihomo 实例" }),
    ).not.toBeInTheDocument();
    expect(
      within(desktopNav).queryByRole("link", { name: "ACME 账户" }),
    ).not.toBeInTheDocument();
    expect(
      within(desktopNav).queryByRole("link", { name: "设备发现" }),
    ).not.toBeInTheDocument();

    expect(
      within(desktopNav).getByRole("link", { name: "密钥库" }),
    ).toBeInTheDocument();
    expect(
      within(desktopNav).getByRole("link", { name: "VPS Agent" }),
    ).toBeInTheDocument();
    expect(
      within(desktopNav).getByRole("link", { name: "审计日志" }),
    ).toBeInTheDocument();
    expect(
      within(desktopNav).getByRole("link", { name: "外观" }),
    ).toHaveAttribute("aria-current", "page");
    expect(
      within(desktopNav).getByRole("link", { name: "关于与更新" }),
    ).toBeInTheDocument();
  });
});
