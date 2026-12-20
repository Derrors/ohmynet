import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import i18n from "@/i18n";
import { StatsCards } from "./stats-cards";

describe("StatsCards", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    cleanup();
  });

  it("renders 6 neutral KPI cards without rainbow inline styles or uppercase labels", () => {
    const { container } = render(
      <StatsCards
        data={{
          totalDownload: 1024 * 1024 * 512,
          totalUpload: 1024 * 1024 * 64,
          totalConnections: 1428,
          activeConnections: 12,
          totalDomains: 312,
          totalIPs: 64,
          totalProxies: 8,
          totalRules: 18,
          topDomains: [],
          topIPs: [],
          proxyStats: [],
        }}
        rate={{ download: 2048, upload: 512 }}
      />,
    );

    const grid = container.firstElementChild as HTMLElement;
    expect(grid.children).toHaveLength(6);

    // 确认无彩虹内联 color / backgroundColor 样式
    const styledNodes = container.querySelectorAll("[style]");
    expect(styledNodes).toHaveLength(0);

    // 确认无 uppercase 标签、且卡片采用 rounded-lg
    expect(container.querySelector(".uppercase")).toBeNull();
    expect(container.querySelector(".rounded-xl")).toBeNull();

    // 图标容器全部采用中性 bg-secondary，图标采用 text-muted-foreground
    const iconTiles = container.querySelectorAll(".bg-secondary");
    expect(iconTiles).toHaveLength(6);
    const svgs = container.querySelectorAll(".bg-secondary svg");
    expect(svgs).toHaveLength(6);
    svgs.forEach((svg) => {
      expect(svg).toHaveClass("text-muted-foreground");
    });

    expect(screen.getByText("总下载量")).toBeInTheDocument();
    expect(screen.getByText("总上传量")).toBeInTheDocument();
  });

  it("renders neutral loading and unavailable placeholders and preserves alert error state", () => {
    const { container: loadingContainer } = render(
      <StatsCards data={null} isLoading />,
    );
    expect(loadingContainer.querySelectorAll("[style]")).toHaveLength(0);
    expect(loadingContainer.querySelector(".uppercase")).toBeNull();
    expect(loadingContainer.querySelectorAll(".bg-secondary")).toHaveLength(6);

    cleanup();

    const { container: unavailContainer } = render(
      <StatsCards data={null} backendStatus="unhealthy" />,
    );
    expect(unavailContainer.querySelectorAll("[style]")).toHaveLength(0);
    expect(unavailContainer.querySelector(".uppercase")).toBeNull();

    cleanup();

    render(<StatsCards data={null} error="backend unreachable" />);
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("backend unreachable");
  });
});
