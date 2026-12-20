import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { MetricStrip, type MetricStripItem } from "./metric-strip";

describe("MetricStrip", () => {
  afterEach(() => {
    cleanup();
  });

  it("renders all items with label, value, sub, and data-slot", () => {
    const items: MetricStripItem[] = [
      {
        key: "control",
        label: "控制面",
        value: "运行正常",
        sub: "v0.1.7 (90747ab)",
        tone: "success",
        to: "/settings/about",
      },
      {
        key: "traffic",
        label: "24h 流量",
        value: "10.33 GB",
        sub: "↓ 9.17 GB · ↑ 1.16 GB",
      },
    ];

    const { container } = render(
      <MemoryRouter>
        <MetricStrip items={items} />
      </MemoryRouter>,
    );

    const strip = container.querySelector('[data-slot="metric-strip"]');
    expect(strip).not.toBeNull();
    expect(screen.getByText("控制面")).toBeInTheDocument();
    expect(screen.getByText("运行正常")).toBeInTheDocument();
    expect(screen.getByText("v0.1.7 (90747ab)")).toBeInTheDocument();
    expect(screen.getByText("24h 流量")).toBeInTheDocument();
    expect(screen.getByText("10.33 GB")).toBeInTheDocument();
    expect(screen.getByText("↓ 9.17 GB · ↑ 1.16 GB")).toBeInTheDocument();
  });

  it("applies tone classes accurately to metric values", () => {
    const items: MetricStripItem[] = [
      { key: "default", label: "默认", value: "100", tone: "default" },
      { key: "success", label: "健康", value: "99.9%", tone: "success" },
      { key: "warning", label: "警告", value: "2 台", tone: "warning" },
      { key: "danger", label: "异常", value: "离线", tone: "danger" },
    ];

    render(
      <MemoryRouter>
        <MetricStrip items={items} />
      </MemoryRouter>,
    );

    expect(screen.getByText("100")).toHaveClass("text-foreground");
    expect(screen.getByText("99.9%")).toHaveClass("text-success-strong");
    expect(screen.getByText("2 台")).toHaveClass("text-warning");
    expect(screen.getByText("离线")).toHaveClass("text-destructive");
    expect(screen.getByText("99.9%")).toHaveClass("tabular-nums");
  });

  it("renders a link when `to` is provided and a plain block when `to` is omitted", () => {
    const items: MetricStripItem[] = [
      {
        key: "clickable",
        label: "设备",
        value: "6 / 8",
        to: "/devices",
        ariaLabel: "查看设备清单",
      },
      {
        key: "static",
        label: "连接数",
        value: "1,428",
      },
    ];

    render(
      <MemoryRouter>
        <MetricStrip items={items} />
      </MemoryRouter>,
    );

    const link = screen.getByRole("link", { name: "查看设备清单" });
    expect(link).toHaveAttribute("href", "/devices");
    expect(screen.getAllByRole("link")).toHaveLength(1);
    expect(screen.getByText("1,428").closest("a")).toBeNull();
  });

  it("renders an empty container without throwing when items is empty", () => {
    const { container } = render(
      <MemoryRouter>
        <MetricStrip items={[]} />
      </MemoryRouter>,
    );

    const strip = container.querySelector('[data-slot="metric-strip"]');
    expect(strip).not.toBeNull();
    expect(strip?.children).toHaveLength(0);
  });
});
