import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { PageHeader } from "./page-header";

describe("PageHeader", () => {
  it("renders title as h1 along with description, icon, badge, and actions", () => {
    const { container } = render(
      <PageHeader
        title="设备清单"
        description="维护局域网设备的名称、类型、MAC 与 IP 映射。"
        icon={<svg data-testid="header-icon" />}
        badge={<Badge variant="secondary">12</Badge>}
        actions={<Button size="sm">添加设备</Button>}
      />,
    );

    const heading = screen.getByRole("heading", { level: 1, name: "设备清单" });
    expect(heading).toHaveClass("text-[20px]", "font-bold");
    expect(
      screen.getByText("维护局域网设备的名称、类型、MAC 与 IP 映射。"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("header-icon")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "添加设备" }),
    ).toBeInTheDocument();
    expect(container.querySelector('[data-slot="page-header"]')).not.toBeNull();
  });

  it("omits description paragraph when description is not provided", () => {
    const { container } = render(<PageHeader title="仅标题" />);
    expect(
      screen.getByRole("heading", { level: 1, name: "仅标题" }),
    ).toBeInTheDocument();
    expect(container.querySelector("p")).toBeNull();
  });
});
