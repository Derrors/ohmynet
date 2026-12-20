import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Button } from "@/components/ui/button";
import { EmptyState } from "./empty-state";

describe("EmptyState", () => {
  it("renders title, description, icon, and optional action", () => {
    const { container } = render(
      <EmptyState
        icon={<svg data-testid="empty-icon" />}
        title="暂无设备"
        description="开启设备发现或手动添加局域网设备。"
        action={<Button size="sm">重试</Button>}
      />,
    );

    expect(container.querySelector('[data-slot="empty-state"]')).not.toBeNull();
    expect(screen.getByTestId("empty-icon")).toBeInTheDocument();
    expect(screen.getByText("暂无设备")).toBeInTheDocument();
    expect(
      screen.getByText("开启设备发现或手动添加局域网设备。"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "重试" })).toBeInTheDocument();
  });

  it("omits description element when description is not provided", () => {
    const { container } = render(<EmptyState title="空列表" />);
    expect(screen.getByText("空列表")).toBeInTheDocument();
    expect(container.querySelector("p")).toBeNull();
  });
});
