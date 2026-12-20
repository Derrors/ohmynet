import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Badge } from "./badge";

describe("Badge primitive", () => {
  it("renders default badge with tightened radius and typography", () => {
    render(<Badge>默认</Badge>);
    const badge = screen.getByText("默认");
    expect(badge).toHaveAttribute("data-slot", "badge");
    expect(badge).toHaveClass("rounded-[5px]", "text-[11px]", "font-semibold");
    expect(badge).not.toHaveClass("rounded-full");
  });

  it("supports semantic soft variants (success, warning, info)", () => {
    const { rerender } = render(<Badge variant="success">在线</Badge>);
    expect(screen.getByText("在线")).toHaveClass(
      "bg-success-soft",
      "text-success-strong",
    );

    rerender(<Badge variant="warning">待确认</Badge>);
    expect(screen.getByText("待确认")).toHaveClass(
      "bg-warning-soft",
      "text-warning",
    );

    rerender(<Badge variant="info">信息</Badge>);
    expect(screen.getByText("信息")).toHaveClass("bg-info-soft", "text-info");
  });

  it("preserves destructive variant", () => {
    render(<Badge variant="destructive">错误</Badge>);
    expect(screen.getByText("错误")).toHaveClass("bg-destructive");
  });
});
