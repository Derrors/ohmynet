import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Button } from "./button";

describe("Button primitive", () => {
  it("renders default button with tightened height and primary classes", () => {
    render(<Button>保存</Button>);
    const btn = screen.getByRole("button", { name: "保存" });
    expect(btn).toHaveAttribute("data-slot", "button");
    expect(btn).toHaveClass("bg-primary", "h-[34px]", "hover:bg-primary-hover");
  });

  it("supports brand variant", () => {
    render(<Button variant="brand">启动</Button>);
    const btn = screen.getByRole("button", { name: "启动" });
    expect(btn).toHaveClass("bg-brand-500", "text-[#1C1009]");
  });

  it("aligns destructive variant with semantic foreground token", () => {
    render(<Button variant="destructive">删除</Button>);
    const btn = screen.getByRole("button", { name: "删除" });
    expect(btn).toHaveClass("bg-destructive", "text-destructive-foreground");
    expect(btn).not.toHaveClass("text-white");
    expect(btn).not.toHaveClass("dark:bg-destructive/60");
  });

  it("supports sm, lg, and icon sizes", () => {
    const { rerender } = render(<Button size="sm">小按钮</Button>);
    expect(screen.getByRole("button", { name: "小按钮" })).toHaveClass("h-7");

    rerender(<Button size="lg">大按钮</Button>);
    expect(screen.getByRole("button", { name: "大按钮" })).toHaveClass("h-10");

    rerender(
      <Button size="icon" aria-label="刷新">
        R
      </Button>,
    );
    expect(screen.getByRole("button", { name: "刷新" })).toHaveClass(
      "size-[34px]",
    );
  });

  it("forwards disabled state", () => {
    render(<Button disabled>禁用</Button>);
    expect(screen.getByRole("button", { name: "禁用" })).toBeDisabled();
  });

  it("renders child element when asChild is true", () => {
    render(
      <Button asChild>
        <a href="/x">链接</a>
      </Button>,
    );
    const link = screen.getByRole("link", { name: "链接" });
    expect(link.tagName).toBe("A");
    expect(link).toHaveAttribute("href", "/x");
    expect(link).toHaveAttribute("data-slot", "button");
  });
});
