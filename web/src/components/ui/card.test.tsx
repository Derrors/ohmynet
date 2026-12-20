import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "./card";

describe("Card primitive", () => {
  it("uses tightened radius and padding defaults", () => {
    const { container } = render(
      <Card>
        <CardHeader>
          <CardTitle>概览指标</CardTitle>
          <CardDescription>设备与链路摘要</CardDescription>
        </CardHeader>
        <CardContent>正文内容</CardContent>
        <CardFooter>页脚操作</CardFooter>
      </Card>,
    );

    const card = container.querySelector('[data-slot="card"]');
    const header = container.querySelector('[data-slot="card-header"]');
    const content = container.querySelector('[data-slot="card-content"]');
    const footer = container.querySelector('[data-slot="card-footer"]');

    expect(card).toHaveClass("rounded-lg", "py-4", "gap-4");
    expect(card).not.toHaveClass("rounded-xl");
    expect(card).not.toHaveClass("py-6");
    expect(card).not.toHaveClass("gap-6");

    expect(header).toHaveClass("px-4", "gap-1");
    expect(header).not.toHaveClass("px-6");
    expect(content).toHaveClass("px-4");
    expect(content).not.toHaveClass("px-6");
    expect(footer).toHaveClass("px-4");
    expect(footer).not.toHaveClass("px-6");

    expect(screen.getByText("概览指标")).toBeInTheDocument();
  });

  it("allows caller class overrides via tailwind-merge", () => {
    const { container } = render(
      <Card className="py-5 gap-3">
        <CardContent>覆盖测试</CardContent>
      </Card>,
    );

    const card = container.querySelector('[data-slot="card"]');
    expect(card).toHaveClass("py-5", "gap-3");
    expect(card).not.toHaveClass("py-4");
  });
});
