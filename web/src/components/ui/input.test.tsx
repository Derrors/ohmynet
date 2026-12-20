import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Input } from "./input";

describe("Input primitive", () => {
  it("uses tightened 34px height and 13px typography", () => {
    render(<Input aria-label="主机名" placeholder="router.example.com" />);
    const input = screen.getByRole("textbox", { name: "主机名" });
    expect(input).toHaveAttribute("data-slot", "input");
    expect(input).toHaveClass("h-[34px]", "text-[13px]");
    expect(input).not.toHaveClass("h-9");
    expect(input).not.toHaveClass("text-base");
    expect(input).not.toHaveClass("md:text-sm");
  });

  it("forwards aria-invalid attribute", () => {
    render(<Input aria-label="地址" aria-invalid />);
    const input = screen.getByRole("textbox", { name: "地址" });
    expect(input).toHaveAttribute("aria-invalid", "true");
  });
});
