import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import i18n from "@/i18n";
import { ErrorBoundary } from "./error-boundary";

function Bomb({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error("boom-test-failure");
  }
  return <div data-testid="safe-child">rendered-ok</div>;
}

describe("ErrorBoundary", () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    consoleErrorSpy.mockRestore();
    vi.restoreAllMocks();
  });

  it("catches a throwing child, renders localized fallback, and recovers on retry", async () => {
    const user = userEvent.setup();
    let shouldThrow = true;

    function DynamicChild() {
      return <Bomb shouldThrow={shouldThrow} />;
    }

    const onReset = vi.fn();
    render(
      <ErrorBoundary variant="route" onReset={onReset}>
        <DynamicChild />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText("当前页面渲染异常")).toBeInTheDocument();
    expect(screen.getByText(/boom-test-failure/)).toBeInTheDocument();

    // 恢复正常后再点击重试按钮
    shouldThrow = false;
    await user.click(screen.getByRole("button", { name: "重试" }));

    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("safe-child")).toHaveTextContent("rendered-ok");
  });

  it("resets automatically when resetKey changes and copies error details", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    await i18n.changeLanguage("en");

    const { rerender } = render(
      <ErrorBoundary variant="route" resetKey="/page-a">
        <Bomb shouldThrow={true} />
      </ErrorBoundary>,
    );

    expect(screen.getByText("This page encountered an error")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Copy details" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(
        expect.stringContaining("boom-test-failure"),
      );
    });
    expect(screen.getByRole("button", { name: "Copied" })).toBeInTheDocument();

    // 切换路由（resetKey 改变）后自动复位
    rerender(
      <ErrorBoundary variant="route" resetKey="/page-b">
        <Bomb shouldThrow={false} />
      </ErrorBoundary>,
    );

    expect(screen.getByTestId("safe-child")).toHaveTextContent("rendered-ok");
  });
});
