import { afterEach, describe, expect, it, vi } from "vitest";
import { copyToClipboard } from "./clipboard";

describe("copyToClipboard", () => {
  const originalClipboard = navigator.clipboard;
  const originalExecCommand = document.execCommand;

  afterEach(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: originalClipboard,
      configurable: true,
    });
    document.execCommand = originalExecCommand;
    vi.restoreAllMocks();
  });

  it("returns false for empty text", async () => {
    expect(await copyToClipboard("")).toBe(false);
  });

  it("uses navigator.clipboard.writeText when available", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const ok = await copyToClipboard("http://198.51.100.10:8787");
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith("http://198.51.100.10:8787");
  });

  it("falls back to hidden textarea + execCommand when clipboard API is missing or rejects", async () => {
    // 场景 1：明文 HTTP 局域网中 navigator.clipboard 不存在
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });
    const execMock = vi.fn().mockReturnValue(true);
    document.execCommand = execMock;

    expect(await copyToClipboard("sample-token-abc")).toBe(true);
    expect(execMock).toHaveBeenCalledWith("copy");
    expect(document.querySelectorAll("textarea")).toHaveLength(0);

    // 场景 2：writeText 抛错后降级成功
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: vi.fn().mockRejectedValue(new Error("not allowed")),
      },
      configurable: true,
    });
    execMock.mockClear();
    expect(await copyToClipboard("fallback-text")).toBe(true);
    expect(execMock).toHaveBeenCalledWith("copy");
    expect(document.querySelectorAll("textarea")).toHaveLength(0);
  });
});
