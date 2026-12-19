import { describe, expect, it } from "vitest";
import {
  COLORS,
  getContinentColor,
  getIPGradient,
  getPageNumbers,
  normalizeProxyName,
  simplifyProxyName,
} from "./stats-utils";
import { formatBytes, formatBytesPerSecond, formatTimestamp } from "./utils";
import { formatAgentBytes } from "@/pages/settings/agents-helpers";
import {
  extractCountryCodeFromText,
  normalizeCountryCode,
  stripLeadingFlagEmoji,
} from "./country-code";

describe("stats-utils", () => {
  it("exposes stable palette arrays", () => {
    expect(COLORS.length).toBeGreaterThanOrEqual(10);
  });

  it("returns deterministic gradient mappings for IPs", () => {
    expect(getIPGradient("2001:db8::1")).toBe(getIPGradient("2001:db8::1"));
    expect(getIPGradient("192.0.2.10")).toMatch(/^from-/);
  });

  it("computes pagination numbers with ellipsis for small and large ranges", () => {
    expect(getPageNumbers(1, 3)).toEqual([1, 2, 3]);
    expect(getPageNumbers(5, 5)).toEqual([1, 2, 3, 4, 5]);
    expect(getPageNumbers(1, 10)).toEqual([1, 2, 3, 4, "...", 10]);
    expect(getPageNumbers(3, 10)).toEqual([1, 2, 3, 4, "...", 10]);
    expect(getPageNumbers(5, 10)).toEqual([1, "...", 4, 5, 6, "...", 10]);
    expect(getPageNumbers(8, 10)).toEqual([1, "...", 7, 8, 9, 10]);
    expect(getPageNumbers(10, 10)).toEqual([1, "...", 7, 8, 9, 10]);
  });
});

describe("country-code helpers", () => {
  it("normalizes ISO codes, aliases, special tags, and localized names", () => {
    expect(normalizeCountryCode("us")).toBe("US");
    expect(normalizeCountryCode("UK")).toBe("GB");
    expect(normalizeCountryCode("direct")).toBe("DIRECT");
    expect(normalizeCountryCode("LOCAL")).toBe("LOCAL");
    expect(normalizeCountryCode("中国")).toBe("CN");
    expect(normalizeCountryCode("Japan")).toBe("JP");
    expect(normalizeCountryCode("")).toBeNull();
  });

  it("extracts and strips regional flag emojis from proxy names", () => {
    expect(extractCountryCodeFromText("🇯🇵 Tokyo 01")).toBe("JP");
    expect(stripLeadingFlagEmoji("🇯🇵 Tokyo 01")).toBe("Tokyo 01");
    expect(extractCountryCodeFromText("DIRECT")).toBe("DIRECT");
  });
});

describe("shared formatting and proxy-name helpers", () => {
  it("preserves sub-KB precision by default while supporting explicit integer-byte quota/agent formatting", () => {
    // 通用与速率路径：保留非零低速及亚 KB 小数精度
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(0.5)).toBe("0.5 B");
    expect(formatBytes(22.5)).toBe("22.5 B");
    expect(formatBytes(-0.25)).toBe("-0.25 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(-2048)).toBe("-2 KB");
    expect(formatBytesPerSecond(0.25)).toBe("0.25 B/s");
    expect(formatBytesPerSecond(1.75)).toBe("1.75 B/s");

    // 订阅配额路径：字节级取整、固定小数位、负数与空值归零
    const quotaOptions = {
      padDecimals: true,
      integerBytes: true,
      clampNegativeToZero: true,
    } as const;
    expect(formatBytes(0, 2, quotaOptions)).toBe("0 B");
    expect(formatBytes(Number.NaN, 2, quotaOptions)).toBe("0 B");
    expect(formatBytes(undefined as unknown as number, 2, quotaOptions)).toBe(
      "0 B",
    );
    expect(formatBytes(22.5, 2, quotaOptions)).toBe("23 B");
    expect(formatBytes(1536, 2, quotaOptions)).toBe("1.50 KB");
    expect(formatBytes(-512, 2, quotaOptions)).toBe("0 B");

    // Agent 流量统计路径：字节级取整、1 位固定小数、>=100 去小数、负数归零
    expect(formatAgentBytes(0.25)).toBe("0 B");
    expect(formatAgentBytes(22.5)).toBe("23 B");
    expect(formatAgentBytes(512)).toBe("512 B");
    expect(formatAgentBytes(1024)).toBe("1.0 KB");
    expect(formatAgentBytes(105 * 1024)).toBe("105 KB");
    expect(formatAgentBytes(-10)).toBe("0 B");
  });

  it("supports custom emptyFallback and unknownValues in formatTimestamp", () => {
    expect(formatTimestamp("")).toBe("-");
    expect(
      formatTimestamp("unknown", "zh-CN", {
        emptyFallback: "—",
        unknownValues: ["unknown"],
      }),
    ).toBe("—");
    expect(
      formatTimestamp(undefined, "zh-CN", { emptyFallback: "—" }),
    ).toBe("—");
    expect(formatTimestamp("invalid-date")).toBe("invalid-date");
  });

  it("maps continent colors and simplifies proxy names with explicit semantics", () => {
    expect(getContinentColor("AS")).toBe("#F59E0B");
    expect(getContinentColor("UNLISTED")).toBe("#9CA3AF");
    expect(normalizeProxyName("  [\"ProxyA\"]  ")).toBe("ProxyA");
    expect(simplifyProxyName("🇭🇰 HK-01 > Auto")).toBe("🇭🇰 HK-01");
    expect(
      simplifyProxyName("[\"🇭🇰 HK-01\"]", {
        unwrapBrackets: true,
        stripLeadingFlag: true,
        emptyFallback: "DIRECT",
      }),
    ).toBe("HK-01");
    expect(
      simplifyProxyName("[\"   \"]", {
        unwrapBrackets: true,
        emptyFallback: "DIRECT",
      }),
    ).toBe("DIRECT");
  });
});
