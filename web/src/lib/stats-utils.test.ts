import { describe, expect, it } from "vitest";
import {
  COLORS,
  getContinentColor,
  getDomainColor,
  getIPColor,
  getIPGradient,
  getPageNumbers,
  ICON_COLORS,
  normalizeProxyName,
  simplifyProxyName,
} from "./stats-utils";
import { formatBytes, formatTimestamp } from "./utils";
import { formatAgentBytes } from "@/pages/settings/agents-helpers";
import {
  extractCountryCodeFromText,
  normalizeCountryCode,
  stripLeadingFlagEmoji,
} from "./country-code";

describe("stats-utils", () => {
  it("exposes stable palette arrays", () => {
    expect(COLORS.length).toBeGreaterThanOrEqual(10);
    expect(ICON_COLORS.length).toBeGreaterThanOrEqual(8);
  });

  it("returns deterministic color and gradient mappings for domains and IPs", () => {
    expect(getDomainColor("example.com")).toEqual(getDomainColor("example.com"));
    expect(getIPColor("192.0.2.10")).toEqual(getIPColor("192.0.2.10"));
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
  it("preserves default formatBytes behavior and supports explicit padding/clamping options", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(-2048)).toBe("-2 KB");
    expect(
      formatBytes(1536, 2, { padDecimals: true, clampNegativeToZero: true }),
    ).toBe("1.50 KB");
    expect(
      formatBytes(-512, 2, { padDecimals: true, clampNegativeToZero: true }),
    ).toBe("0 B");
    expect(formatAgentBytes(1024)).toBe("1.0 KB");
    expect(formatAgentBytes(105 * 1024)).toBe("105 KB");
    expect(formatAgentBytes(512)).toBe("512 B");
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
