import { describe, expect, it } from "vitest";
import {
  COLORS,
  getDomainColor,
  getIPColor,
  getIPGradient,
  getPageNumbers,
  ICON_COLORS,
} from "./stats-utils";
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
