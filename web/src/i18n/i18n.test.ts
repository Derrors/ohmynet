import { describe, expect, it } from "vitest";
import zh from "./locales/zh.json";
import en from "./locales/en.json";

function flattenKeys(
  obj: Record<string, unknown>,
  prefix = "",
): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, val] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (val && typeof val === "object" && !Array.isArray(val)) {
      for (const [k, v] of flattenKeys(
        val as Record<string, unknown>,
        fullKey,
      )) {
        out.set(k, v);
      }
    } else {
      out.set(fullKey, String(val));
    }
  }
  return out;
}

function extractPlaceholders(value: string): string[] {
  return [...value.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();
}

describe("i18n locale parity (zh.json vs en.json)", () => {
  it("contains identical translation keys and interpolation variables across zh and en", () => {
    const zhMap = flattenKeys(zh as unknown as Record<string, unknown>);
    const enMap = flattenKeys(en as unknown as Record<string, unknown>);

    const missingInEn = [...zhMap.keys()].filter((k) => !enMap.has(k));
    const missingInZh = [...enMap.keys()].filter((k) => !zhMap.has(k));

    expect(missingInEn).toEqual([]);
    expect(missingInZh).toEqual([]);
    expect(zhMap.size).toBeGreaterThan(700);

    for (const [key, zhVal] of zhMap.entries()) {
      const enVal = enMap.get(key) ?? "";
      expect(zhVal.trim().length, `empty zh value at ${key}`).toBeGreaterThan(0);
      expect(enVal.trim().length, `empty en value at ${key}`).toBeGreaterThan(0);
      expect(
        extractPlaceholders(enVal),
        `interpolation mismatch at ${key}`,
      ).toEqual(extractPlaceholders(zhVal));
    }
  });
});
