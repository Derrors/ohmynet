import { describe, expect, it } from "vitest";
import zh from "./locales/zh.json";
import en from "./locales/en.json";
import { runI18nCheck } from "../../scripts/check-i18n.mjs";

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

describe("check-i18n static analyzer rules", () => {
  const sampleLocale = {
    overview: {
      title: "概览",
      networkSummary: {
        natType: "NAT 类型",
      },
    },
    items: {
      alpha: {
        title: "甲标题",
        body: "甲正文",
      },
      beta: {
        title: "乙标题",
        body: "乙正文",
      },
    },
  };

  function analyze(content: string, relPath = "src/sample.tsx") {
    return runI18nCheck({
      zh: sampleLocale,
      en: sampleLocale,
      files: [{ relPath, content }],
      whitelist: new Map(),
    });
  }

  it("accepts standard static keys and valid prefix/suffix template keys", () => {
    const res = analyze(`
      import { useTranslation } from "react-i18next";
      export function Ok({ id }: { id: string }) {
        const { t } = useTranslation();
        return (
          <div>
            {t("overview.title")}
            {t(\`items.\${id}.title\`)}
            {t(\`items.\${id}.body\`)}
          </div>
        );
      }
    `);
    expect(res.hasErrors).toBe(false);
    expect(res.scannedStaticCalls).toBe(1);
    expect(res.scannedTemplateCalls).toBe(2);
  });

  it("rejects Trans, renamed t, keyPrefix, getFixedT, and invalid suffixed templates", () => {
    const res = analyze(`
      import { Trans, useTranslation } from "react-i18next";
      import i18n from "i18next";
      export function Bad({ code }: { code: string }) {
        const { t: tr } = useTranslation();
        const { t } = useTranslation("translation", { keyPrefix: "overview" });
        const fixed = i18n.getFixedT(null, null, "overview");
        return (
          <div>
            <Trans i18nKey="missing.trans" />
            {tr("missing.renamed")}
            {t("networkSummary.natType")}
            {fixed("missing.fixed")}
            {t(\`missing.prefix.\${"x"}.suffix\`)}
            {t(\`items.\${code}.nonexistent\`)}
          </div>
        );
      }
    `);
    expect(res.hasErrors).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("<Trans>"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("t: tr"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("keyPrefix"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("getFixedT"))).toBe(true);
    expect(
      res.missingStaticKeys.some((m) => m.includes("missing.prefix.x.suffix")),
    ).toBe(true);
    expect(
      res.missingTemplatePrefixes.some(
        (m) => m.includes('suffix ".nonexistent"') && m.includes('prefix "items"'),
      ),
    ).toBe(true);
  });

  it("rejects aliased i18next/react-i18next bypass forms and multi-span dynamic templates", () => {
    const res = analyze(`
      import { Trans as CustomTrans, useTranslation as useTr } from "react-i18next";
      import myI18n, { getFixedT as makeFixed, t as rawT } from "i18next";
      export function Aliased({ a, b }: { a: string; b: string }) {
        const [renamed] = useTr();
        const aliasT = myI18n.t;
        const fn = makeFixed("en");
        const { t } = useTr();
        return (
          <div>
            <CustomTrans i18nKey="x" />
            {renamed("a")}
            {aliasT("b")}
            {rawT("c")}
            {fn("d")}
            {t(\`items.\${a}.\${b}.title\`)}
            {t(\`items.\${a}title\`)}
          </div>
        );
      }
    `);
    expect(res.hasErrors).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("<CustomTrans>"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("数组解构"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("myI18n.t"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("t as rawT"))).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("getFixedT"))).toBe(true);
    expect(res.unwhitelistedDynamicCalls.length).toBe(2);
  });

  it("rejects useTranslation calls with explicit namespace arguments", () => {
    const res = analyze(`
      import { useTranslation } from "react-i18next";
      export function Ns() {
        const { t } = useTranslation("other");
        return <div>{t("overview.title")}</div>;
      }
    `);
    expect(res.hasErrors).toBe(true);
    expect(res.unsupportedPatterns.some((m) => m.includes("命名空间"))).toBe(true);
  });
});
