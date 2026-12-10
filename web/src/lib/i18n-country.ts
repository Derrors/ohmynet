/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/lib/i18n-country.ts
 * Adapted: uses react-i18next instead of next-intl; zh/en only.
 */

import { useMemo } from "react";
import { useTranslation } from "react-i18next";

const SPECIAL_NAMES: Record<string, Record<string, string>> = {
  LOCAL: { en: "Local", zh: "本地" },
  DIRECT: { en: "Direct", zh: "直连" },
  UNKNOWN: { en: "Unknown", zh: "未知" },
  PRIVATE: { en: "Private", zh: "私有" },
  RESERVED: { en: "Reserved", zh: "保留" },
};

const REGION_OVERRIDES: Record<string, Record<string, string>> = {
  HK: { zh: "中国香港" },
  TW: { zh: "中国台湾" },
  MO: { zh: "中国澳门" },
};

const localeMap: Record<string, string> = {
  zh: "zh-Hans",
  en: "en",
};

function createDisplayNames(locale: string): Intl.DisplayNames | null {
  try {
    return new Intl.DisplayNames([localeMap[locale] || locale], {
      type: "region",
    });
  } catch {
    return null;
  }
}

const displayNamesCache = new Map<string, Intl.DisplayNames | null>();

function getDisplayNames(locale: string): Intl.DisplayNames | null {
  if (!displayNamesCache.has(locale)) {
    displayNamesCache.set(locale, createDisplayNames(locale));
  }
  return displayNamesCache.get(locale)!;
}

export function getLocalizedCountryName(code: string, locale: string): string {
  if (!code) return "";

  const lang = locale.startsWith("en") ? "en" : "zh";
  const upper = code.toUpperCase();

  const special = SPECIAL_NAMES[upper];
  if (special) {
    return special[lang] || special.en || code;
  }

  const override = REGION_OVERRIDES[upper];
  if (override?.[lang]) {
    return override[lang];
  }

  const displayNames = getDisplayNames(lang);
  if (displayNames) {
    try {
      const name = displayNames.of(upper);
      if (name) return name;
    } catch {
      // ignore invalid ISO codes
    }
  }

  return code;
}

export function useCountryName() {
  const { i18n } = useTranslation();
  const locale = i18n.language || "zh";

  return useMemo(() => {
    return (code: string) => getLocalizedCountryName(code, locale);
  }, [locale]);
}
