import i18n, { type BackendModule } from "i18next";
import { initReactI18next } from "react-i18next";

export const LANGUAGE_STORAGE_KEY = "ohmynet-lang";
export type SupportedLanguage = "zh" | "en";

function detectInitialLanguage(): SupportedLanguage {
  if (typeof window !== "undefined") {
    try {
      const stored = window.localStorage.getItem(LANGUAGE_STORAGE_KEY);
      if (stored === "zh" || stored === "en") {
        return stored;
      }
    } catch {
      // ignore
    }
    const nav = window.navigator?.language?.toLowerCase() ?? "";
    if (nav.startsWith("en")) {
      return "en";
    }
  }
  return "zh";
}

// 中文与英文词典均按需动态导入，避免将 ~46 KB gzip 的词典静态打入首屏 entry chunk。
const lazyLocaleBackend: BackendModule = {
  type: "backend",
  init() {
    // no-op
  },
  read(language, _namespace, callback) {
    const loader =
      language === "en"
        ? () => import("./locales/en.json")
        : () => import("./locales/zh.json");
    loader()
      .then((mod) => callback(null, mod.default))
      .catch((err: unknown) =>
        callback(err instanceof Error ? err : new Error(String(err)), null),
      );
  },
};

export const i18nReady: Promise<void> = i18n
  .use(lazyLocaleBackend)
  .use(initReactI18next)
  .init({
    partialBundledLanguages: true,
    lng: detectInitialLanguage(),
    fallbackLng: "zh",
    interpolation: {
      escapeValue: false,
    },
  })
  .then(() => undefined);

export function setAppLanguage(lang: SupportedLanguage) {
  void i18n.changeLanguage(lang);
  if (typeof document !== "undefined") {
    document.documentElement.lang = lang;
  }
  try {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, lang);
  } catch {
    // ignore
  }
}

export default i18n;
