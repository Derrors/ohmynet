import i18n, { type BackendModule } from "i18next";
import { initReactI18next } from "react-i18next";
import zh from "./locales/zh.json";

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

// 英文词典按需动态导入，避免在默认中文首屏包中同时打包两份完整语言包。
const lazyLocaleBackend: BackendModule = {
  type: "backend",
  init() {
    // no-op
  },
  read(language, _namespace, callback) {
    if (language === "en") {
      import("./locales/en.json")
        .then((mod) => callback(null, mod.default))
        .catch((err: unknown) =>
          callback(err instanceof Error ? err : new Error(String(err)), null),
        );
      return;
    }
    callback(null, zh);
  },
};

void i18n
  .use(lazyLocaleBackend)
  .use(initReactI18next)
  .init({
    partialBundledLanguages: true,
    resources: {
      zh: { translation: zh },
    },
    lng: detectInitialLanguage(),
    fallbackLng: "zh",
    interpolation: {
      escapeValue: false,
    },
  });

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
