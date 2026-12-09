import { useTranslation } from "react-i18next";
import { Sun, Moon, Monitor, Globe, Check } from "lucide-react";
import { useTheme, type Theme } from "@/components/providers/theme-provider";
import { setAppLanguage, type SupportedLanguage } from "@/i18n";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { cn } from "@/lib/utils";

const THEME_OPTIONS: { id: Theme; icon: typeof Sun; accent: string }[] = [
  { id: "light", icon: Sun, accent: "text-amber-500" },
  { id: "dark", icon: Moon, accent: "text-indigo-500" },
  { id: "system", icon: Monitor, accent: "text-slate-500" },
];

const LANG_OPTIONS: { id: SupportedLanguage; nativeLabel: string }[] = [
  { id: "zh", nativeLabel: "简体中文" },
  { id: "en", nativeLabel: "English" },
];

export function AppearancePage() {
  const { t, i18n } = useTranslation();
  const { theme, setTheme } = useTheme();
  const currentLang = (
    i18n.language?.startsWith("en") ? "en" : "zh"
  ) as SupportedLanguage;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <Card>
        <CardHeader>
          <CardTitle>{t("settings.appearance.themeTitle")}</CardTitle>
          <CardDescription>
            {t("settings.appearance.themeDesc")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {THEME_OPTIONS.map((opt) => {
              const Icon = opt.icon;
              const active = theme === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setTheme(opt.id)}
                  className={cn(
                    "flex flex-col items-start gap-3 rounded-xl border p-4 text-left transition-all cursor-pointer",
                    active
                      ? "border-primary bg-primary/8 ring-1 ring-primary/30"
                      : "border-border hover:bg-secondary/50",
                  )}
                >
                  <div className="flex w-full items-center justify-between">
                    <Icon className={cn("w-5 h-5", opt.accent)} />
                    {active && <Check className="w-4 h-4 text-primary" />}
                  </div>
                  <span className="text-sm font-medium">
                    {t(`theme.${opt.id}`)}
                  </span>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Globe className="w-5 h-5 text-primary" />
            {t("settings.appearance.languageTitle")}
          </CardTitle>
          <CardDescription>
            {t("settings.appearance.languageDesc")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {LANG_OPTIONS.map((opt) => {
              const active = currentLang === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setAppLanguage(opt.id)}
                  className={cn(
                    "flex items-center justify-between rounded-xl border p-4 text-left transition-all cursor-pointer",
                    active
                      ? "border-primary bg-primary/8 ring-1 ring-primary/30"
                      : "border-border hover:bg-secondary/50",
                  )}
                >
                  <div>
                    <div className="text-sm font-medium">{opt.nativeLabel}</div>
                    <div className="text-xs text-muted-foreground mt-0.5 uppercase">
                      {opt.id}
                    </div>
                  </div>
                  {active && <Check className="w-4 h-4 text-primary" />}
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
