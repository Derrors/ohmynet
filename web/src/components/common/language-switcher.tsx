/*
 * Adapted from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/components/common/language-switcher.tsx
 */

import { Globe, Check } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { setAppLanguage, type SupportedLanguage } from "@/i18n";

export function LanguageSwitcher() {
  const { i18n, t } = useTranslation();
  const current = (i18n.language?.startsWith("en") ? "en" : "zh") as SupportedLanguage;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="h-9 w-9 rounded-full hover:bg-secondary"
          aria-label={t("language.label")}
        >
          <Globe className="h-4 w-4" />
          <span className="sr-only">{t("language.label")}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onClick={() => setAppLanguage("zh")}>
          <span className="flex-1">{t("language.zh")}</span>
          {current === "zh" && <Check className="h-3.5 w-3.5 text-primary" />}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => setAppLanguage("en")}>
          <span className="flex-1">{t("language.en")}</span>
          {current === "en" && <Check className="h-3.5 w-3.5 text-primary" />}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
