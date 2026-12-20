/*
 * Adapted from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/app/[locale]/dashboard/components/header/index.tsx
 */

import { Link, useLocation } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  ChevronRight,
  MoreVertical,
  Sun,
  Moon,
  Monitor,
  Globe,
  LogOut,
  Check,
} from "lucide-react";
import { ThemeToggle } from "@/components/common/theme-toggle";
import { LanguageSwitcher } from "@/components/common/language-switcher";
import { useTheme } from "@/components/providers/theme-provider";
import { setAppLanguage, type SupportedLanguage } from "@/i18n";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { buildBreadcrumb } from "./breadcrumb";
import type { HealthStatus } from "./nav-items";
import { cn } from "@/lib/utils";

interface HeaderProps {
  healthStatus: HealthStatus;
  version?: string;
  userEmail?: string;
  onLogout: () => void;
}

export function Header({
  healthStatus,
  version,
  userEmail,
  onLogout,
}: HeaderProps) {
  const { t, i18n } = useTranslation();
  const { theme, setTheme } = useTheme();
  const location = useLocation();
  const currentLang = (
    i18n.language?.startsWith("en") ? "en" : "zh"
  ) as SupportedLanguage;

  const crumbs = buildBreadcrumb(location.pathname);

  const statusDotClass =
    healthStatus === "healthy"
      ? "bg-emerald-500"
      : healthStatus === "unhealthy"
        ? "bg-rose-500"
        : "bg-amber-500";

  return (
    <header className="sticky top-0 z-40 border-b border-border/40 bg-background/80 backdrop-blur-md">
      <div className="flex items-center justify-between h-14 px-4 lg:px-6">
        {/* Left: Mobile Brand + Desktop Breadcrumb */}
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 lg:hidden">
            <div className="w-8 h-8 rounded-[22.66%] flex items-center justify-center overflow-hidden shrink-0 dark:ring-1 dark:ring-white/10">
              <img
                src="/favicon.svg"
                alt={t("app.name")}
                className="w-full h-full object-cover"
              />
            </div>
            <span className="font-bold text-base tracking-tight">
              {t("app.name")}
            </span>
            <span
              className={cn("inline-flex h-2 w-2 rounded-full", statusDotClass)}
              aria-hidden="true"
            />
          </div>
          <nav
            aria-label="breadcrumb"
            className="hidden lg:flex items-center gap-1.5 text-sm min-w-0"
          >
            {crumbs.map((c, i) => {
              const label = c.labelKey.startsWith("settings.tabs.")
                ? t(
                    `settings.tabs.${c.labelKey.slice("settings.tabs.".length)}`,
                  )
                : t(`nav.${c.labelKey.replace(/^nav\./, "")}`);
              return (
                <span
                  key={c.labelKey}
                  className="flex items-center gap-1.5 min-w-0"
                >
                  {i > 0 && (
                    <ChevronRight
                      aria-hidden="true"
                      className="w-3.5 h-3.5 text-muted-foreground/60 shrink-0"
                    />
                  )}
                  {c.to && i < crumbs.length - 1 ? (
                    <Link
                      to={c.to}
                      className="text-muted-foreground hover:text-foreground truncate"
                    >
                      {label}
                    </Link>
                  ) : (
                    <span className="text-foreground font-medium truncate">
                      {label}
                    </span>
                  )}
                </span>
              );
            })}
          </nav>
        </div>

        {/* Right: Desktop Controls + Mobile Overflow Menu */}
        <div className="flex items-center gap-2">
          {version && (
            <span className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-full text-xs font-mono text-muted-foreground bg-secondary/60 border border-border/50">
              {version}
            </span>
          )}

          <div className="hidden sm:flex items-center gap-1">
            <LanguageSwitcher />
            <ThemeToggle />
          </div>

          {/* Mobile compact menu (for 390px viewports) */}
          <div className="sm:hidden">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-9 w-9 rounded-full"
                  aria-label={t("nav.menu")}
                >
                  <MoreVertical className="h-4 w-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-48">
                {userEmail && (
                  <>
                    <DropdownMenuLabel className="text-xs text-muted-foreground font-normal truncate">
                      {userEmail}
                    </DropdownMenuLabel>
                    <DropdownMenuSeparator />
                  </>
                )}
                <DropdownMenuLabel>{t("theme.toggle")}</DropdownMenuLabel>
                <DropdownMenuItem onClick={() => setTheme("light")}>
                  <Sun className="h-4 w-4 text-amber-500" />
                  <span className="flex-1">{t("theme.light")}</span>
                  {theme === "light" && <Check className="h-3.5 w-3.5" />}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setTheme("dark")}>
                  <Moon className="h-4 w-4 text-indigo-500" />
                  <span className="flex-1">{t("theme.dark")}</span>
                  {theme === "dark" && <Check className="h-3.5 w-3.5" />}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setTheme("system")}>
                  <Monitor className="h-4 w-4 text-slate-500" />
                  <span className="flex-1">{t("theme.system")}</span>
                  {theme === "system" && <Check className="h-3.5 w-3.5" />}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuLabel className="flex items-center gap-1.5">
                  <Globe className="h-3.5 w-3.5" />
                  {t("language.label")}
                </DropdownMenuLabel>
                <DropdownMenuItem onClick={() => setAppLanguage("zh")}>
                  <span className="flex-1">{t("language.zh")}</span>
                  {currentLang === "zh" && <Check className="h-3.5 w-3.5" />}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setAppLanguage("en")}>
                  <span className="flex-1">{t("language.en")}</span>
                  {currentLang === "en" && <Check className="h-3.5 w-3.5" />}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  variant="destructive"
                  onClick={onLogout}
                >
                  <LogOut className="h-4 w-4" />
                  <span>{t("app.logout")}</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </div>
    </header>
  );
}
