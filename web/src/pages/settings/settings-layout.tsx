import { NavLink, Outlet } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { KeyRound, ScrollText, Palette } from "lucide-react";
import { cn } from "@/lib/utils";

const SETTINGS_TABS = [
  { id: "secrets", to: "/settings/secrets", icon: KeyRound },
  { id: "audit", to: "/settings/audit", icon: ScrollText },
  { id: "appearance", to: "/settings/appearance", icon: Palette },
];

export function SettingsLayout() {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          {t("settings.title")}
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          {t("settings.description")}
        </p>
      </div>

      {/* Sub-navigation tabs */}
      <div className="overflow-x-auto pb-1">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {SETTINGS_TABS.map((tab) => {
            const Icon = tab.icon;
            return (
              <NavLink
                key={tab.id}
                to={tab.to}
                className={({ isActive }) =>
                  cn(
                    "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium whitespace-nowrap transition-all",
                    isActive
                      ? "bg-card text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{t(`settings.tabs.${tab.id}`)}</span>
              </NavLink>
            );
          })}
        </div>
      </div>

      <Outlet />
    </div>
  );
}
