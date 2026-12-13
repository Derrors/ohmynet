import { NavLink, Outlet } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Cloud,
  Info,
  KeyRound,
  Palette,
  Radar,
  ScrollText,
  Server,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";

interface SettingsTab {
  id: string;
  to: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

const SETTINGS_TABS: SettingsTab[] = [
  { id: "secrets", to: "/settings/secrets", icon: KeyRound },
  { id: "mihomo", to: "/settings/mihomo", icon: Server, adminOnly: true },
  { id: "agents", to: "/settings/agents", icon: Cloud },
  { id: "acme", to: "/settings/acme", icon: ShieldCheck, adminOnly: true },
  { id: "traffic", to: "/settings/traffic", icon: Activity, adminOnly: true },
  { id: "discovery", to: "/settings/discovery", icon: Radar, adminOnly: true },
  { id: "mcp", to: "/settings/mcp", icon: Terminal, adminOnly: true },
  { id: "audit", to: "/settings/audit", icon: ScrollText },
  { id: "appearance", to: "/settings/appearance", icon: Palette },
  { id: "about", to: "/settings/about", icon: Info },
];

export function SettingsLayout() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const visibleTabs = SETTINGS_TABS.filter((tab) => !tab.adminOnly || isAdmin);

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
          {visibleTabs.map((tab) => {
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
