import { NavLink, Outlet } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/components/layout/page-header";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { SETTINGS_NAV_GROUPS } from "./settings-nav";

export function SettingsLayout() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const visibleGroups = SETTINGS_NAV_GROUPS.map((group) => ({
    ...group,
    entries: group.entries.filter((entry) => !entry.adminOnly || isAdmin),
  })).filter((group) => group.entries.length > 0);

  const visibleTabs = visibleGroups.flatMap((group) => group.entries);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("settings.title")}
        description={t("settings.description")}
      />

      {/* 移动端与窄桌面端（<1280px）：横向滚动 pill 条，避免 1024px 与全局侧栏双栏拥挤 */}
      <div className="overflow-x-auto pb-1 xl:hidden">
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

      {/* 宽桌面端（≥1280px）：左侧 208px 分组纵向导航 + 右侧内容区 */}
      <div className="xl:grid xl:grid-cols-[208px_minmax(0,1fr)] xl:gap-6 xl:items-start">
        <nav
          aria-label={t("settings.title")}
          className="hidden xl:block sticky top-[76px] space-y-4"
        >
          {visibleGroups.map((group) => (
            <div key={group.id} className="space-y-1">
              <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                {t(`settings.groups.${group.id}`)}
              </div>
              <div className="space-y-0.5">
                {group.entries.map((entry) => {
                  const Icon = entry.icon;
                  return (
                    <NavLink
                      key={entry.id}
                      to={entry.to}
                      className={({ isActive }) =>
                        cn(
                          "flex items-center gap-2.5 rounded-md px-3 py-2 text-[13px] transition-colors",
                          isActive
                            ? "bg-brand-soft text-brand-700 dark:text-brand-400 font-semibold"
                            : "text-muted-foreground hover:bg-secondary hover:text-foreground",
                        )
                      }
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">
                        {t(`settings.tabs.${entry.id}`)}
                      </span>
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="min-w-0">
          <Outlet />
        </div>
      </div>
    </div>
  );
}
