/*
 * Adapted from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/components/layout/navigation.tsx
 * Adapted: React Router navigation, ohmynet IA (docs/design.md §6), no PWA.
 */

import { useEffect, useRef, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ChevronDown, LogOut } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { NAV_ITEMS, type HealthStatus, type NavItem } from "./nav-items";

function smoothOrAuto(): ScrollBehavior {
  if (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  ) {
    return "auto";
  }
  return "smooth";
}

interface NavigationProps {
  healthStatus: HealthStatus;
  userEmail?: string;
  isAdmin?: boolean;
  onLogout: () => void;
}

export function Navigation({
  healthStatus,
  userEmail,
  isAdmin = false,
  onLogout,
}: NavigationProps) {
  const { t } = useTranslation();
  const location = useLocation();
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(
    {},
  );
  const mobileBarRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const active = mobileBarRef.current?.querySelector<HTMLElement>(
      "[aria-current='page']",
    );
    active?.scrollIntoView?.({
      behavior: smoothOrAuto(),
      inline: "center",
      block: "nearest",
    });
  }, [location.pathname]);

  const statusClass =
    healthStatus === "healthy"
      ? "bg-emerald-500"
      : healthStatus === "unhealthy"
        ? "bg-rose-500"
        : "bg-amber-500";

  const statusPingClass =
    healthStatus === "healthy"
      ? "bg-emerald-400/70"
      : healthStatus === "unhealthy"
        ? "bg-rose-400/70"
        : "bg-amber-400/70";

  const statusText =
    healthStatus === "healthy"
      ? t("app.statusHealthy")
      : healthStatus === "unhealthy"
        ? t("app.statusUnhealthy")
        : t("app.statusUnknown");

  const isActivePath = (item: NavItem) => {
    if (item.end) {
      return location.pathname === item.to;
    }
    return (
      location.pathname === item.to ||
      location.pathname.startsWith(`${item.to}/`)
    );
  };

  return (
    <>
      {/* Desktop Navigation - Sidebar */}
      <aside className="hidden lg:flex flex-col w-64 h-screen sticky top-0 border-r border-border/40 bg-background/80 backdrop-blur-md shrink-0">
        {/* Brand Logo */}
        <div className="flex items-start gap-3 p-6 border-b border-border/40">
          <div className="w-12 h-12 rounded-[22.66%] shrink-0 flex items-center justify-center overflow-hidden shadow-sm dark:ring-1 dark:ring-white/10">
            <img
              src="/favicon.svg"
              alt={t("app.name")}
              className="w-full h-full object-cover"
            />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="font-bold text-xl leading-tight whitespace-nowrap tracking-tight">
                {t("app.name")}
              </h1>
              <TooltipProvider delayDuration={200}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span
                      className="relative inline-flex h-2.5 w-2.5 shrink-0"
                      aria-label={statusText}
                      role="status"
                    >
                      <span
                        className={cn(
                          "absolute inline-flex h-full w-full rounded-full animate-ping [animation-duration:2s]",
                          statusPingClass,
                        )}
                      />
                      <span
                        className={cn(
                          "relative inline-flex h-2.5 w-2.5 rounded-full shadow-[0_0_0_3px_rgba(255,255,255,0.06)]",
                          statusClass,
                        )}
                      />
                    </span>
                  </TooltipTrigger>
                  <TooltipContent side="bottom">
                    <p>{statusText}</p>
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            </div>
            <p className="text-xs leading-4 text-muted-foreground/75 mt-1">
              {t("app.subtitle")}
            </p>
          </div>
        </div>

        {/* Nav Items */}
        <nav
          className="flex-1 p-4 space-y-1 overflow-y-auto"
          aria-label={t("nav.mainNavigation")}
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = isActivePath(item);
            const visibleChildren = item.children?.filter(
              (child) => !child.adminOnly || isAdmin,
            );
            const hasChildren = Boolean(
              visibleChildren && visibleChildren.length > 0,
            );
            const isExpanded = hasChildren
              ? (expandedGroups[item.id] ?? active)
              : false;

            return (
              <div key={item.id} className="space-y-1">
                <div className="flex items-center gap-1">
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={cn(
                      "relative flex-1 min-w-0 flex items-center gap-3 px-4 py-3 rounded-xl text-sm transition-all",
                      active
                        ? "bg-brand-soft text-brand-700 dark:text-brand-400 font-semibold"
                        : "font-medium text-muted-foreground hover:bg-secondary hover:text-foreground",
                    )}
                  >
                    {active && (
                      <span
                        aria-hidden="true"
                        data-slot="nav-active-indicator"
                        className="pointer-events-none absolute -left-4 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-full bg-brand-500"
                      />
                    )}
                    <Icon className="w-5 h-5 shrink-0" />
                    <span className="truncate">{t(`nav.${item.id}`)}</span>
                  </NavLink>
                  {hasChildren && (
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedGroups((prev) => ({
                          ...prev,
                          [item.id]: !isExpanded,
                        }))
                      }
                      aria-label={t(`nav.${item.id}`)}
                      aria-expanded={isExpanded}
                      className={cn(
                        "p-2 rounded-lg transition-colors cursor-pointer",
                        active
                          ? "text-brand-700 dark:text-brand-400 hover:bg-brand-soft"
                          : "text-muted-foreground hover:bg-secondary hover:text-foreground",
                      )}
                    >
                      <ChevronDown
                        className={cn(
                          "w-4 h-4 transition-transform duration-200",
                          isExpanded && "rotate-180",
                        )}
                      />
                    </button>
                  )}
                </div>

                {hasChildren && isExpanded && (
                  <div className="ml-4 pl-3 border-l border-border/50 space-y-0.5 py-0.5">
                    {visibleChildren!.map((child) => {
                      const ChildIcon = child.icon;
                      return (
                        <NavLink
                          key={child.id}
                          to={child.to}
                          end={child.end}
                          className={({ isActive }) =>
                            cn(
                              "w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs transition-all",
                              isActive
                                ? "bg-secondary text-foreground font-semibold"
                                : "font-medium text-muted-foreground hover:bg-secondary/60 hover:text-foreground",
                            )
                          }
                        >
                          <ChildIcon className="w-3.5 h-3.5 shrink-0" />
                          <span className="truncate">{t(child.labelKey)}</span>
                        </NavLink>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </nav>

        {/* Bottom User & Sign Out */}
        <div className="p-4 border-t border-border/40 space-y-1">
          {userEmail && (
            <div className="px-4 py-1.5 text-xs text-muted-foreground truncate">
              {userEmail}
            </div>
          )}
          <button
            type="button"
            onClick={onLogout}
            className="w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-medium transition-all text-muted-foreground hover:bg-destructive/10 hover:text-destructive cursor-pointer"
          >
            <LogOut className="w-5 h-5 shrink-0" />
            <span>{t("app.logout")}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Bottom Navigation */}
      <nav
        className="lg:hidden fixed bottom-0 left-0 right-0 z-50 border-t border-border/40 bg-background/85 backdrop-blur-md pb-[env(safe-area-inset-bottom)]"
        aria-label={t("nav.mobileNavigation")}
      >
        <div
          ref={mobileBarRef}
          className="h-16 overflow-x-auto overscroll-x-contain scroll-smooth [scrollbar-width:none] [-ms-overflow-style:none] [&::-webkit-scrollbar]:hidden"
        >
          <div className="flex items-center h-full min-w-full px-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = isActivePath(item);
              return (
                <NavLink
                  key={item.id}
                  to={item.to}
                  end={item.end}
                  className={cn(
                    "min-w-[20%] shrink-0 flex flex-col items-center justify-center gap-1 px-2 py-2 rounded-lg transition-all",
                    active ? "text-primary font-medium" : "text-muted-foreground",
                  )}
                >
                  <Icon className="w-5 h-5" />
                  <span className="text-[10px] leading-tight whitespace-nowrap">
                    {t(`nav.${item.id}`)}
                  </span>
                </NavLink>
              );
            })}
          </div>
        </div>
      </nav>
    </>
  );
}
