import { NavLink, Outlet } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  Globe,
  Network,
  Server,
  Share2,
  ShieldCheck,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import { cn } from "@/lib/utils";

interface ReachabilityTab {
  id: string;
  to: string;
  icon: LucideIcon;
  end?: boolean;
}

const REACHABILITY_TABS: ReachabilityTab[] = [
  { id: "exposures", to: "/reachability/exposures", icon: Share2 },
  { id: "services", to: "/reachability/services", icon: Server },
  { id: "ddns", to: "/reachability/ddns", icon: Globe },
  { id: "certificates", to: "/reachability/certificates", icon: ShieldCheck },
  { id: "ingress", to: "/reachability/ingress", icon: Waypoints },
  { id: "frp", to: "/reachability/frp", icon: Network },
];

function ReachabilityLayout() {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <div className="overflow-x-auto pb-1 lg:hidden">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {REACHABILITY_TABS.map((tab) => {
            const Icon = tab.icon;
            return (
              <NavLink
                key={tab.id}
                to={tab.to}
                end={tab.end}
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
                <span>{t(`nav.reachabilitySub.${tab.id}`)}</span>
              </NavLink>
            );
          })}
        </div>
      </div>

      <Outlet />
    </div>
  );
}

export default ReachabilityLayout;
