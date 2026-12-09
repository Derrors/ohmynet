import {
  LayoutDashboard,
  Activity,
  Globe,
  Route,
  Smartphone,
  HeartPulse,
  Settings,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  id: string;
  to: string;
  icon: LucideIcon;
  end?: boolean;
}

export type HealthStatus = "healthy" | "unhealthy" | "unknown";

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", to: "/", icon: LayoutDashboard, end: true },
  { id: "traffic", to: "/traffic", icon: Activity },
  { id: "reachability", to: "/reachability", icon: Globe },
  { id: "proxy", to: "/proxy", icon: Route },
  { id: "devices", to: "/devices", icon: Smartphone },
  { id: "diagnostics", to: "/diagnostics", icon: HeartPulse },
  { id: "settings", to: "/settings", icon: Settings },
];
