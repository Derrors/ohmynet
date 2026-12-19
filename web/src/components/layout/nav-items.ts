import {
  Activity,
  ArrowDownToLine,
  BarChart3,
  Globe,
  HeartPulse,
  Layers,
  LayoutDashboard,
  ListFilter,
  MapPin,
  Network,
  QrCode,
  Route,
  Rss,
  Server,
  Settings,
  Share2,
  ShieldCheck,
  Smartphone,
  Terminal,
  Waypoints,
  type LucideIcon,
} from "lucide-react";

export interface NavChildItem {
  id: string;
  labelKey: string;
  to: string;
  icon: LucideIcon;
  end?: boolean;
  adminOnly?: boolean;
}

export interface NavItem {
  id: string;
  to: string;
  icon: LucideIcon;
  end?: boolean;
  children?: NavChildItem[];
}

export type HealthStatus = "healthy" | "unhealthy" | "unknown";

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", to: "/", icon: LayoutDashboard, end: true },
  {
    id: "traffic",
    to: "/traffic",
    icon: Activity,
    children: [
      {
        id: "overview",
        labelKey: "nav.trafficSub.overview",
        to: "/traffic",
        icon: BarChart3,
        end: true,
      },
      {
        id: "domains",
        labelKey: "nav.trafficSub.domains",
        to: "/traffic/domains",
        icon: Globe,
      },
      {
        id: "countries",
        labelKey: "nav.trafficSub.countries",
        to: "/traffic/countries",
        icon: MapPin,
      },
      {
        id: "proxies",
        labelKey: "nav.trafficSub.proxies",
        to: "/traffic/proxies",
        icon: Waypoints,
      },
      {
        id: "rules",
        labelKey: "nav.trafficSub.rules",
        to: "/traffic/rules",
        icon: Route,
      },
      {
        id: "devices",
        labelKey: "nav.trafficSub.devices",
        to: "/traffic/devices",
        icon: Smartphone,
      },
      {
        id: "inbound",
        labelKey: "nav.trafficSub.inbound",
        to: "/traffic/inbound",
        icon: ArrowDownToLine,
      },
    ],
  },
  {
    id: "reachability",
    to: "/reachability",
    icon: Globe,
    children: [
      {
        id: "exposures",
        labelKey: "nav.reachabilitySub.exposures",
        to: "/reachability/exposures",
        icon: Share2,
      },
      {
        id: "services",
        labelKey: "nav.reachabilitySub.services",
        to: "/reachability/services",
        icon: Server,
      },
      {
        id: "ddns",
        labelKey: "nav.reachabilitySub.ddns",
        to: "/reachability/ddns",
        icon: Globe,
      },
      {
        id: "certificates",
        labelKey: "nav.reachabilitySub.certificates",
        to: "/reachability/certificates",
        icon: ShieldCheck,
      },
      {
        id: "ingress",
        labelKey: "nav.reachabilitySub.ingress",
        to: "/reachability/ingress",
        icon: Waypoints,
      },
      {
        id: "frp",
        labelKey: "nav.reachabilitySub.frp",
        to: "/reachability/frp",
        icon: Network,
      },
    ],
  },
  {
    id: "proxy",
    to: "/proxy",
    icon: Route,
    children: [
      {
        id: "takeover",
        labelKey: "nav.proxySub.takeover",
        to: "/proxy/takeover",
        icon: ShieldCheck,
      },
      {
        id: "console",
        labelKey: "nav.proxySub.console",
        to: "/proxy/console",
        icon: Terminal,
      },
      {
        id: "subscriptions",
        labelKey: "nav.proxySub.subscriptions",
        to: "/proxy/subscriptions",
        icon: QrCode,
        adminOnly: true,
      },
      {
        id: "sources",
        labelKey: "nav.proxySub.sources",
        to: "/proxy/sources",
        icon: Rss,
      },
      {
        id: "nodes",
        labelKey: "nav.proxySub.nodes",
        to: "/proxy/nodes",
        icon: Server,
      },
      {
        id: "groups",
        labelKey: "nav.proxySub.groups",
        to: "/proxy/groups",
        icon: Layers,
      },
      {
        id: "rules",
        labelKey: "nav.proxySub.rules",
        to: "/proxy/rules",
        icon: ListFilter,
      },
    ],
  },
  {
    id: "devices",
    to: "/devices",
    icon: Smartphone,
    children: [
      {
        id: "list",
        labelKey: "nav.devicesSub.list",
        to: "/devices",
        icon: Smartphone,
        end: true,
      },
      {
        id: "topology",
        labelKey: "nav.devicesSub.topology",
        to: "/devices/topology",
        icon: Network,
      },
    ],
  },
  {
    id: "diagnostics",
    to: "/diagnostics",
    icon: HeartPulse,
    children: [
      {
        id: "environment",
        labelKey: "nav.diagnosticsSub.environment",
        to: "/diagnostics",
        icon: HeartPulse,
        end: true,
      },
      {
        id: "link",
        labelKey: "nav.diagnosticsSub.link",
        to: "/diagnostics/link",
        icon: Activity,
      },
    ],
  },
  { id: "settings", to: "/settings", icon: Settings },
];
