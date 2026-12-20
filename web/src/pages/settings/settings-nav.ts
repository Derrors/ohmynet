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

interface SettingsNavEntry {
  id: string;
  to: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

interface SettingsNavGroup {
  id: string;
  labelKey: string;
  entries: SettingsNavEntry[];
}

export const SETTINGS_NAV_GROUPS: SettingsNavGroup[] = [
  {
    id: "connect",
    labelKey: "settings.groups.connect",
    entries: [
      { id: "mihomo", to: "/settings/mihomo", icon: Server, adminOnly: true },
      { id: "agents", to: "/settings/agents", icon: Cloud },
    ],
  },
  {
    id: "security",
    labelKey: "settings.groups.security",
    entries: [
      { id: "secrets", to: "/settings/secrets", icon: KeyRound },
      { id: "acme", to: "/settings/acme", icon: ShieldCheck, adminOnly: true },
    ],
  },
  {
    id: "observability",
    labelKey: "settings.groups.observability",
    entries: [
      { id: "traffic", to: "/settings/traffic", icon: Activity, adminOnly: true },
      { id: "discovery", to: "/settings/discovery", icon: Radar, adminOnly: true },
      { id: "mcp", to: "/settings/mcp", icon: Terminal, adminOnly: true },
      { id: "audit", to: "/settings/audit", icon: ScrollText },
    ],
  },
  {
    id: "system",
    labelKey: "settings.groups.system",
    entries: [
      { id: "appearance", to: "/settings/appearance", icon: Palette },
      { id: "about", to: "/settings/about", icon: Info },
    ],
  },
];
