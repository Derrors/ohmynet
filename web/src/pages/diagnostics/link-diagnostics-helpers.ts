import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import type {
  LinkDiagnosis,
  LinkPathStatus,
  LinkTargetKind,
  LinkTargetRegion,
} from "@/lib/api/netdiag-api";

export type TimeRangeKey = "1h" | "24h" | "7d" | "30d";

export const TIME_RANGES: { key: TimeRangeKey; hours: number }[] = [
  { key: "1h", hours: 1 },
  { key: "24h", hours: 24 },
  { key: "7d", hours: 24 * 7 },
  { key: "30d", hours: 24 * 30 },
];

export interface TargetFormState {
  id?: string;
  name: string;
  kind: LinkTargetKind;
  address: string;
  query_name: string;
  direct: boolean;
  proxy: boolean;
  region: LinkTargetRegion;
  frp_server: string;
  allow_ssh_port: boolean;
  enabled: boolean;
  interval_sec: string;
}

export const EMPTY_FORM: TargetFormState = {
  name: "",
  kind: "https",
  address: "",
  query_name: "example.com",
  direct: true,
  proxy: false,
  region: "intl",
  frp_server: "",
  allow_ssh_port: false,
  enabled: true,
  interval_sec: "300",
};

export function pathDotClass(state: LinkPathStatus["state"]): string {
  switch (state) {
    case "ok":
      return "bg-emerald-500";
    case "degraded":
    case "proxy_error":
      return "bg-amber-500";
    case "down":
      return "bg-rose-500";
    default:
      return "bg-muted-foreground/50";
  }
}

export function diagnosisTone(diag: LinkDiagnosis): {
  border: string;
  bg: string;
  icon: typeof CheckCircle2;
  iconClass: string;
} {
  if (diag.code === "healthy" || diag.code === "intl_direct_restricted") {
    return {
      border: "border-emerald-500/35",
      bg: "bg-emerald-500/5",
      icon: CheckCircle2,
      iconClass: "text-emerald-600 dark:text-emerald-400",
    };
  }
  if (diag.code === "no_data") {
    return {
      border: "border-border",
      bg: "bg-muted/30",
      icon: Info,
      iconClass: "text-muted-foreground",
    };
  }
  if (diag.code === "local_egress_down" || diag.code === "vps_failure") {
    return {
      border: "border-rose-500/40",
      bg: "bg-rose-500/5",
      icon: XCircle,
      iconClass: "text-rose-600 dark:text-rose-400",
    };
  }
  return {
    border: "border-amber-500/40",
    bg: "bg-amber-500/5",
    icon: AlertTriangle,
    iconClass: "text-amber-600 dark:text-amber-400",
  };
}

export function frpBadgeClass(state: string): string {
  switch (state) {
    case "running":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "error":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    case "starting":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

export function formatShortTime(iso: string, range: TimeRangeKey): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (range === "1h" || range === "24h") {
    return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:00`;
}

export function isPort22Address(kind: LinkTargetKind, address: string): boolean {
  const trimmed = address.trim();
  if (kind === "tcp") {
    return /:22$/.test(trimmed);
  }
  if (kind === "https") {
    try {
      return new URL(trimmed).port === "22";
    } catch {
      return false;
    }
  }
  return false;
}
