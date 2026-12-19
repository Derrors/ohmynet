import type { FRPSAllowPort } from "@/lib/api/agent-api";
import { formatBytes } from "@/lib/utils";

export const LOG_LEVELS = ["trace", "debug", "info", "warn", "error"] as const;

export function formatAgentBytes(bytes: number): string {
  return formatBytes(bytes, 1, {
    padDecimals: true,
    integerBytes: true,
    clampNegativeToZero: true,
    dropDecimalsAt: 100,
  });
}

export function formatAllowPorts(ports?: FRPSAllowPort[]): string {
  if (!ports || ports.length === 0) return "";
  return ports
    .map((p) => {
      if (p.single && p.single > 0) return String(p.single);
      if (p.start && p.end) return `${p.start}-${p.end}`;
      return "";
    })
    .filter(Boolean)
    .join(", ");
}

export function parseAllowPorts(raw: string): FRPSAllowPort[] | null {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const out: FRPSAllowPort[] = [];
  for (const part of trimmed.split(/[,\n]/)) {
    const tok = part.trim();
    if (!tok) continue;
    if (tok.includes("-")) {
      const [sStr, eStr] = tok.split("-").map((x) => x.trim());
      const start = Number(sStr);
      const end = Number(eStr);
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 1 ||
        end > 65535 ||
        start > end
      ) {
        return null;
      }
      out.push({ start, end });
    } else {
      const single = Number(tok);
      if (!Number.isInteger(single) || single < 1 || single > 65535) {
        return null;
      }
      out.push({ single });
    }
  }
  return out;
}

export function shortenSPKI(spki: string): string {
  if (!spki) return "-";
  if (spki.length <= 26) return spki;
  return `${spki.slice(0, 18)}…${spki.slice(-8)}`;
}

export function formatDiffValue(val: unknown): string {
  if (val === undefined || val === null) return "-";
  if (typeof val === "string") return val === "" ? "-" : val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  if (Array.isArray(val)) {
    if (val.length === 0) return "-";
    const formattedPorts = formatAllowPorts(val as FRPSAllowPort[]);
    if (formattedPorts) return formattedPorts;
    return JSON.stringify(val);
  }
  return JSON.stringify(val);
}
