/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/common/favicon.tsx
 * Adapted (M2b §3.2): default off shows initial-letter gradient avatar and makes
 * ZERO third-party or /api/traffic/favicon requests; when enabled by admin,
 * fetches via authenticated backend proxy -> data: URI with bounded LRU cache & dedupe.
 */

import { useState } from "react";
import { Globe } from "lucide-react";
import { cn } from "@/lib/utils";
import { cleanFaviconDomain, useDomainFavicon } from "@/lib/use-favicon";

interface FaviconProps {
  domain: string;
  size?: "sm" | "md" | "lg";
  className?: string;
}

const sizeMap = {
  sm: "w-5 h-5",
  md: "w-8 h-8",
  lg: "w-12 h-12",
};

const textSizeMap = {
  sm: "text-[10px]",
  md: "text-xs",
  lg: "text-base",
};

const iconSizeMap = {
  sm: "w-3 h-3",
  md: "w-4 h-4",
  lg: "w-6 h-6",
};

function getGradient(domain: string): string[] {
  const colors = [
    ["from-blue-500", "to-cyan-400"],
    ["from-purple-500", "to-pink-400"],
    ["from-emerald-500", "to-teal-400"],
    ["from-orange-500", "to-amber-400"],
    ["from-rose-500", "to-red-400"],
    ["from-indigo-500", "to-violet-400"],
  ];
  let hash = 0;
  for (let i = 0; i < domain.length; i++) {
    hash = domain.charCodeAt(i) + ((hash << 5) - hash);
  }
  return colors[Math.abs(hash) % colors.length];
}

export function DomainInitial({ domain, size = "md", className }: FaviconProps) {
  const cleaned = cleanFaviconDomain(domain);
  const initial = cleaned ? cleaned.charAt(0).toUpperCase() : "";
  const gradient = getGradient(cleaned || "unknown");

  return (
    <div
      className={cn(
        "rounded-lg flex items-center justify-center bg-gradient-to-br font-semibold text-white shrink-0 select-none",
        gradient,
        sizeMap[size],
        textSizeMap[size],
        className,
      )}
      aria-hidden="true"
    >
      {initial || <Globe className={cn("text-white/90", iconSizeMap[size])} />}
    </div>
  );
}

export function Favicon({ domain, size = "md", className }: FaviconProps) {
  const cleanedDomain = cleanFaviconDomain(domain);
  const { dataUrl, enabled } = useDomainFavicon(cleanedDomain);
  const [failedKey, setFailedKey] = useState<string | null>(null);
  const currentKey = `${cleanedDomain}:${dataUrl ?? ""}`;

  if (!enabled || !dataUrl || failedKey === currentKey || !cleanedDomain) {
    return (
      <DomainInitial domain={cleanedDomain} size={size} className={className} />
    );
  }

  return (
    <div
      className={cn(
        "rounded-lg overflow-hidden bg-muted/60 dark:bg-slate-800/50 flex items-center justify-center relative shrink-0",
        sizeMap[size],
        className,
      )}
    >
      <img
        key={currentKey}
        src={dataUrl}
        alt={cleanedDomain}
        className="w-full h-full object-cover p-0.5"
        onError={() => setFailedKey(currentKey)}
      />
    </div>
  );
}
