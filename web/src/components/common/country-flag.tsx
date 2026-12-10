/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/countries/country-flag.tsx
 * Note: renders same-origin /flags/<CODE>.svg bundled locally from country-flag-icons/3x2
 * at build time — zero third-party requests and zero SVG JS bundle overhead.
 */

import { Globe2, Home, Lock } from "lucide-react";
import { hasFlag } from "country-flag-icons";
import { cn } from "@/lib/utils";
import { normalizeCountryCode } from "@/lib/country-code";

interface CountryFlagProps {
  country?: string | null;
  className?: string;
  title?: string;
}

export function CountryFlag({ country, className, title }: CountryFlagProps) {
  const normalized = normalizeCountryCode(country);

  if (normalized === "LOCAL" || normalized === "DIRECT") {
    return (
      <Home
        className={cn("h-3.5 w-3.5 shrink-0 text-muted-foreground", className)}
        aria-hidden="true"
      />
    );
  }

  if (normalized === "PRIVATE" || normalized === "RESERVED") {
    return (
      <Lock
        className={cn("h-3.5 w-3.5 shrink-0 text-muted-foreground", className)}
        aria-hidden="true"
      />
    );
  }

  if (normalized && hasFlag(normalized)) {
    return (
      <img
        src={`/flags/${normalized}.svg`}
        alt={title ?? normalized}
        title={title ?? normalized}
        loading="lazy"
        decoding="async"
        className={cn(
          "inline-block h-3.5 w-5 shrink-0 rounded-[3px] object-cover select-none",
          className,
        )}
      />
    );
  }

  return (
    <Globe2
      className={cn("h-3.5 w-3.5 shrink-0 text-muted-foreground", className)}
      aria-hidden="true"
    />
  );
}
