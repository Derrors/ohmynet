/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/countries/country-flag.tsx
 * Note: uses country-flag-icons local SVG bundle — zero third-party requests.
 */

import type { ComponentType, SVGProps } from "react";
import { Globe2, Home, Lock } from "lucide-react";
import { hasFlag } from "country-flag-icons";
import * as FlagIcons from "country-flag-icons/react/3x2";
import { cn } from "@/lib/utils";
import { normalizeCountryCode } from "@/lib/country-code";

type FlagCode = keyof typeof FlagIcons;

function toFlagCode(countryCode: string): FlagCode | null {
  if (!hasFlag(countryCode)) {
    return null;
  }
  return countryCode as FlagCode;
}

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

  const flagCode = normalized ? toFlagCode(normalized) : null;
  if (flagCode) {
    const Flag = FlagIcons[flagCode] as ComponentType<SVGProps<SVGSVGElement>>;
    return (
      <Flag
        aria-label={title ?? normalized ?? undefined}
        className={cn("inline-block h-3.5 w-5 shrink-0 rounded-[3px]", className)}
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
