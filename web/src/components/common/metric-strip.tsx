import * as React from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight } from "lucide-react";
import { cn } from "@/lib/utils";

export interface MetricStripItem {
  key: string;
  label: React.ReactNode;
  value: React.ReactNode;
  sub?: React.ReactNode;
  tone?: "default" | "success" | "warning" | "danger";
  to?: string;
  ariaLabel?: string;
}

const TONE_CLASS: Record<NonNullable<MetricStripItem["tone"]>, string> = {
  default: "text-foreground",
  success: "text-success-strong",
  warning: "text-warning",
  danger: "text-destructive",
};

export function MetricStrip({
  items,
  className,
}: {
  items: MetricStripItem[];
  className?: string;
}) {
  return (
    <div
      data-slot="metric-strip"
      className={cn(
        "grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-px rounded-lg border border-border overflow-hidden",
        items.length > 0 ? "bg-border" : "bg-card",
        className,
      )}
    >
      {items.map((item, idx) => {
        const tone = item.tone ?? "default";
        const spanClass =
          items.length === 5 && idx === 4
            ? "col-span-2 sm:col-span-2 xl:col-span-1"
            : undefined;
        const content = (
          <>
            {item.to && (
              <ArrowUpRight
                className="absolute right-3 top-3 size-3 text-faint transition-colors group-hover:text-muted-foreground"
                aria-hidden="true"
              />
            )}
            <div
              className={cn(
                "text-[12px] leading-4 font-medium text-muted-foreground truncate",
                item.to && "pr-4",
              )}
            >
              {item.label}
            </div>
            <div
              className={cn(
                "mt-1 text-[22px] leading-7 font-bold tracking-tight tabular-nums truncate",
                TONE_CLASS[tone],
              )}
            >
              {item.value}
            </div>
            {item.sub !== undefined && item.sub !== null && (
              <div className="mt-0.5 text-[11px] leading-4 text-muted-foreground tabular-nums truncate">
                {item.sub}
              </div>
            )}
          </>
        );

        if (item.to) {
          return (
            <Link
              key={item.key}
              to={item.to}
              aria-label={item.ariaLabel}
              className={cn(
                "group relative block min-w-0 bg-card px-4 py-3.5 transition-colors hover:bg-muted/60 dark:hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
                spanClass,
              )}
            >
              {content}
            </Link>
          );
        }

        return (
          <div
            key={item.key}
            aria-label={item.ariaLabel}
            className={cn("relative min-w-0 bg-card px-4 py-3.5", spanClass)}
          >
            {content}
          </div>
        );
      })}
    </div>
  );
}
