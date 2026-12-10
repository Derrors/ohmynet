/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/domains/domain-preview.tsx
 */

import { type MouseEvent, useCallback } from "react";
import { CopyIconButton } from "@/components/common/copy-icon-button";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { cn } from "@/lib/utils";

interface DomainPreviewProps {
  domain?: string | null;
  unknownLabel: string;
  copyLabel: string;
  copiedLabel: string;
  interactive?: boolean;
  className?: string;
  triggerClassName?: string;
}

export function DomainPreview({
  domain,
  unknownLabel,
  copyLabel,
  copiedLabel,
  interactive = true,
  className,
  triggerClassName,
}: DomainPreviewProps) {
  const domainText = domain || unknownLabel;

  const handleTriggerClick = useCallback(
    (event: MouseEvent<HTMLButtonElement>) => {
      event.stopPropagation();
    },
    [],
  );

  if (!interactive) {
    return (
      <div className={cn("min-w-0", className)}>
        <span
          className={cn(
            "block w-full min-w-0 truncate text-left text-sm font-medium text-foreground/95",
            triggerClassName,
          )}
        >
          {domainText}
        </span>
      </div>
    );
  }

  return (
    <div
      className={cn("min-w-0", className)}
      onClick={(event) => event.stopPropagation()}
    >
      <Popover>
        <PopoverTrigger asChild>
          <button
            type="button"
            className={cn(
              "w-full min-w-0 text-left font-medium truncate text-sm rounded-sm outline-none cursor-pointer underline-offset-4 decoration-dotted decoration-transparent hover:underline hover:decoration-muted-foreground/60 hover:text-foreground/95 focus-visible:ring-2 focus-visible:ring-ring/60",
              triggerClassName,
            )}
            onClick={handleTriggerClick}
          >
            {domainText}
          </button>
        </PopoverTrigger>
        <PopoverContent
          align="start"
          side="bottom"
          sideOffset={6}
          collisionPadding={12}
          className="w-[min(94vw,24rem)] rounded-lg border border-border/60 bg-popover/98 p-2 shadow-lg ring-1 ring-black/5 dark:bg-slate-950/94 dark:border-white/[0.08] dark:ring-0"
          onClick={(event) => event.stopPropagation()}
        >
          <div className="flex items-start gap-2">
            <code className="min-w-0 flex-1 max-h-24 overflow-auto rounded-md border border-border/55 bg-muted/35 px-2 py-1.5 text-[13px] leading-5 break-all dark:border-white/[0.08] dark:bg-white/[0.03] dark:text-slate-100">
              {domainText}
            </code>
            {domain ? (
              <CopyIconButton
                value={domain}
                copyLabel={copyLabel}
                copiedLabel={copiedLabel}
              />
            ) : null}
          </div>
        </PopoverContent>
      </Popover>
    </div>
  );
}
