export function natBadgeClass(natType: string): string {
  switch (natType) {
    case "public":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "double_nat":
    case "cgnat":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

export function severityBadgeClass(sev: string): string {
  switch (sev) {
    case "action":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    case "warn":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    default:
      return "bg-primary/15 text-primary border-primary/30";
  }
}
