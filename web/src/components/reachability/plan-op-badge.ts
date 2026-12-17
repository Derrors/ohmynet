export function planOpBadgeClass(op: string): string {
  switch (op) {
    case "create":
    case "enable":
      return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30";
    case "update":
      return "bg-primary/15 text-primary border-primary/30";
    case "delete":
    case "disable":
      return "bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}
