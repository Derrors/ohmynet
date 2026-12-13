import { APIError } from "@/lib/api";

export type DDNSTab = "records" | "sources" | "providers";

interface RefRecordItem {
  id: string;
  zone: string;
  name: string;
  type: string;
}

/**
 * 格式化 DDNS 409 引用冲突错误，将关联记录类型转换为本地化名称。
 */
export function formatDDNSAPIError(
  err: unknown,
  inUseKey: string,
  t: (k: string, opts?: Record<string, unknown>) => string,
): string {
  if (err instanceof APIError && err.status === 409 && err.data) {
    const refs = err.data.referencing_records as RefRecordItem[] | undefined;
    if (Array.isArray(refs) && refs.length > 0) {
      const list = refs
        .map((r) => {
          const translatedType = t(`ddns.refTypes.${r.type}`, {
            defaultValue: r.type,
          });
          return `${r.name} (${translatedType})`;
        })
        .join(", ");
      return t(inUseKey, { records: list });
    }
  }
  return err instanceof Error ? err.message : String(err);
}

export function opBadgeClass(op: string): string {
  switch (op) {
    case "create":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "update":
      return "bg-primary/15 text-primary border-primary/30";
    case "delete":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}
