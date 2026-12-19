import type { TFunction } from "i18next";
import { APIError } from "@/lib/http-client";
import { formatApiError } from "@/lib/format-api-error";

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
  t: TFunction,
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
  return formatApiError(t, err, { domain: "ddns" });
}
