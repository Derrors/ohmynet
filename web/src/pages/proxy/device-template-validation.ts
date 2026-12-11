export const DEFAULT_FORBIDDEN_TEMPLATE_KEYS = [
  "proxies",
  "proxy-providers",
  "proxy-groups",
  "rule-providers",
  "rules",
  "external-controller",
  "external-controller-tls",
  "external-controller-unix",
  "external-controller-pipe",
  "external-ui",
  "external-ui-name",
  "external-ui-url",
  "secret",
  "interface-name",
  "routing-mark",
];

function normalizeMihomoKey(key: string): string {
  return key.trim().toLowerCase().replace(/_/g, "-");
}

function isForbiddenTemplateKey(
  rawKey: string,
  forbiddenSet: Set<string>,
): boolean {
  const nk = normalizeMihomoKey(rawKey);
  if (!nk) return false;
  if (forbiddenSet.has(nk)) return true;
  if (nk.startsWith("external-controller-") || nk.startsWith("external-ui-")) {
    return true;
  }
  return false;
}

export interface TemplateValidationIssue {
  kind: "forbidden_key" | "merge_key" | "anchor_or_alias" | "tagged_key";
  detail: string;
}

/**
 * 模板编辑器的前端即时校验（与后端 §3.2 & M8 规则保持一致，后端仍做最终强校验）。
 */
export function validateDeviceTemplateClient(
  template: string,
  forbiddenKeys: string[] = DEFAULT_FORBIDDEN_TEMPLATE_KEYS,
): TemplateValidationIssue[] {
  const trimmed = template.trim();
  if (!trimmed) return [];

  const forbiddenSet = new Set(
    (forbiddenKeys.length > 0
      ? forbiddenKeys
      : DEFAULT_FORBIDDEN_TEMPLATE_KEYS
    ).map(normalizeMihomoKey),
  );
  const issues: TemplateValidationIssue[] = [];
  const lines = template.split(/\r?\n/);

  for (const rawLine of lines) {
    const lineNoComment = rawLine.replace(/\s+#.*$/, "");
    const stripped = lineNoComment.trim();
    if (!stripped || stripped.startsWith("#")) continue;

    // 任意层级的 << 合并键或 !!merge 标签
    if (/^\s*<<\s*:/.test(lineNoComment) || /!!merge\b/i.test(lineNoComment)) {
      issues.push({ kind: "merge_key", detail: stripped });
      continue;
    }

    // YAML 锚点 / 别名（&anchor / *alias）
    if (/(?:^|[\s:,[{])([&*][A-Za-z0-9_-]+)/.test(lineNoComment)) {
      issues.push({ kind: "anchor_or_alias", detail: stripped });
    }

    // 顶层键（无前导空格）
    if (!/^\s/.test(rawLine) && rawLine.includes(":")) {
      const colonIdx = rawLine.indexOf(":");
      const rawKeyPart = rawLine.slice(0, colonIdx).trim();
      if (rawKeyPart.startsWith("!!") && !/^!!str\b/i.test(rawKeyPart)) {
        issues.push({ kind: "tagged_key", detail: rawKeyPart });
        continue;
      }
      const keyClean = rawKeyPart
        .replace(/^!!str\s+/i, "")
        .replace(/^["']|["']$/g, "");
      if (isForbiddenTemplateKey(keyClean, forbiddenSet)) {
        issues.push({ kind: "forbidden_key", detail: keyClean });
      }
    }
  }

  return issues;
}
