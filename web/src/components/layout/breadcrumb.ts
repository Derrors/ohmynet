import { SETTINGS_NAV_GROUPS } from "@/pages/settings/settings-nav";
import { NAV_ITEMS } from "./nav-items";

interface BreadcrumbCrumb {
  labelKey: string;
  to?: string;
}

function normalizePathname(pathname: string): string {
  const trimmed = pathname.trim();
  if (!trimmed || trimmed === "/") return "/";
  return trimmed.replace(/\/+$/, "") || "/";
}

function matchesRoute(pathname: string, to: string, end?: boolean): boolean {
  if (end) return pathname === to;
  return pathname === to || pathname.startsWith(`${to}/`);
}

/**
 * 按当前路由路径生成面包屑（返回 i18n key，由 Header 统一翻译）。
 * - 顶层与模块子页来自 NAV_ITEMS；
 * - /settings/* 子页通过 SETTINGS_NAV_GROUPS 解析为 settings.tabs.*；
 * - 未匹配路径安全回退至顶层概览，不抛出异常。
 */
export function buildBreadcrumb(pathname: string): BreadcrumbCrumb[] {
  const normalized = normalizePathname(pathname);
  const parent = NAV_ITEMS.find((item) =>
    matchesRoute(normalized, item.to, item.end),
  );

  if (!parent) {
    return [{ labelKey: `nav.${NAV_ITEMS[0].id}` }];
  }

  if (parent.id === "settings") {
    for (const group of SETTINGS_NAV_GROUPS) {
      const entry = group.entries.find((item) =>
        matchesRoute(normalized, item.to),
      );
      if (entry) {
        return [
          { labelKey: "nav.settings", to: parent.to },
          { labelKey: `settings.tabs.${entry.id}` },
        ];
      }
    }
    return [{ labelKey: "nav.settings" }];
  }

  if (parent.children && parent.children.length > 0) {
    const child = parent.children.find((item) =>
      matchesRoute(normalized, item.to, item.end),
    );
    if (child) {
      return [
        { labelKey: `nav.${parent.id}`, to: parent.to },
        { labelKey: child.labelKey },
      ];
    }
  }

  return [{ labelKey: `nav.${parent.id}` }];
}
