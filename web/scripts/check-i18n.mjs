#!/usr/bin/env node
/**
 * 校验国际化资源与源码引用一致性：
 * 1. web/src/i18n/locales/zh.json 与 en.json 的键集合完全一致且插值变量对齐；
 * 2. 扫描 web/src 下非测试 TS/TSX 源码中的 t(...) / i18n.t(...) 调用：
 *    - 静态字符串键（及全静态插值模板）必须在语言包中存在；
 *    - 单插值模板字面量键 `prefix.${x}` 的静态前缀必须在语言包中存在；
 *    - 带后缀的单插值模板 `prefix.${x}.suffix` 必须同时校验前缀存在且其下所有子项均含对应后缀；
 *    - 无法静态解析的动态键（或多段插值模板）必须登记在下方显式白名单中并注明理由（同时检查白名单无过期条目）；
 *    - 禁止 <Trans> / i18nKey / withTranslation、重命名 t 解构或别名、getFixedT(...)、useTranslation 指定命名空间或 keyPrefix 等静态校验无法覆盖的写法。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultWebRoot = path.resolve(__dirname, "..");

/**
 * 无法在编译期静态展开为字面量或固定前缀/后缀的 t(...) 调用白名单。
 * 键格式：<相对于 web/ 的 POSIX 路径>::<第一参数表达式源码>
 */
export const DYNAMIC_KEY_WHITELIST = new Map([
  [
    "src/components/layout/navigation.tsx::child.labelKey",
    "导航子项 labelKey 来自同文件静态导航表 NAV_ITEMS",
  ],
  [
    "src/pages/diagnostics/link-diagnostics-page.tsx::diagTitleKey",
    "由诊断结果 code 映射生成的 linkDiag.diagnosis.codes.* 标题键",
  ],
  [
    "src/pages/diagnostics/link-diagnostics-page.tsx::diagDescKey",
    "由诊断结果 code 与 proxy_uncompared 映射生成的 linkDiag.diagnosis.codes.* 描述键",
  ],
  [
    "src/pages/reachability/ddns-helpers.ts::inUseKey",
    "公共错误处理辅助函数参数，由各调用方传入静态错误键",
  ],
  [
    "src/pages/reachability/ingress-page.tsx::errKey",
    "由 validateIngressRouteForm 返回的静态表单校验错误键",
  ],
]);

export function flattenLocale(obj, prefix = "", out = new Map(), prefixes = new Set()) {
  if (Array.isArray(obj)) {
    out.set(prefix, obj);
    return { out, prefixes };
  }
  if (obj && typeof obj === "object") {
    if (prefix) {
      prefixes.add(prefix);
    }
    for (const [key, value] of Object.entries(obj)) {
      const next = prefix ? `${prefix}.${key}` : key;
      flattenLocale(value, next, out, prefixes);
    }
    return { out, prefixes };
  }
  out.set(prefix, obj);
  return { out, prefixes };
}

function getAtPath(obj, dotPath) {
  let cur = obj;
  for (const seg of dotPath.split(".")) {
    if (!cur || typeof cur !== "object" || Array.isArray(cur) || !(seg in cur)) {
      return undefined;
    }
    cur = cur[seg];
  }
  return cur;
}

function hasValidTemplateSuffix(localeRoot, prefix, suffix) {
  const container = getAtPath(localeRoot, prefix);
  if (!container || typeof container !== "object" || Array.isArray(container)) {
    return false;
  }
  const entries = Object.entries(container);
  if (entries.length === 0) {
    return false;
  }
  return entries.every(([, child]) => typeof getAtPath(child, suffix) === "string");
}

function extractPlaceholders(value) {
  if (typeof value !== "string") return [];
  const matches = [...value.matchAll(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g)].map(
    (m) => m[1],
  );
  return Array.from(new Set(matches)).sort();
}

function collectSourceFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (
      /\.(ts|tsx)$/.test(entry.name) &&
      !/\.(test|spec)\.(ts|tsx)$/.test(entry.name) &&
      !entry.name.endsWith(".d.ts")
    ) {
      out.push(full);
    }
  }
  return out.sort();
}

function propertyNameText(nameNode) {
  if (!nameNode) return null;
  if (ts.isIdentifier(nameNode) || ts.isStringLiteral(nameNode) || ts.isNumericLiteral(nameNode)) {
    return nameNode.text;
  }
  return null;
}

function collectFileImports(sf) {
  const info = {
    useTranslationNames: new Set(["useTranslation"]),
    transNames: new Set(["Trans"]),
    withTranslationNames: new Set(["withTranslation"]),
    reactI18nextNamespaces: new Set(),
    getFixedTNames: new Set(["getFixedT"]),
    i18nInstances: new Set(["i18n", "i18next"]),
    renamedTImports: [],
  };

  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) {
      continue;
    }
    const spec = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (!clause) continue;

    if (spec === "react-i18next") {
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          info.reactI18nextNamespaces.add(clause.namedBindings.name.text);
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            const imported = el.propertyName ? el.propertyName.text : el.name.text;
            const local = el.name.text;
            if (imported === "useTranslation") info.useTranslationNames.add(local);
            if (imported === "Trans") info.transNames.add(local);
            if (imported === "withTranslation") info.withTranslationNames.add(local);
          }
        }
      }
      continue;
    }

    const isI18nextPkg = spec === "i18next";
    const isLocalI18n =
      spec === "@/i18n" ||
      spec.endsWith("/i18n") ||
      spec === "./i18n" ||
      spec === "../i18n";

    if (isI18nextPkg || isLocalI18n) {
      if (clause.name) {
        info.i18nInstances.add(clause.name.text);
      }
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          info.i18nInstances.add(clause.namedBindings.name.text);
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            const imported = el.propertyName ? el.propertyName.text : el.name.text;
            const local = el.name.text;
            if (imported === "getFixedT") {
              info.getFixedTNames.add(local);
            }
            if (imported === "t" && local !== "t") {
              info.renamedTImports.push(el);
            }
            if (isLocalI18n && imported === "default") {
              info.i18nInstances.add(local);
            }
          }
        }
      }
    }
  }

  return info;
}

function matchesImportedOrNamespace(expr, localNames, namespaces, memberName) {
  if (ts.isIdentifier(expr) && localNames.has(expr.text)) {
    return true;
  }
  if (
    ts.isPropertyAccessExpression(expr) &&
    expr.name.text === memberName &&
    ts.isIdentifier(expr.expression) &&
    namespaces.has(expr.expression.text)
  ) {
    return true;
  }
  return false;
}

function isTransTagName(tagName, imports) {
  if (ts.isIdentifier(tagName) && imports.transNames.has(tagName.text)) {
    return true;
  }
  if (
    ts.isPropertyAccessExpression(tagName) &&
    tagName.name.text === "Trans" &&
    ts.isIdentifier(tagName.expression) &&
    imports.reactI18nextNamespaces.has(tagName.expression.text)
  ) {
    return true;
  }
  return false;
}

function isTranslateCallee(callee, imports) {
  if (ts.isIdentifier(callee) && callee.text === "t") {
    return true;
  }
  if (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === "t" &&
    ts.isIdentifier(callee.expression) &&
    imports.i18nInstances.has(callee.expression.text)
  ) {
    return true;
  }
  return false;
}

function isGetFixedTCallee(callee, imports) {
  if (ts.isIdentifier(callee) && imports.getFixedTNames.has(callee.text)) {
    return true;
  }
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "getFixedT") {
    return true;
  }
  return false;
}

function formatLine(sf, node) {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  return pos.line + 1;
}

/**
 * 校验给定的语言包与源码文件集合，返回完整检查结果（供 CLI 与单元测试复用）。
 *
 * @param {object} opts
 * @param {Record<string, unknown>} opts.zh
 * @param {Record<string, unknown>} opts.en
 * @param {Array<{ relPath: string, content: string }>} opts.files
 * @param {Map<string, string>} [opts.whitelist]
 */
export function runI18nCheck({ zh, en, files, whitelist = DYNAMIC_KEY_WHITELIST }) {
  const { out: zhMap, prefixes: zhPrefixes } = flattenLocale(zh);
  const { out: enMap } = flattenLocale(en);

  const missingInEn = [];
  const missingInZh = [];
  const placeholderMismatches = [];

  for (const key of zhMap.keys()) {
    if (!enMap.has(key)) missingInEn.push(key);
  }
  for (const key of enMap.keys()) {
    if (!zhMap.has(key)) missingInZh.push(key);
  }
  for (const [key, zhVal] of zhMap.entries()) {
    if (!enMap.has(key)) continue;
    const enVal = enMap.get(key);
    const zhVars = extractPlaceholders(zhVal);
    const enVars = extractPlaceholders(enVal);
    if (JSON.stringify(zhVars) !== JSON.stringify(enVars)) {
      placeholderMismatches.push({ key, zhVars, enVars });
    }
  }

  const missingStaticKeys = [];
  const missingTemplatePrefixes = [];
  const unwhitelistedDynamicCalls = [];
  const unsupportedPatterns = [];
  const seenWhitelistEntries = new Set();
  let scannedStaticCalls = 0;
  let scannedTemplateCalls = 0;

  function inspectKeyExpression(sf, relPath, expr) {
    if (
      ts.isParenthesizedExpression(expr) ||
      ts.isAsExpression(expr) ||
      ts.isSatisfiesExpression(expr)
    ) {
      inspectKeyExpression(sf, relPath, expr.expression);
      return;
    }
    if (ts.isConditionalExpression(expr)) {
      inspectKeyExpression(sf, relPath, expr.whenTrue);
      inspectKeyExpression(sf, relPath, expr.whenFalse);
      return;
    }
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
      scannedStaticCalls++;
      const key = expr.text;
      if (!zhMap.has(key)) {
        missingStaticKeys.push(`${relPath}:${formatLine(sf, expr)}: "${key}"`);
      }
      return;
    }
    if (ts.isTemplateExpression(expr)) {
      const allStatic = expr.templateSpans.every(
        (span) =>
          ts.isStringLiteral(span.expression) ||
          ts.isNoSubstitutionTemplateLiteral(span.expression),
      );
      if (allStatic) {
        scannedStaticCalls++;
        let fullKey = expr.head.text;
        for (const span of expr.templateSpans) {
          fullKey += span.expression.text + span.literal.text;
        }
        if (!zhMap.has(fullKey)) {
          missingStaticKeys.push(
            `${relPath}:${formatLine(sf, expr)}: "${fullKey}" (from ${expr.getText(sf)})`,
          );
        }
        return;
      }

      if (expr.templateSpans.length === 1 && expr.head.text.endsWith(".")) {
        const prefix = expr.head.text.slice(0, -1);
        const tail = expr.templateSpans[0].literal.text;
        if (tail === "") {
          scannedTemplateCalls++;
          if (!zhPrefixes.has(prefix)) {
            missingTemplatePrefixes.push(
              `${relPath}:${formatLine(sf, expr)}: prefix "${prefix}" in ${expr.getText(sf)}`,
            );
          }
          return;
        }
        if (tail.startsWith(".") && tail.length > 1) {
          scannedTemplateCalls++;
          const suffix = tail.slice(1);
          if (!zhPrefixes.has(prefix)) {
            missingTemplatePrefixes.push(
              `${relPath}:${formatLine(sf, expr)}: prefix "${prefix}" in ${expr.getText(sf)}`,
            );
          } else if (!hasValidTemplateSuffix(zh, prefix, suffix)) {
            missingTemplatePrefixes.push(
              `${relPath}:${formatLine(sf, expr)}: suffix ".${suffix}" under prefix "${prefix}" in ${expr.getText(sf)}`,
            );
          }
          return;
        }
      }
    }

    const exprText = expr.getText(sf).trim();
    const whitelistKey = `${relPath}::${exprText}`;
    if (whitelist.has(whitelistKey)) {
      seenWhitelistEntries.add(whitelistKey);
      return;
    }
    unwhitelistedDynamicCalls.push(`${relPath}:${formatLine(sf, expr)}: ${exprText}`);
  }

  for (const { relPath, content } of files) {
    const sf = ts.createSourceFile(
      relPath,
      content,
      ts.ScriptTarget.Latest,
      true,
      relPath.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
    );
    const imports = collectFileImports(sf);

    for (const el of imports.renamedTImports) {
      unsupportedPatterns.push(
        `${relPath}:${formatLine(sf, el)}: 禁止重命名导入 t（${el.getText(sf)}），请直接使用 t(...) 或 i18n.t(...)`,
      );
    }

    function inspectUseTranslationCall(node) {
      const line = formatLine(sf, node);
      if (node.arguments.length >= 1) {
        const nsArg = node.arguments[0];
        if (!(ts.isIdentifier(nsArg) && nsArg.text === "undefined")) {
          unsupportedPatterns.push(
            `${relPath}:${line}: useTranslation 禁止指定命名空间参数（${nsArg.getText(sf)}），请使用默认单命名空间 const { t } = useTranslation()`,
          );
        }
      }
      if (node.arguments.length >= 2) {
        const opts = node.arguments[1];
        if (ts.isObjectLiteralExpression(opts)) {
          for (const prop of opts.properties) {
            if (ts.isSpreadAssignment(prop)) {
              unsupportedPatterns.push(
                `${relPath}:${line}: useTranslation 选项禁止展开对象（可能包含 keyPrefix），请改用完整键名调用 t(...)`,
              );
              break;
            }
            const propName =
              ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)
                ? propertyNameText(prop.name)
                : null;
            if (propName === "keyPrefix") {
              unsupportedPatterns.push(
                `${relPath}:${line}: useTranslation 禁止使用 keyPrefix，请改用完整键名调用 t(...)`,
              );
              break;
            }
          }
        } else if (!(ts.isIdentifier(opts) && opts.text === "undefined")) {
          unsupportedPatterns.push(
            `${relPath}:${line}: useTranslation 禁止传入动态选项（可能包含 keyPrefix），请改用完整键名调用 t(...)`,
          );
        }
      }

      if (ts.isVariableDeclaration(node.parent) && node.parent.initializer === node) {
        const binding = node.parent.name;
        if (ts.isObjectBindingPattern(binding)) {
          for (const el of binding.elements) {
            if (el.dotDotDotToken) {
              unsupportedPatterns.push(
                `${relPath}:${line}: useTranslation 禁止使用剩余解构（${el.getText(sf)}），请显式使用 const { t } = useTranslation()`,
              );
              continue;
            }
            const propName = propertyNameText(el.propertyName);
            if (propName === "t" && !(ts.isIdentifier(el.name) && el.name.text === "t")) {
              unsupportedPatterns.push(
                `${relPath}:${line}: 禁止重命名 useTranslation() 返回的 t（${el.getText(sf)}），请直接使用 const { t } = useTranslation()`,
              );
            }
          }
        } else if (ts.isArrayBindingPattern(binding)) {
          const first = binding.elements[0];
          if (
            first &&
            ts.isBindingElement(first) &&
            !(ts.isIdentifier(first.name) && first.name.text === "t")
          ) {
            unsupportedPatterns.push(
              `${relPath}:${line}: 禁止通过数组解构重命名 t（${binding.getText(sf)}），请直接使用 const { t } = useTranslation()`,
            );
          }
        } else {
          unsupportedPatterns.push(
            `${relPath}:${line}: 禁止将 useTranslation() 绑定为非解构变量（${binding.getText(sf)}），请使用 const { t } = useTranslation()`,
          );
        }
      } else {
        unsupportedPatterns.push(
          `${relPath}:${line}: 禁止链式或透传调用 useTranslation()，请使用 const { t } = useTranslation()`,
        );
      }
    }

    function visit(node) {
      if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        if (isTransTagName(node.tagName, imports)) {
          unsupportedPatterns.push(
            `${relPath}:${formatLine(sf, node)}: 禁止使用 <${node.tagName.getText(sf)}> 组件，请改写为 t(...) 静态键调用`,
          );
        } else {
          for (const attr of node.attributes.properties) {
            if (ts.isJsxAttribute(attr) && attr.name.getText(sf) === "i18nKey") {
              unsupportedPatterns.push(
                `${relPath}:${formatLine(sf, attr)}: 禁止使用 JSX 属性 i18nKey，请改写为 t(...) 静态键调用`,
              );
            }
          }
        }
      }

      if (ts.isVariableDeclaration(node) && node.initializer) {
        // 拦截 const tr = i18n.t / const { t: tr } = i18n
        const init = node.initializer;
        if (
          ts.isPropertyAccessExpression(init) &&
          init.name.text === "t" &&
          ts.isIdentifier(init.expression) &&
          imports.i18nInstances.has(init.expression.text) &&
          !(ts.isIdentifier(node.name) && node.name.text === "t")
        ) {
          unsupportedPatterns.push(
            `${relPath}:${formatLine(sf, node)}: 禁止为 ${init.getText(sf)} 创建别名（${node.name.getText(sf)}），请直接调用 i18n.t(...)`,
          );
        } else if (
          ts.isIdentifier(init) &&
          imports.i18nInstances.has(init.text) &&
          ts.isObjectBindingPattern(node.name)
        ) {
          for (const el of node.name.elements) {
            const propName = propertyNameText(el.propertyName);
            if (propName === "t" && !(ts.isIdentifier(el.name) && el.name.text === "t")) {
              unsupportedPatterns.push(
                `${relPath}:${formatLine(sf, el)}: 禁止重命名解构 ${init.text}.t（${el.getText(sf)}），请直接调用 i18n.t(...)`,
              );
            }
          }
        }
      }

      if (ts.isCallExpression(node)) {
        if (
          matchesImportedOrNamespace(
            node.expression,
            imports.useTranslationNames,
            imports.reactI18nextNamespaces,
            "useTranslation",
          )
        ) {
          inspectUseTranslationCall(node);
        } else if (
          matchesImportedOrNamespace(
            node.expression,
            imports.withTranslationNames,
            imports.reactI18nextNamespaces,
            "withTranslation",
          )
        ) {
          unsupportedPatterns.push(
            `${relPath}:${formatLine(sf, node)}: 禁止使用 withTranslation(...)，请改用 const { t } = useTranslation()`,
          );
        } else if (isGetFixedTCallee(node.expression, imports)) {
          unsupportedPatterns.push(
            `${relPath}:${formatLine(sf, node)}: 禁止使用 getFixedT(...)，请直接使用完整键名调用 t(...) / i18n.t(...)`,
          );
        } else if (node.arguments.length >= 1 && isTranslateCallee(node.expression, imports)) {
          inspectKeyExpression(sf, relPath, node.arguments[0]);
        }
      } else if (
        ts.isPropertyAccessExpression(node) &&
        node.name.text === "getFixedT" &&
        !(ts.isCallExpression(node.parent) && node.parent.expression === node)
      ) {
        unsupportedPatterns.push(
          `${relPath}:${formatLine(sf, node)}: 禁止引用 getFixedT，请直接使用完整键名调用 t(...) / i18n.t(...)`,
        );
      }

      ts.forEachChild(node, visit);
    }

    visit(sf);
  }

  const staleWhitelistEntries = [];
  for (const key of whitelist.keys()) {
    if (!seenWhitelistEntries.has(key)) {
      staleWhitelistEntries.push(key);
    }
  }

  const hasErrors = Boolean(
    missingInEn.length ||
      missingInZh.length ||
      placeholderMismatches.length ||
      missingStaticKeys.length ||
      missingTemplatePrefixes.length ||
      unwhitelistedDynamicCalls.length ||
      unsupportedPatterns.length ||
      staleWhitelistEntries.length,
  );

  return {
    hasErrors,
    keyCount: zhMap.size,
    fileCount: files.length,
    scannedStaticCalls,
    scannedTemplateCalls,
    whitelistedDynamicCount: seenWhitelistEntries.size,
    missingInEn,
    missingInZh,
    placeholderMismatches,
    missingStaticKeys,
    missingTemplatePrefixes,
    unwhitelistedDynamicCalls,
    unsupportedPatterns,
    staleWhitelistEntries,
  };
}

function main() {
  const srcDir = path.resolve(defaultWebRoot, "src");
  const localesDir = path.resolve(srcDir, "i18n/locales");
  const zh = JSON.parse(fs.readFileSync(path.join(localesDir, "zh.json"), "utf8"));
  const en = JSON.parse(fs.readFileSync(path.join(localesDir, "en.json"), "utf8"));

  const files = collectSourceFiles(srcDir).map((file) => ({
    relPath: path.relative(defaultWebRoot, file).split(path.sep).join("/"),
    content: fs.readFileSync(file, "utf8"),
  }));

  const result = runI18nCheck({ zh, en, files });

  if (result.hasErrors) {
    if (result.missingInEn.length) {
      console.error("Missing in en.json:", result.missingInEn);
    }
    if (result.missingInZh.length) {
      console.error("Missing in zh.json:", result.missingInZh);
    }
    if (result.placeholderMismatches.length) {
      console.error("Interpolation placeholder mismatches:", result.placeholderMismatches);
    }
    if (result.unsupportedPatterns.length) {
      console.error("Unsupported i18n usage patterns (rewrite to standard t(...)):");
      for (const item of result.unsupportedPatterns) console.error(`  - ${item}`);
    }
    if (result.missingStaticKeys.length) {
      console.error("Missing static i18n keys referenced in source:");
      for (const item of result.missingStaticKeys) console.error(`  - ${item}`);
    }
    if (result.missingTemplatePrefixes.length) {
      console.error("Missing template i18n prefixes/suffixes referenced in source:");
      for (const item of result.missingTemplatePrefixes) console.error(`  - ${item}`);
    }
    if (result.unwhitelistedDynamicCalls.length) {
      console.error("Unwhitelisted dynamic i18n t(...) calls:");
      for (const item of result.unwhitelistedDynamicCalls) console.error(`  - ${item}`);
    }
    if (result.staleWhitelistEntries.length) {
      console.error("Stale entries in DYNAMIC_KEY_WHITELIST:");
      for (const item of result.staleWhitelistEntries) console.error(`  - ${item}`);
    }
    process.exit(1);
  }

  console.log(
    `i18n check OK: ${result.keyCount} keys matched between zh.json and en.json; scanned ${result.fileCount} source files (${result.scannedStaticCalls} static keys, ${result.scannedTemplateCalls} template prefixes, ${result.whitelistedDynamicCount} whitelisted dynamic calls).`,
  );
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  main();
}
