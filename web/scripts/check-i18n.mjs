#!/usr/bin/env node
/**
 * 校验国际化资源与源码引用一致性：
 * 1. web/src/i18n/locales/zh.json 与 en.json 的键集合完全一致且插值变量对齐；
 * 2. 扫描 web/src 下非测试 TS/TSX 源码中的 t(...) / i18n.t(...) 调用：
 *    - 静态字符串键必须在语言包中存在；
 *    - 模板字面量键 `prefix.${x}` 的静态前缀必须在语言包中作为对象前缀存在；
 *    - 无法静态解析的动态键必须登记在下方显式白名单中并注明理由（同时检查白名单无过期条目）。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");
const srcDir = path.resolve(webRoot, "src");
const localesDir = path.resolve(srcDir, "i18n/locales");

/**
 * 无法在编译期静态展开为字面量或固定前缀的 t(...) 调用白名单。
 * 键格式：<相对于 web/ 的 POSIX 路径>::<第一参数表达式源码>
 */
const DYNAMIC_KEY_WHITELIST = new Map([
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

const zh = JSON.parse(fs.readFileSync(path.join(localesDir, "zh.json"), "utf8"));
const en = JSON.parse(fs.readFileSync(path.join(localesDir, "en.json"), "utf8"));

function flatten(obj, prefix = "", out = new Map(), prefixes = new Set()) {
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
      flatten(value, next, out, prefixes);
    }
    return { out, prefixes };
  }
  out.set(prefix, obj);
  return { out, prefixes };
}

function extractPlaceholders(value) {
  if (typeof value !== "string") return [];
  const matches = [...value.matchAll(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g)].map(
    (m) => m[1],
  );
  return Array.from(new Set(matches)).sort();
}

const { out: zhMap, prefixes: zhPrefixes } = flatten(zh);
const { out: enMap } = flatten(en);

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

const missingStaticKeys = [];
const missingTemplatePrefixes = [];
const unwhitelistedDynamicCalls = [];
const seenWhitelistEntries = new Set();
let scannedStaticCalls = 0;
let scannedTemplateCalls = 0;

function isTranslateCallee(callee) {
  if (ts.isIdentifier(callee) && callee.text === "t") {
    return true;
  }
  if (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === "t" &&
    ts.isIdentifier(callee.expression) &&
    (callee.expression.text === "i18n" || callee.expression.text === "i18next")
  ) {
    return true;
  }
  return false;
}

function inspectKeyExpression(sf, relPath, expr) {
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr)) {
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
      const pos = sf.getLineAndCharacterOfPosition(expr.getStart(sf));
      missingStaticKeys.push(`${relPath}:${pos.line + 1}: "${key}"`);
    }
    return;
  }
  if (ts.isTemplateExpression(expr)) {
    const head = expr.head.text;
    if (head.endsWith(".")) {
      scannedTemplateCalls++;
      const prefix = head.slice(0, -1);
      if (!zhPrefixes.has(prefix)) {
        const pos = sf.getLineAndCharacterOfPosition(expr.getStart(sf));
        missingTemplatePrefixes.push(
          `${relPath}:${pos.line + 1}: prefix "${prefix}" in ${expr.getText(sf)}`,
        );
      }
      return;
    }
  }

  const exprText = expr.getText(sf).trim();
  const whitelistKey = `${relPath}::${exprText}`;
  if (DYNAMIC_KEY_WHITELIST.has(whitelistKey)) {
    seenWhitelistEntries.add(whitelistKey);
    return;
  }
  const pos = sf.getLineAndCharacterOfPosition(expr.getStart(sf));
  unwhitelistedDynamicCalls.push(`${relPath}:${pos.line + 1}: ${exprText}`);
}

const sourceFiles = collectSourceFiles(srcDir);
for (const file of sourceFiles) {
  const relPath = path.relative(webRoot, file).split(path.sep).join("/");
  const sourceText = fs.readFileSync(file, "utf8");
  const sf = ts.createSourceFile(
    file,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  function visit(node) {
    if (
      ts.isCallExpression(node) &&
      node.arguments.length >= 1 &&
      isTranslateCallee(node.expression)
    ) {
      inspectKeyExpression(sf, relPath, node.arguments[0]);
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
}

const staleWhitelistEntries = [];
for (const key of DYNAMIC_KEY_WHITELIST.keys()) {
  if (!seenWhitelistEntries.has(key)) {
    staleWhitelistEntries.push(key);
  }
}

const hasErrors =
  missingInEn.length ||
  missingInZh.length ||
  placeholderMismatches.length ||
  missingStaticKeys.length ||
  missingTemplatePrefixes.length ||
  unwhitelistedDynamicCalls.length ||
  staleWhitelistEntries.length;

if (hasErrors) {
  if (missingInEn.length) {
    console.error("Missing in en.json:", missingInEn);
  }
  if (missingInZh.length) {
    console.error("Missing in zh.json:", missingInZh);
  }
  if (placeholderMismatches.length) {
    console.error("Interpolation placeholder mismatches:", placeholderMismatches);
  }
  if (missingStaticKeys.length) {
    console.error("Missing static i18n keys referenced in source:");
    for (const item of missingStaticKeys) console.error(`  - ${item}`);
  }
  if (missingTemplatePrefixes.length) {
    console.error("Missing template i18n prefixes referenced in source:");
    for (const item of missingTemplatePrefixes) console.error(`  - ${item}`);
  }
  if (unwhitelistedDynamicCalls.length) {
    console.error("Unwhitelisted dynamic i18n t(...) calls:");
    for (const item of unwhitelistedDynamicCalls) console.error(`  - ${item}`);
  }
  if (staleWhitelistEntries.length) {
    console.error("Stale entries in DYNAMIC_KEY_WHITELIST:");
    for (const item of staleWhitelistEntries) console.error(`  - ${item}`);
  }
  process.exit(1);
}

console.log(
  `i18n check OK: ${zhMap.size} keys matched between zh.json and en.json; scanned ${sourceFiles.length} source files (${scannedStaticCalls} static keys, ${scannedTemplateCalls} template prefixes, ${seenWhitelistEntries.size} whitelisted dynamic calls).`,
);
