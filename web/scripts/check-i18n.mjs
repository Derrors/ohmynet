#!/usr/bin/env node
/**
 * 校验 web/src/i18n/locales/zh.json 与 en.json 的键集合完全一致且插值变量对齐（M2b §8.2）。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const localesDir = path.resolve(__dirname, "../src/i18n/locales");

const zh = JSON.parse(fs.readFileSync(path.join(localesDir, "zh.json"), "utf8"));
const en = JSON.parse(fs.readFileSync(path.join(localesDir, "en.json"), "utf8"));

function flatten(obj, prefix = "", out = new Map()) {
  if (Array.isArray(obj)) {
    out.set(prefix, obj);
    return out;
  }
  if (obj && typeof obj === "object") {
    for (const [key, value] of Object.entries(obj)) {
      const next = prefix ? `${prefix}.${key}` : key;
      flatten(value, next, out);
    }
    return out;
  }
  out.set(prefix, obj);
  return out;
}

function extractPlaceholders(value) {
  if (typeof value !== "string") return [];
  const matches = [...value.matchAll(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g)].map((m) => m[1]);
  return Array.from(new Set(matches)).sort();
}

const zhMap = flatten(zh);
const enMap = flatten(en);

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

if (missingInEn.length || missingInZh.length || placeholderMismatches.length) {
  if (missingInEn.length) {
    console.error("Missing in en.json:", missingInEn);
  }
  if (missingInZh.length) {
    console.error("Missing in zh.json:", missingInZh);
  }
  if (placeholderMismatches.length) {
    console.error("Interpolation placeholder mismatches:", placeholderMismatches);
  }
  process.exit(1);
}

console.log(`i18n check OK: ${zhMap.size} keys matched identically between zh.json and en.json.`);
