#!/usr/bin/env node
/**
 * Bundle size budget & static dependency-graph verifier.
 * Checks:
 *   1. First-screen JS (Entry shell, Login page, Overview page) gzip size <= 250 KB
 *   2. Every individual emitted JS chunk gzip size <= 300 KB and raw size <= 500 kB
 *   3. Per-route lazy incremental JS gzip size <= 300 KB, link-diagnostics-page own chunk <= 30 KB
 *   4. Heavy feature chunks (recharts, xyflow, world-map, country-flags) never leak into first-screen
 *      (checked by content/package fingerprints, resilient to chunk renaming)
 *   5. Non-chart heavy chunks (xyflow, world-map, d3-zoom-kit) never statically depend on
 *      Recharts-exclusive code or packages in their full static transitive closure
 *      (shared d3 core utilities and React remain allowed)
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultWebRoot = path.resolve(__dirname, "..");

const FIRST_SCREEN_BUDGET_BYTES = 250 * 1024;
const SINGLE_CHUNK_BUDGET_BYTES = 300 * 1024;
const SINGLE_CHUNK_RAW_WARN_BYTES = 500_000;
const ROUTE_INCREMENTAL_BUDGET_BYTES = 300 * 1024;
const LINK_DIAG_OWN_CHUNK_BUDGET_BYTES = 30 * 1024;

const FORBIDDEN_INITIAL_CHUNKS = [
  "recharts",
  "xyflow",
  "world-map",
  "country-flags",
];

const RECHARTS_EXCLUSIVE_PACKAGES = new Set([
  "recharts",
  "victory-vendor",
  "@reduxjs/toolkit",
  "redux",
  "react-redux",
  "redux-thunk",
  "reselect",
  "immer",
  "es-toolkit",
  "decimal.js-light",
]);

const XYFLOW_PACKAGES = new Set(["@xyflow/react", "@xyflow/system"]);
const WORLD_MAP_PACKAGES = new Set(["react-simple-maps", "d3-geo"]);
const D3_ZOOM_PACKAGES = new Set(["d3-zoom", "d3-transition", "d3-drag"]);

const RECHARTS_CONTENT_RE =
  /recharts-wrapper|recharts-surface|recharts-cartesian-grid|recharts-responsive-container/;
const XYFLOW_CONTENT_RE = /react-flow__viewport|react-flow__renderer/;
const WORLD_MAP_CONTENT_RE = /rsm-geographies|rsm-geography/;
const D3_ZOOM_CONTENT_RE = /dblclick\.zoom|mousedown\.zoom/;

export const ROUTE_CHUNK_PREFIXES = [
  "traffic-overview-page-",
  "traffic-domains-page-",
  "traffic-countries-page-",
  "traffic-proxies-page-",
  "traffic-rules-page-",
  "traffic-devices-page-",
  "traffic-inbound-page-",
  "devices-page-",
  "device-topology-page-",
  "discovery-settings-page-",
  "mcp-settings-page-",
  "mihomo-settings-page-",
  "agents-settings-page-",
  "acme-settings-page-",
  "traffic-settings-page-",
  "diagnostics-page-",
  "link-diagnostics-page-",
  "exposures-page-",
  "services-page-",
  "ddns-page-",
  "certificates-page-",
  "ingress-page-",
  "frp-page-",
  "proxy-takeover-page-",
  "proxy-console-page-",
  "proxy-subscriptions-page-",
  "proxy-sources-page-",
  "proxy-nodes-page-",
  "proxy-groups-page-",
  "proxy-rules-page-",
];

function formatKB(bytes) {
  return `${(bytes / 1024).toFixed(2)} KB`;
}

function classifyChunkLibraries(content, packages) {
  const libs = new Set();
  const pkgSet = new Set(packages ?? []);

  if (
    RECHARTS_CONTENT_RE.test(content) ||
    [...pkgSet].some((p) => RECHARTS_EXCLUSIVE_PACKAGES.has(p))
  ) {
    libs.add("recharts");
  }
  if (
    XYFLOW_CONTENT_RE.test(content) ||
    [...pkgSet].some((p) => XYFLOW_PACKAGES.has(p))
  ) {
    libs.add("xyflow");
  }
  if (
    WORLD_MAP_CONTENT_RE.test(content) ||
    [...pkgSet].some((p) => WORLD_MAP_PACKAGES.has(p))
  ) {
    libs.add("world-map");
  }
  if (
    D3_ZOOM_CONTENT_RE.test(content) ||
    [...pkgSet].some((p) => D3_ZOOM_PACKAGES.has(p))
  ) {
    libs.add("d3-zoom-kit");
  }
  if (pkgSet.has("country-flag-icons")) {
    libs.add("country-flags");
  }

  return [...libs].sort();
}

export function verifyBundle(options = {}) {
  const distDir = path.resolve(
    options.distDir ?? path.join(defaultWebRoot, "dist"),
  );
  const assetsDir = path.join(distDir, "assets");
  const indexHtmlPath = path.join(distDir, "index.html");
  const graphReportPath =
    options.graphReportPath === null
      ? null
      : path.resolve(
          options.graphReportPath ??
            path.join(defaultWebRoot, "node_modules/.vite/bundle-graph.json"),
        );
  const routePrefixes = options.routePrefixes ?? ROUTE_CHUNK_PREFIXES;
  const requireAllLibraries = options.requireAllLibraries ?? true;

  const errors = [];

  if (!fs.existsSync(indexHtmlPath) || !fs.existsSync(assetsDir)) {
    errors.push(
      `dist artifacts not found at ${distDir}. Run "pnpm build" first.`,
    );
    return {
      hasErrors: true,
      errors,
      chunks: [],
      entryGzip: 0,
      loginGzip: 0,
      overviewGzip: 0,
      entryClosure: [],
      loginClosure: [],
      overviewClosure: [],
      routeIncrements: {},
      linkDiagChunkGzip: null,
      detectedLibraries: {
        recharts: [],
        xyflow: [],
        "world-map": [],
        "d3-zoom-kit": [],
      },
      graphReportUsed: false,
    };
  }

  const jsFiles = fs
    .readdirSync(assetsDir)
    .filter((name) => name.endsWith(".js"))
    .sort();

  let graphMeta = null;
  if (graphReportPath && fs.existsSync(graphReportPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(graphReportPath, "utf8"));
      if (parsed && parsed.chunks && typeof parsed.chunks === "object") {
        // 仅在报告覆盖当前 dist 产物中的 chunk 文件名时采信，避免读到陈旧报告
        const reportKeys = Object.keys(parsed.chunks);
        const matchesCurrentDist =
          reportKeys.length > 0 &&
          jsFiles.every((f) => Object.prototype.hasOwnProperty.call(parsed.chunks, f));
        if (matchesCurrentDist) {
          graphMeta = parsed.chunks;
        }
      }
    } catch {
      graphMeta = null;
    }
  }

  const chunkMap = new Map();
  for (const file of jsFiles) {
    const fullPath = path.join(assetsDir, file);
    const raw = fs.readFileSync(fullPath);
    const gzipBytes = zlib.gzipSync(raw, { level: 9 }).length;
    const content = raw.toString("utf8");

    // 静态 ES 模块导入（不包含动态 import("./...")）
    const staticDeps = new Set();
    const staticImportRe = /(?:from|import)\s*["']\.\/([^"']+\.js)["']/g;
    let match;
    while ((match = staticImportRe.exec(content)) !== null) {
      staticDeps.add(match[1]);
    }

    // 动态 import("./...") 边（用于校验重型特性块不跨路由动态泄漏）
    const dynamicDeps = new Set();
    const dynamicImportRe = /\bimport\s*\(\s*["']\.\/([^"']+\.js)["']\s*\)/g;
    while ((match = dynamicImportRe.exec(content)) !== null) {
      dynamicDeps.add(match[1]);
    }

    const packages = graphMeta?.[file]?.packages ?? [];
    const libraries = classifyChunkLibraries(content, packages);

    chunkMap.set(file, {
      file,
      rawBytes: raw.length,
      gzipBytes,
      staticDeps: [...staticDeps].sort(),
      dynamicDeps: [...dynamicDeps].sort(),
      packages,
      libraries,
    });
  }

  function collectClosure(seedFiles, includeDynamic = false, stopAt = null) {
    const visited = new Set();
    const queue = [...seedFiles];
    while (queue.length > 0) {
      const curr = queue.shift();
      if (!curr || visited.has(curr) || !chunkMap.has(curr)) continue;
      if (stopAt && stopAt.has(curr)) continue;
      visited.add(curr);
      const info = chunkMap.get(curr);
      for (const dep of info.staticDeps) {
        if (!visited.has(dep)) queue.push(dep);
      }
      if (includeDynamic) {
        for (const dep of info.dynamicDeps) {
          if (!visited.has(dep)) queue.push(dep);
        }
      }
    }
    return [...visited].sort();
  }

  function sumGzip(files) {
    return files.reduce((acc, f) => acc + (chunkMap.get(f)?.gzipBytes ?? 0), 0);
  }

  const indexHtml = fs.readFileSync(indexHtmlPath, "utf8");
  const initialSeeds = new Set();
  const scriptRegex = /(?:src|href)=["']\/assets\/([^"']+\.js)["']/g;
  let htmlMatch;
  while ((htmlMatch = scriptRegex.exec(indexHtml)) !== null) {
    initialSeeds.add(htmlMatch[1]);
  }

  const entryClosure = collectClosure([...initialSeeds]);
  const loginChunk = jsFiles.find((f) => /^login-page-.*\.js$/.test(f));
  const overviewChunk = jsFiles.find((f) => /^overview-page-.*\.js$/.test(f));

  const loginClosure = collectClosure([
    ...entryClosure,
    ...(loginChunk ? [loginChunk] : []),
  ]);
  const overviewClosure = collectClosure([
    ...entryClosure,
    ...(overviewChunk ? [overviewChunk] : []),
  ]);

  const entryGzip = sumGzip(entryClosure);
  const loginGzip = sumGzip(loginClosure);
  const overviewGzip = sumGzip(overviewClosure);
  const entrySet = new Set(entryClosure);

  if (initialSeeds.size === 0) {
    errors.push("no initial JS entry scripts found in dist/index.html.");
  }
  if (!loginChunk) {
    errors.push("required login-page chunk not found in dist/assets.");
  }
  if (!overviewChunk) {
    errors.push("required overview-page chunk not found in dist/assets.");
  }

  const routeIncrements = {};
  const routeStaticClosures = new Map();
  const routeAllClosures = new Map();

  for (const prefix of routePrefixes) {
    const routeFile = jsFiles.find((f) => f.startsWith(prefix));
    if (!routeFile) {
      errors.push(
        `required route chunk missing for prefix "${prefix}" in dist/assets.`,
      );
      continue;
    }
    const incremental = collectClosure([routeFile], false, entrySet);
    const allIncremental = collectClosure([routeFile], true, entrySet);
    routeStaticClosures.set(prefix, incremental);
    routeAllClosures.set(prefix, allIncremental);

    const incGzip = sumGzip(incremental);
    routeIncrements[prefix.replace(/-$/, "")] = {
      gzipBytes: incGzip,
      chunkCount: incremental.length,
      chunks: incremental,
    };
    if (incGzip > ROUTE_INCREMENTAL_BUDGET_BYTES) {
      errors.push(
        `Route ${prefix.replace(/-$/, "")} lazy incremental JS (${formatKB(incGzip)}) exceeds 300 KB gzip budget.`,
      );
    }
  }

  // link-diagnostics-page 自身 chunk 体积上限 30 KB gzip
  const linkDiagChunk = jsFiles.find((f) =>
    f.startsWith("link-diagnostics-page-"),
  );
  let linkDiagChunkGzip = null;
  if (linkDiagChunk) {
    linkDiagChunkGzip = chunkMap.get(linkDiagChunk)?.gzipBytes ?? 0;
    if (linkDiagChunkGzip > LINK_DIAG_OWN_CHUNK_BUDGET_BYTES) {
      errors.push(
        `link-diagnostics-page chunk (${formatKB(linkDiagChunkGzip)}) exceeds 30 KB gzip budget.`,
      );
    }
  }

  // 统计由内容与包指纹识别出的重型库 chunk（不受重命名影响）
  const detectedLibraries = {
    recharts: [],
    xyflow: [],
    "world-map": [],
    "d3-zoom-kit": [],
  };
  for (const info of chunkMap.values()) {
    for (const lib of Object.keys(detectedLibraries)) {
      if (info.libraries.includes(lib)) {
        detectedLibraries[lib].push(info.file);
      }
    }
  }

  if (requireAllLibraries) {
    for (const [lib, list] of Object.entries(detectedLibraries)) {
      if (list.length === 0) {
        errors.push(
          `library fingerprint "${lib}" matched 0 chunks; guard signatures may be outdated.`,
        );
      }
    }
  }

  const rechartsChunkSet = new Set(detectedLibraries.recharts);
  const xyflowChunkSet = new Set(detectedLibraries.xyflow);
  const worldMapChunkSet = new Set(detectedLibraries["world-map"]);

  // 核心依赖图守卫：xyflow / world-map / d3-zoom-kit 的静态传递闭包均不得依赖 Recharts 专属实现
  for (const lib of ["xyflow", "world-map", "d3-zoom-kit"]) {
    for (const chunkFile of detectedLibraries[lib]) {
      const staticClosure = collectClosure([chunkFile], false);
      const leakedRecharts = staticClosure.filter((f) =>
        rechartsChunkSet.has(f),
      );
      if (leakedRecharts.length > 0) {
        errors.push(
          `Dependency leak: "${lib}" chunk "${chunkFile}" statically depends on Recharts chunk(s): ${leakedRecharts.join(", ")}.`,
        );
      }
    }
  }

  // 路由隔离：world-map 仅允许出现在 traffic-countries-page，xyflow 仅允许出现在 traffic-rules-page
  for (const [prefix, allInc] of routeAllClosures.entries()) {
    if (
      prefix !== "traffic-countries-page-" &&
      allInc.some((f) => f.startsWith("world-map-") || worldMapChunkSet.has(f))
    ) {
      errors.push(
        `world-map chunk leaked into route ${prefix.replace(/-$/, "")}.`,
      );
    }
    if (
      prefix !== "traffic-rules-page-" &&
      allInc.some((f) => f.startsWith("xyflow-") || xyflowChunkSet.has(f))
    ) {
      errors.push(
        `xyflow chunk leaked into route ${prefix.replace(/-$/, "")}.`,
      );
    }
  }

  // 首屏预算检查
  if (entryGzip > FIRST_SCREEN_BUDGET_BYTES) {
    errors.push(
      `Entry shell JS ${formatKB(entryGzip)} exceeds 250 KB gzip budget.`,
    );
  }
  if (loginGzip > FIRST_SCREEN_BUDGET_BYTES) {
    errors.push(
      `Login first-screen JS ${formatKB(loginGzip)} exceeds 250 KB gzip budget.`,
    );
  }
  if (overviewGzip > FIRST_SCREEN_BUDGET_BYTES) {
    errors.push(
      `Overview first-screen JS ${formatKB(overviewGzip)} exceeds 250 KB gzip budget.`,
    );
  }

  // 单块 gzip (<= 300 KB) 与原始字节 (<= 500 kB Vite 告警阈值) 预算检查
  const sortedChunks = [...chunkMap.values()].sort(
    (a, b) => b.gzipBytes - a.gzipBytes,
  );
  for (const c of sortedChunks) {
    if (c.gzipBytes > SINGLE_CHUNK_BUDGET_BYTES) {
      errors.push(
        `Chunk ${c.file} (${formatKB(c.gzipBytes)}) exceeds 300 KB gzip single-chunk budget.`,
      );
    }
    if (c.rawBytes > SINGLE_CHUNK_RAW_WARN_BYTES) {
      errors.push(
        `Chunk ${c.file} (${c.rawBytes} raw bytes) exceeds 500 kB Vite chunk warning limit.`,
      );
    }
  }

  // 首屏禁止包含重型特性块（同时按前缀与内容/包指纹检查，防止改名绕过）
  for (const forbidden of FORBIDDEN_INITIAL_CHUNKS) {
    const matchesForbidden = (file) => {
      if (file.startsWith(`${forbidden}-`)) return true;
      const info = chunkMap.get(file);
      return Boolean(info && info.libraries.includes(forbidden));
    };
    const leakedInLogin = loginClosure.find(matchesForbidden);
    const leakedInOverview = overviewClosure.find(matchesForbidden);
    if (leakedInLogin || leakedInOverview) {
      errors.push(
        `Heavy traffic chunk "${forbidden}" leaked into first-screen bundle (${leakedInLogin || leakedInOverview}).`,
      );
    }
  }

  return {
    hasErrors: errors.length > 0,
    errors,
    chunks: sortedChunks,
    entryGzip,
    loginGzip,
    overviewGzip,
    entryClosure,
    loginClosure,
    overviewClosure,
    routeIncrements,
    linkDiagChunkGzip,
    detectedLibraries,
    graphReportUsed: Boolean(graphMeta),
  };
}

function main() {
  const res = verifyBundle();

  console.log("=== Bundle Size Report (gzip) ===");
  for (const c of res.chunks) {
    const marker =
      c.gzipBytes > SINGLE_CHUNK_BUDGET_BYTES
        ? " [EXCEEDS 300 KB GZIP]"
        : c.rawBytes > SINGLE_CHUNK_RAW_WARN_BYTES
          ? " [EXCEEDS 500 kB RAW]"
          : "";
    console.log(
      `  ${c.file.padEnd(42)} ${formatKB(c.gzipBytes).padStart(10)} gzip  (${formatKB(c.rawBytes)} raw)${marker}`,
    );
  }

  console.log("\n=== First-Screen Budgets ===");
  console.log(
    `  Entry shell (${res.entryClosure.length} chunks): ${formatKB(res.entryGzip)} / 250.00 KB`,
  );
  console.log(
    `  Login screen (${res.loginClosure.length} chunks): ${formatKB(res.loginGzip)} / 250.00 KB`,
  );
  console.log(
    `  Overview screen (${res.overviewClosure.length} chunks): ${formatKB(res.overviewGzip)} / 250.00 KB`,
  );

  console.log("\n=== Per-Route Lazy Incremental JS (excluding Entry Shell) ===");
  for (const [route, info] of Object.entries(res.routeIncrements)) {
    const marker =
      info.gzipBytes > ROUTE_INCREMENTAL_BUDGET_BYTES
        ? " [EXCEEDS 300 KB]"
        : "";
    console.log(
      `  ${route.padEnd(28)} ${formatKB(info.gzipBytes).padStart(10)} gzip / 300.00 KB  (${info.chunkCount} lazy chunks)${marker}`,
    );
  }

  if (res.linkDiagChunkGzip !== null) {
    console.log(
      `\n=== Link Diagnostics Page Chunk Budget ===\n  link-diagnostics-page: ${formatKB(res.linkDiagChunkGzip)} / 30.00 KB gzip`,
    );
  }

  console.log("\n=== Static Dependency Graph Isolation ===");
  console.log(
    `  Graph metadata: ${res.graphReportUsed ? "bundle-graph.json + content fingerprints" : "content fingerprints"}`,
  );
  for (const [lib, files] of Object.entries(res.detectedLibraries)) {
    console.log(`  ${lib.padEnd(14)} -> ${files.join(", ") || "(none)"}`);
  }

  if (res.hasErrors) {
    console.error("");
    for (const err of res.errors) {
      console.error(`FAIL: ${err}`);
    }
    process.exit(1);
  }

  console.log(
    "\nOK: All bundle size budgets, chunk limits, and dependency-graph isolation checks passed.",
  );
}

const isEntrypoint =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  main();
}
