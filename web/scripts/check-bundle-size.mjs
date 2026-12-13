#!/usr/bin/env node
/**
 * Bundle size budget verifier (M2b §7.2).
 * Checks:
 *   1. First-screen JS (Login page and Overview page) gzip size <= 250 KB
 *   2. Every individual emitted JS chunk gzip size <= 300 KB
 *   3. Heavy traffic-only chunks (recharts, xyflow, world-map, country-flags)
 *      are never statically loaded on the initial entry screen.
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "..", "dist");
const assetsDir = path.join(distDir, "assets");
const indexHtmlPath = path.join(distDir, "index.html");

const FIRST_SCREEN_BUDGET_BYTES = 250 * 1024;
const SINGLE_CHUNK_BUDGET_BYTES = 300 * 1024;
const ROUTE_INCREMENTAL_BUDGET_BYTES = 300 * 1024;
const FORBIDDEN_INITIAL_CHUNKS = [
  "recharts",
  "xyflow",
  "world-map",
  "country-flags",
];

function formatKB(bytes) {
  return `${(bytes / 1024).toFixed(2)} KB`;
}

if (!fs.existsSync(indexHtmlPath) || !fs.existsSync(assetsDir)) {
  console.error(
    `[check-bundle-size] dist artifacts not found at ${distDir}. Run "pnpm build" first.`,
  );
  process.exit(1);
}

const jsFiles = fs
  .readdirSync(assetsDir)
  .filter((name) => name.endsWith(".js"))
  .sort();

const chunkMap = new Map();
for (const file of jsFiles) {
  const fullPath = path.join(assetsDir, file);
  const raw = fs.readFileSync(fullPath);
  const gzipBytes = zlib.gzipSync(raw, { level: 9 }).length;
  const content = raw.toString("utf8");

  // Parse static ES module imports (excludes dynamic import("./..."))
  const staticDeps = new Set();
  const importRegex = /(?:from|import)\s*["']\.\/([^"']+\.js)["']/g;
  let match;
  while ((match = importRegex.exec(content)) !== null) {
    staticDeps.add(match[1]);
  }

  chunkMap.set(file, {
    file,
    rawBytes: raw.length,
    gzipBytes,
    staticDeps: [...staticDeps],
  });
}

function collectClosure(seedFiles) {
  const visited = new Set();
  const queue = [...seedFiles];
  while (queue.length > 0) {
    const curr = queue.shift();
    if (!curr || visited.has(curr) || !chunkMap.has(curr)) continue;
    visited.add(curr);
    for (const dep of chunkMap.get(curr).staticDeps) {
      if (!visited.has(dep)) queue.push(dep);
    }
  }
  return [...visited];
}

function sumGzip(files) {
  return files.reduce((acc, f) => acc + (chunkMap.get(f)?.gzipBytes ?? 0), 0);
}

const indexHtml = fs.readFileSync(indexHtmlPath, "utf8");
const initialSeeds = new Set();
const scriptRegex =
  /(?:src|href)=["']\/assets\/([^"']+\.js)["']/g;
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

const ROUTE_CHUNK_PREFIXES = [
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

console.log("=== Bundle Size Report (gzip) ===");
const sortedChunks = [...chunkMap.values()].sort(
  (a, b) => b.gzipBytes - a.gzipBytes,
);
for (const c of sortedChunks) {
  const marker =
    c.gzipBytes > SINGLE_CHUNK_BUDGET_BYTES ? " [EXCEEDS 300 KB]" : "";
  console.log(
    `  ${c.file.padEnd(42)} ${formatKB(c.gzipBytes).padStart(10)} gzip  (${formatKB(c.rawBytes)} raw)${marker}`,
  );
}

console.log("\n=== First-Screen Budgets ===");
console.log(
  `  Entry shell (${entryClosure.length} chunks): ${formatKB(entryGzip)} / 250.00 KB`,
);
console.log(
  `  Login screen (${loginClosure.length} chunks): ${formatKB(loginGzip)} / 250.00 KB`,
);
console.log(
  `  Overview screen (${overviewClosure.length} chunks): ${formatKB(overviewGzip)} / 250.00 KB`,
);

let failed = false;

if (initialSeeds.size === 0) {
  console.error("FAIL: no initial JS entry scripts found in dist/index.html.");
  failed = true;
}

if (!loginChunk) {
  console.error("FAIL: required login-page chunk not found in dist/assets.");
  failed = true;
}

if (!overviewChunk) {
  console.error("FAIL: required overview-page chunk not found in dist/assets.");
  failed = true;
}

console.log("\n=== Per-Route Lazy Incremental JS (excluding Entry Shell) ===");
const routeClosures = new Map();
for (const prefix of ROUTE_CHUNK_PREFIXES) {
  const routeFile = jsFiles.find((f) => f.startsWith(prefix));
  if (!routeFile) {
    console.error(
      `FAIL: required route chunk missing for prefix "${prefix}" in dist/assets.`,
    );
    failed = true;
    continue;
  }
  const incremental = collectClosure([routeFile]).filter(
    (f) => !entrySet.has(f),
  );
  routeClosures.set(prefix, incremental);
  const incGzip = sumGzip(incremental);
  const marker =
    incGzip > ROUTE_INCREMENTAL_BUDGET_BYTES ? " [EXCEEDS 300 KB]" : "";
  console.log(
    `  ${prefix.replace(/-$/, "").padEnd(28)} ${formatKB(incGzip).padStart(10)} gzip / 300.00 KB  (${incremental.length} lazy chunks)${marker}`,
  );
  if (incGzip > ROUTE_INCREMENTAL_BUDGET_BYTES) {
    console.error(
      `FAIL: Route ${prefix.replace(/-$/, "")} lazy incremental JS (${formatKB(incGzip)}) exceeds 300 KB gzip budget.`,
    );
    failed = true;
  }
}

// Ensure M6a link-diagnostics-page own chunk stays <= 30 KB gzip (M6a §5)
const linkDiagChunk = jsFiles.find((f) => f.startsWith("link-diagnostics-page-"));
if (linkDiagChunk) {
  const bytes = chunkMap.get(linkDiagChunk)?.gzipBytes ?? 0;
  const LINK_PAGE_BUDGET = 30 * 1024;
  console.log(
    `\n=== M6a Page Chunk Budget ===\n  ${linkDiagChunk}: ${formatKB(bytes)} / 30.00 KB gzip`,
  );
  if (bytes > LINK_PAGE_BUDGET) {
    console.error(
      `FAIL: M6a link-diagnostics-page chunk (${formatKB(bytes)}) exceeds 30 KB gzip budget.`,
    );
    failed = true;
  }
}

// Ensure heavy feature chunks stay isolated to the routes that use them (M2b §7.1)
for (const [prefix, incremental] of routeClosures.entries()) {
  if (
    prefix !== "traffic-countries-page-" &&
    incremental.some((f) => f.startsWith("world-map-"))
  ) {
    console.error(
      `FAIL: world-map chunk leaked into route ${prefix.replace(/-$/, "")}`,
    );
    failed = true;
  }
  if (
    prefix !== "traffic-rules-page-" &&
    incremental.some((f) => f.startsWith("xyflow-"))
  ) {
    console.error(
      `FAIL: xyflow chunk leaked into route ${prefix.replace(/-$/, "")}`,
    );
    failed = true;
  }
}

if (loginGzip > FIRST_SCREEN_BUDGET_BYTES) {
  console.error(
    `FAIL: Login first-screen JS ${formatKB(loginGzip)} exceeds 250 KB gzip budget.`,
  );
  failed = true;
}

if (overviewGzip > FIRST_SCREEN_BUDGET_BYTES) {
  console.error(
    `FAIL: Overview first-screen JS ${formatKB(overviewGzip)} exceeds 250 KB gzip budget.`,
  );
  failed = true;
}

for (const c of sortedChunks) {
  if (c.gzipBytes > SINGLE_CHUNK_BUDGET_BYTES) {
    console.error(
      `FAIL: Chunk ${c.file} (${formatKB(c.gzipBytes)}) exceeds 300 KB gzip single-chunk budget.`,
    );
    failed = true;
  }
}

for (const forbidden of FORBIDDEN_INITIAL_CHUNKS) {
  const leakedInLogin = loginClosure.find((f) => f.startsWith(`${forbidden}-`));
  const leakedInOverview = overviewClosure.find((f) =>
    f.startsWith(`${forbidden}-`),
  );
  if (leakedInLogin || leakedInOverview) {
    console.error(
      `FAIL: Heavy traffic chunk "${forbidden}" leaked into first-screen bundle (${leakedInLogin || leakedInOverview}).`,
    );
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}

console.log("\nOK: All bundle size budgets and lazy-splitting checks passed.");
