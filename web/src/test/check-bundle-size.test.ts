import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyBundle } from "../../scripts/check-bundle-size.mjs";

const tempDirs: string[] = [];

function createFixtureDist(
  chunks: Record<string, string>,
  graphChunks?: Record<string, { packages: string[] }>,
) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ohmynet-bundle-test-"));
  tempDirs.push(root);
  const distDir = path.join(root, "dist");
  const assetsDir = path.join(distDir, "assets");
  fs.mkdirSync(assetsDir, { recursive: true });
  fs.writeFileSync(
    path.join(distDir, "index.html"),
    '<!doctype html><script type="module" src="/assets/index-entry.js"></script>',
    "utf8",
  );
  for (const [file, code] of Object.entries(chunks)) {
    fs.writeFileSync(path.join(assetsDir, file), code, "utf8");
  }
  let graphReportPath: string | null = null;
  if (graphChunks) {
    graphReportPath = path.join(root, "bundle-graph.json");
    const fullChunks: Record<
      string,
      {
        file: string;
        rawBytes: number;
        imports: string[];
        dynamicImports: string[];
        packages: string[];
      }
    > = {};
    for (const [file, code] of Object.entries(chunks)) {
      fullChunks[file] = {
        file,
        rawBytes: Buffer.byteLength(code, "utf8"),
        imports: [],
        dynamicImports: [],
        packages: graphChunks[file]?.packages ?? [],
      };
    }
    fs.writeFileSync(
      graphReportPath,
      JSON.stringify({ chunks: fullChunks }, null, 2),
      "utf8",
    );
  }
  return { distDir, graphReportPath };
}

function makeCleanChunks(): Record<string, string> {
  return {
    "index-entry.js": 'import "./react-vendor-1.js"; console.log("entry");',
    "react-vendor-1.js": "export const r = 1;",
    "login-page-1.js": 'import "./react-vendor-1.js"; console.log("login");',
    "overview-page-1.js": 'import "./react-vendor-1.js"; console.log("overview");',
    "d3-core-1.js": "export const scaleLinear = (x) => x;",
    "d3-zoom-kit-1.js":
      'import "./d3-core-1.js"; export const zoomEvt = "dblclick.zoom";',
    "world-map-1.js":
      'import "./react-vendor-1.js"; import "./d3-core-1.js"; import "./d3-zoom-kit-1.js"; export const mapCls = "rsm-geographies";',
    "xyflow-1.js":
      'import "./react-vendor-1.js"; import "./d3-core-1.js"; import "./d3-zoom-kit-1.js"; export const flowCls = "react-flow__viewport";',
    "recharts-1.js":
      'import "./react-vendor-1.js"; import "./d3-core-1.js"; export const chartCls = "recharts-wrapper";',
    "traffic-countries-page-1.js":
      'import "./world-map-1.js"; import "./recharts-1.js";',
    "traffic-rules-page-1.js":
      'import "./recharts-1.js"; export const loadFlow = () => import("./xyflow-1.js");',
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("check-bundle-size dependency graph guard", () => {
  const testRoutePrefixes = ["traffic-countries-page-", "traffic-rules-page-"];

  it("allows shared d3-core and react-vendor across xyflow, world-map, d3-zoom-kit, and recharts", () => {
    const { distDir, graphReportPath } = createFixtureDist(makeCleanChunks(), {
      "react-vendor-1.js": { packages: ["react", "react-dom", "use-sync-external-store"] },
      "d3-core-1.js": { packages: ["d3-array", "d3-color", "d3-interpolate", "d3-scale"] },
      "d3-zoom-kit-1.js": { packages: ["d3-zoom", "d3-transition"] },
      "world-map-1.js": { packages: ["react-simple-maps", "d3-geo"] },
      "xyflow-1.js": { packages: ["@xyflow/react", "@xyflow/system", "zustand"] },
      "recharts-1.js": { packages: ["recharts", "victory-vendor", "@reduxjs/toolkit"] },
    });

    const res = verifyBundle({
      distDir,
      graphReportPath,
      routePrefixes: testRoutePrefixes,
    });
    expect(res.errors).toEqual([]);
    expect(res.hasErrors).toBe(false);
    expect(res.graphReportUsed).toBe(true);
  });

  it("catches Recharts leak into xyflow even when the Recharts chunk is renamed", () => {
    const chunks = makeCleanChunks();
    delete chunks["recharts-1.js"];
    chunks["misc-vendor-999.js"] =
      'import "./react-vendor-1.js"; export const chartCls = "recharts-wrapper";';
    chunks["xyflow-1.js"] =
      'import "./react-vendor-1.js"; import "./misc-vendor-999.js"; export const flowCls = "react-flow__viewport";';
    chunks["traffic-countries-page-1.js"] = 'import "./world-map-1.js";';
    chunks["traffic-rules-page-1.js"] = 'import "./xyflow-1.js";';

    const { distDir } = createFixtureDist(chunks);
    const res = verifyBundle({
      distDir,
      graphReportPath: null,
      routePrefixes: testRoutePrefixes,
    });
    expect(res.hasErrors).toBe(true);
    expect(
      res.errors.some(
        (e) => e.includes("xyflow") && e.includes("misc-vendor-999.js"),
      ),
    ).toBe(true);
  });

  it("catches transitive Recharts leak from d3-zoom-kit into world-map and xyflow", () => {
    const chunks = makeCleanChunks();
    chunks["d3-zoom-kit-1.js"] =
      'import "./recharts-1.js"; export const zoomEvt = "dblclick.zoom";';

    const { distDir } = createFixtureDist(chunks);
    const res = verifyBundle({
      distDir,
      graphReportPath: null,
      routePrefixes: testRoutePrefixes,
    });
    expect(res.hasErrors).toBe(true);
    expect(res.errors.some((e) => e.includes("d3-zoom-kit"))).toBe(true);
    expect(res.errors.some((e) => e.includes("world-map"))).toBe(true);
    expect(res.errors.some((e) => e.includes("xyflow"))).toBe(true);
  });

  it("catches Recharts-exclusive package leak via bundle-graph.json and renamed first-screen leak", () => {
    const chunks = makeCleanChunks();
    chunks["chart-state-1.js"] = "export const store = {};";
    chunks["world-map-1.js"] =
      'import "./react-vendor-1.js"; import "./chart-state-1.js"; export const mapCls = "rsm-geographies";';
    chunks["overview-page-1.js"] =
      'import "./react-vendor-1.js"; import "./renamed-charts-1.js";';
    chunks["renamed-charts-1.js"] = 'export const x = "recharts-surface";';

    const { distDir, graphReportPath } = createFixtureDist(chunks, {
      "chart-state-1.js": { packages: ["@reduxjs/toolkit", "immer"] },
      "world-map-1.js": { packages: ["react-simple-maps", "d3-geo"] },
      "d3-zoom-kit-1.js": { packages: ["d3-zoom"] },
      "xyflow-1.js": { packages: ["@xyflow/react"] },
      "recharts-1.js": { packages: ["recharts"] },
    });

    const res = verifyBundle({
      distDir,
      graphReportPath,
      routePrefixes: testRoutePrefixes,
    });
    expect(res.hasErrors).toBe(true);
    expect(
      res.errors.some(
        (e) => e.includes("world-map") && e.includes("chart-state-1.js"),
      ),
    ).toBe(true);
    expect(
      res.errors.some(
        (e) =>
          e.includes("first-screen") && e.includes("renamed-charts-1.js"),
      ),
    ).toBe(true);
  });

  it("rejects any emitted chunk exceeding 500 kB raw bytes", () => {
    const chunks = makeCleanChunks();
    chunks["recharts-1.js"] =
      'export const chartCls = "recharts-wrapper"; const pad = "' +
      "a".repeat(505_000) +
      '"; export default pad;';

    const { distDir } = createFixtureDist(chunks);
    const res = verifyBundle({
      distDir,
      graphReportPath: null,
      routePrefixes: testRoutePrefixes,
    });
    expect(res.hasErrors).toBe(true);
    expect(res.errors.some((e) => e.includes("500 kB"))).toBe(true);
  });
});
