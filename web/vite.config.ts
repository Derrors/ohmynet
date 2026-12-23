import fs from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

/**
 * Serves and emits country-flag-icons/3x2/*.svg as same-origin static /flags/<CODE>.svg assets
 * instead of bundling 265 React SVG components into every traffic route's JS chunk.
 * Zero third-party requests; strictly allowed by CSP img-src 'self' data:.
 */
function countryFlagsAssetsPlugin(): Plugin {
  const srcDir = path.resolve(
    import.meta.dirname,
    "node_modules/country-flag-icons/3x2",
  );
  return {
    name: "ohmynet-country-flags-assets",
    configureServer(server) {
      server.middlewares.use("/flags", (req, res, next) => {
        const clean = (req.url || "").replace(/^\/+/, "").split("?")[0];
        if (!/^[A-Z0-9-]+\.svg$/.test(clean)) {
          next();
          return;
        }
        const filePath = path.join(srcDir, clean);
        if (!fs.existsSync(filePath)) {
          next();
          return;
        }
        res.setHeader("Content-Type", "image/svg+xml");
        res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
        fs.createReadStream(filePath).pipe(res);
      });
    },
    writeBundle(options) {
      const outDir = options.dir
        ? path.resolve(options.dir, "flags")
        : path.resolve(import.meta.dirname, "dist/flags");
      fs.mkdirSync(outDir, { recursive: true });
      for (const name of fs.readdirSync(srcDir)) {
        if (!name.endsWith(".svg")) continue;
        fs.copyFileSync(path.join(srcDir, name), path.join(outDir, name));
      }
    },
  };
}

/**
 * 在构建产物目录之外记录各 JS chunk 的实际包来源与静态依赖边，供 check-bundle-size.mjs 做机器验证，
 * 避免向 dist/ 写入非前端资源（Go go:embed 会打包整个 dist/）。
 */
function bundleGraphReportPlugin(): Plugin {
  const reportPath = path.resolve(
    import.meta.dirname,
    "node_modules/.vite/bundle-graph.json",
  );
  return {
    name: "ohmynet-bundle-graph-report",
    apply: "build",
    generateBundle(_options, bundle) {
      const chunks: Record<
        string,
        {
          file: string;
          rawBytes: number;
          imports: string[];
          dynamicImports: string[];
          packages: string[];
        }
      > = {};
      for (const item of Object.values(bundle)) {
        if (item.type !== "chunk") continue;
        const baseName = path.basename(item.fileName);
        const pkgs = new Set<string>();
        for (const id of Object.keys(item.modules)) {
          const m = id.match(
            /node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?((?:@[^/]+\/)?[^/]+)/,
          );
          if (m) pkgs.add(m[1]);
        }
        chunks[baseName] = {
          file: baseName,
          rawBytes: Buffer.byteLength(item.code, "utf8"),
          imports: item.imports.map((imp) => path.basename(imp)).sort(),
          dynamicImports: item.dynamicImports
            .map((imp) => path.basename(imp))
            .sort(),
          packages: [...pkgs].sort(),
        };
      }
      fs.mkdirSync(path.dirname(reportPath), { recursive: true });
      fs.writeFileSync(reportPath, JSON.stringify({ chunks }, null, 2), "utf8");
    },
  };
}

function getNodeModulePackage(id: string): string | null {
  const m = id.match(
    /node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?((?:@[^/]+\/)?[^/]+)/,
  );
  return m ? m[1] : null;
}

const REACT_VENDOR_PKGS = new Set([
  "react",
  "react-dom",
  "react-router",
  "react-router-dom",
  "scheduler",
  "use-sync-external-store",
]);

const D3_CORE_PKGS = new Set([
  "d3-array",
  "d3-color",
  "d3-format",
  "d3-interpolate",
  "d3-path",
  "d3-scale",
  "d3-shape",
  "d3-time",
  "d3-time-format",
  "internmap",
]);

const D3_ZOOM_KIT_PKGS = new Set([
  "d3-zoom",
  "d3-drag",
  "d3-selection",
  "d3-transition",
  "d3-timer",
  "d3-dispatch",
  "d3-ease",
]);

const XYFLOW_PKGS = new Set([
  "@xyflow/react",
  "@xyflow/system",
  "zustand",
  "classcat",
  "react-compiler-runtime",
]);

const WORLD_MAP_PKGS = new Set([
  "react-simple-maps",
  "topojson-client",
  "d3-geo",
]);

const RECHARTS_PKGS = new Set([
  "recharts",
  "victory-vendor",
  "eventemitter3",
  "tiny-invariant",
  "react-is",
  "@reduxjs/toolkit",
  "redux",
  "react-redux",
  "redux-thunk",
  "reselect",
  "immer",
  "es-toolkit",
  "decimal.js-light",
]);

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    countryFlagsAssetsPlugin(),
    bundleGraphReportPlugin(),
  ],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const pkg = getNodeModulePackage(id);
          if (!pkg) return undefined;
          if (REACT_VENDOR_PKGS.has(pkg)) return "react-vendor";
          if (D3_CORE_PKGS.has(pkg)) return "d3-core";
          if (D3_ZOOM_KIT_PKGS.has(pkg)) return "d3-zoom-kit";
          if (XYFLOW_PKGS.has(pkg)) return "xyflow";
          if (WORLD_MAP_PKGS.has(pkg)) return "world-map";
          if (pkg === "country-flag-icons") return "country-flags";
          if (RECHARTS_PKGS.has(pkg)) return "recharts";
          if (pkg === "react-day-picker" || pkg === "date-fns") {
            return "date-picker";
          }
          if (pkg.startsWith("@tanstack/")) return "tanstack-query";
          if (pkg === "i18next" || pkg === "react-i18next") {
            return "i18n-vendor";
          }
          return undefined;
        },
      },
    },
  },
  server: {
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8787",
        changeOrigin: true,
        ws: true,
      },
      "/_": {
        target: "http://127.0.0.1:8787",
        changeOrigin: true,
      },
      "/sub": {
        target: "http://127.0.0.1:8787",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
