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
    __dirname,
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
        : path.resolve(__dirname, "dist/flags");
      fs.mkdirSync(outDir, { recursive: true });
      for (const name of fs.readdirSync(srcDir)) {
        if (!name.endsWith(".svg")) continue;
        fs.copyFileSync(path.join(srcDir, name), path.join(outDir, name));
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), countryFlagsAssetsPlugin()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          if (id.includes("@xyflow/")) return "xyflow";
          if (
            id.includes("react-simple-maps") ||
            id.includes("topojson-client") ||
            id.includes("d3-geo")
          ) {
            return "world-map";
          }
          if (
            id.includes("d3-zoom") ||
            id.includes("d3-drag") ||
            id.includes("d3-selection") ||
            id.includes("d3-transition")
          ) {
            return "d3-zoom-kit";
          }
          if (id.includes("country-flag-icons")) return "country-flags";
          if (
            id.includes("/recharts/") ||
            id.includes("/victory-vendor/") ||
            id.includes("/@reduxjs/toolkit/") ||
            id.includes("/redux/") ||
            id.includes("/reselect/") ||
            id.includes("/immer/") ||
            id.includes("/es-toolkit/")
          ) {
            return "recharts";
          }
          if (
            id.includes("/framer-motion/") ||
            id.includes("/motion-dom/") ||
            id.includes("/motion-utils/")
          ) {
            return "framer-motion";
          }
          if (
            id.includes("/react-day-picker/") ||
            id.includes("/date-fns/")
          ) {
            return "date-picker";
          }
          if (
            id.includes("/react/") ||
            id.includes("/react-dom/") ||
            id.includes("/react-router") ||
            id.includes("/scheduler/")
          ) {
            return "react-vendor";
          }
          if (id.includes("/@tanstack/")) return "tanstack-query";
          if (id.includes("/i18next/") || id.includes("/react-i18next/")) {
            return "i18n-vendor";
          }
          if (id.includes("/@radix-ui/") || id.includes("/radix-ui/")) {
            return "radix-ui";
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
