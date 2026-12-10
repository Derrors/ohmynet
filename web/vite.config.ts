import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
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
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
