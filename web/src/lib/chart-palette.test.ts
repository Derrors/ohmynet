import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ThemeProvider, useTheme } from "@/components/providers/theme-provider";
import { CHART_PALETTES, resolveChartPalette } from "./chart-palette";

const HEX_RE = /^#[0-9a-fA-F]{6}$/;
const RGBA_RE = /^rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*[\d.]+\s*\)$/;

function extractCssBlockVars(css: string, selector: ":root" | ".dark") {
  const escaped = selector.replace(".", "\\.");
  const re = new RegExp(`${escaped}\\s*\\{([\\s\\S]*?)\\n\\}`, "m");
  const match = css.match(re);
  if (!match) {
    throw new Error(`Could not find ${selector} block in index.css`);
  }
  const vars = new Map<string, string>();
  for (const line of match[1].split("\n")) {
    const m = line.match(/^\s*(--[a-z0-9-]+)\s*:\s*([^;]+);/i);
    if (m) {
      vars.set(m[1].toLowerCase(), m[2].trim().toLowerCase());
    }
  }
  return vars;
}

function PaletteProbe() {
  const { resolvedTheme, setTheme } = useTheme();
  const palette = resolveChartPalette(resolvedTheme);
  return createElement(
    "div",
    null,
    createElement("span", { "data-testid": "chart1" }, palette.chart1),
    createElement("span", { "data-testid": "chart3" }, palette.chart3),
    createElement("span", { "data-testid": "grid" }, palette.grid),
    createElement(
      "button",
      { type: "button", onClick: () => setTheme("dark") },
      "to-dark",
    ),
    createElement(
      "button",
      { type: "button", onClick: () => setTheme("light") },
      "to-light",
    ),
  );
}

describe("chart-palette", () => {
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
    document.documentElement.className = "";
  });

  it("exposes valid hex/rgba values and distinct light/dark chart sequences", () => {
    for (const mode of ["light", "dark"] as const) {
      const palette = CHART_PALETTES[mode];
      const scalarKeys = [
        "chart1",
        "chart2",
        "chart3",
        "chart4",
        "chart5",
        "success",
        "warning",
        "danger",
        "info",
        "grid",
        "axis",
      ] as const;
      for (const key of scalarKeys) {
        const val = palette[key];
        expect(
          HEX_RE.test(val) || RGBA_RE.test(val),
          `${mode}.${key}=${val} should be hex or rgba`,
        ).toBe(true);
      }
      expect(palette.series.length).toBeGreaterThanOrEqual(10);
      for (const c of palette.series) {
        expect(HEX_RE.test(c), `${mode}.series item ${c}`).toBe(true);
      }
      expect(palette.series.slice(0, 5)).toEqual([
        palette.chart1,
        palette.chart2,
        palette.chart3,
        palette.chart4,
        palette.chart5,
      ]);
    }

    const lightSeq = [
      CHART_PALETTES.light.chart1,
      CHART_PALETTES.light.chart2,
      CHART_PALETTES.light.chart3,
      CHART_PALETTES.light.chart4,
      CHART_PALETTES.light.chart5,
    ];
    const darkSeq = [
      CHART_PALETTES.dark.chart1,
      CHART_PALETTES.dark.chart2,
      CHART_PALETTES.dark.chart3,
      CHART_PALETTES.dark.chart4,
      CHART_PALETTES.dark.chart5,
    ];
    expect(lightSeq).not.toEqual(darkSeq);
  });

  it("stays strictly in sync with :root and .dark tokens in index.css", () => {
    const cssPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../index.css",
    );
    const css = fs.readFileSync(cssPath, "utf8");
    const rootVars = extractCssBlockVars(css, ":root");
    const darkVars = extractCssBlockVars(css, ".dark");

    const tokenMapping = [
      ["--chart-1", "chart1"],
      ["--chart-2", "chart2"],
      ["--chart-3", "chart3"],
      ["--chart-4", "chart4"],
      ["--chart-5", "chart5"],
      ["--success", "success"],
      ["--warning", "warning"],
      ["--destructive", "danger"],
      ["--info", "info"],
      ["--faint", "axis"],
    ] as const;

    for (const [cssVar, paletteKey] of tokenMapping) {
      expect(
        CHART_PALETTES.light[paletteKey].toLowerCase(),
        `light.${paletteKey} must match :root ${cssVar}`,
      ).toBe(rootVars.get(cssVar));
      expect(
        CHART_PALETTES.dark[paletteKey].toLowerCase(),
        `dark.${paletteKey} must match .dark ${cssVar}`,
      ).toBe(darkVars.get(cssVar));
    }
  });

  it("resolves dark palette only for 'dark' and falls back to light otherwise", () => {
    expect(resolveChartPalette("dark")).toBe(CHART_PALETTES.dark);
    expect(resolveChartPalette("light")).toBe(CHART_PALETTES.light);
    expect(resolveChartPalette("system")).toBe(CHART_PALETTES.light);
    expect(resolveChartPalette(undefined)).toBe(CHART_PALETTES.light);
    expect(resolveChartPalette("unexpected")).toBe(CHART_PALETTES.light);
  });

  it("reactively updates chart palette when ThemeProvider switches light <-> dark", async () => {
    const user = userEvent.setup();
    render(
      createElement(ThemeProvider, {
        defaultTheme: "light",
        children: createElement(PaletteProbe),
      }),
    );

    expect(screen.getByTestId("chart1")).toHaveTextContent(
      CHART_PALETTES.light.chart1,
    );
    expect(screen.getByTestId("chart3")).toHaveTextContent(
      CHART_PALETTES.light.chart3,
    );

    await user.click(screen.getByText("to-dark"));
    expect(screen.getByTestId("chart1")).toHaveTextContent(
      CHART_PALETTES.dark.chart1,
    );
    expect(screen.getByTestId("chart3")).toHaveTextContent(
      CHART_PALETTES.dark.chart3,
    );

    await user.click(screen.getByText("to-light"));
    expect(screen.getByTestId("chart1")).toHaveTextContent(
      CHART_PALETTES.light.chart1,
    );
  });
});
