export interface ChartPalette {
  readonly chart1: string;
  readonly chart2: string;
  readonly chart3: string;
  readonly chart4: string;
  readonly chart5: string;
  readonly success: string;
  readonly warning: string;
  readonly danger: string;
  readonly info: string;
  readonly grid: string;
  readonly axis: string;
  /** 10 级有序分类色板：前 5 色严格对齐 --chart-1..5，后 5 色复用设计 token。 */
  readonly series: readonly string[];
}

/**
 * Recharts 的 SVG presentation attribute（stroke/fill/stopColor）对 CSS `var()` 支持不可靠。
 * 本调色板直接提供与 `src/index.css`（`:root` / `.dark`）严格同源的具体 hex/rgba，
 * 由 `chart-palette.test.ts` 进行同源契约校验，防止 CSS 与 JS 漂移。
 */
export const CHART_PALETTES = {
  light: {
    chart1: "#D93A12", // 品牌橙（主序列：下载 / 入站 / 主指标）
    chart2: "#344054", // 墨灰（次序列 / 中性分类）
    chart3: "#0E9384", // 青（上传 / 出站）
    chart4: "#7A5AF8", // 紫（分类 4）
    chart5: "#EAAA08", // 黄（分类 5）
    success: "#12B76A",
    warning: "#B54708",
    danger: "#D92D20",
    info: "#175CD3",
    grid: "#EAECF0",
    axis: "#98A2B3",
    series: [
      "#D93A12",
      "#344054",
      "#0E9384",
      "#7A5AF8",
      "#EAAA08",
      "#175CD3",
      "#12B76A",
      "#B54708",
      "#667085",
      "#D92D20",
    ],
  },
  dark: {
    chart1: "#FF6A45",
    chart2: "#C6CEDD",
    chart3: "#2DD4BF",
    chart4: "#9B8AFB",
    chart5: "#FDB022",
    success: "#31D08A",
    warning: "#F79009",
    danger: "#F97066",
    info: "#5B93FF",
    grid: "rgba(255,255,255,0.08)",
    axis: "#6B7589",
    series: [
      "#FF6A45",
      "#C6CEDD",
      "#2DD4BF",
      "#9B8AFB",
      "#FDB022",
      "#5B93FF",
      "#31D08A",
      "#F79009",
      "#98A2B8",
      "#F97066",
    ],
  },
} as const satisfies Record<"light" | "dark", ChartPalette>;

export function resolveChartPalette(
  resolvedTheme: "light" | "dark" | "system" | string | undefined,
): ChartPalette {
  return resolvedTheme === "dark" ? CHART_PALETTES.dark : CHART_PALETTES.light;
}
