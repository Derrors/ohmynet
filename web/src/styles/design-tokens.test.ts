import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const INDEX_CSS_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../index.css",
);

function stripComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** 按精确选择器提取第一个对应的花括号块内容，避免跨块串扰。 */
function extractBlock(css: string, selector: string): string {
  const cleaned = stripComments(css);
  const pattern = new RegExp(
    `(?:^|[}\\s;])${escapeRegExp(selector)}\\s*\\{`,
    "m",
  );
  const match = pattern.exec(cleaned);
  if (!match) return "";

  const openIndex = match.index + match[0].length - 1;
  let depth = 0;
  for (let i = openIndex; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return cleaned.slice(openIndex + 1, i);
      }
    }
  }
  return "";
}

function parseVars(block: string): Record<string, string> {
  const vars: Record<string, string> = {};
  const regex = /(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(block)) !== null) {
    vars[match[1].trim()] = match[2].trim();
  }
  return vars;
}

function parsePx(value: string | undefined): number {
  if (!value) return Number.NaN;
  const trimmed = value.trim().toLowerCase();
  if (trimmed.endsWith("rem")) {
    return Number.parseFloat(trimmed.slice(0, -3)) * 16;
  }
  if (trimmed.endsWith("px")) {
    return Number.parseFloat(trimmed.slice(0, -2));
  }
  return Number.NaN;
}

function relativeLuminance(hex: string): number {
  const match = /^#([0-9a-f]{6})$/i.exec(hex.trim());
  if (!match) {
    throw new Error(`Expected 6-digit hex color, got: ${hex}`);
  }
  const intVal = Number.parseInt(match[1], 16);
  const channels = [
    ((intVal >> 16) & 0xff) / 255,
    ((intVal >> 8) & 0xff) / 255,
    (intVal & 0xff) / 255,
  ].map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));

  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

describe("design tokens contract (web/src/index.css)", () => {
  const css = readFileSync(INDEX_CSS_PATH, "utf8");
  const cleanedCss = stripComments(css);
  const lightVars = parseVars(extractBlock(css, ":root"));
  const darkVars = parseVars(extractBlock(css, ".dark"));
  const bodyBlock = extractBlock(css, "body");
  const hoverLiftHoverBlock = extractBlock(css, ".hover-lift:hover");
  const statusOnlineBlock = extractBlock(css, ".status-online");

  it("defines brand core and light/dark primary tokens", () => {
    expect(lightVars["--brand-500"]?.toLowerCase()).toBe("#ff4b1f");
    expect(lightVars["--primary"]?.toLowerCase()).toBe("#d93a12");
    expect(lightVars["--primary-foreground"]?.toLowerCase()).toBe("#ffffff");

    expect(darkVars["--primary"]?.toLowerCase()).toBe("#ff5a33");
    expect(darkVars["--primary-foreground"]?.toLowerCase()).toBe("#1c1009");
  });

  it("defines --faint in light/dark themes and maps --color-faint in @theme", () => {
    const themeBlock = extractBlock(css, "@theme inline");
    const themeVars = parseVars(themeBlock);
    expect(lightVars["--faint"]?.toLowerCase()).toBe("#98a2b3");
    expect(darkVars["--faint"]?.toLowerCase()).toBe("#6b7589");
    expect(themeVars["--color-faint"]).toBe("var(--faint)");
  });

  it("uses 8px radius baseline", () => {
    expect(parsePx(lightVars["--radius"])).toBe(8);
  });

  it("removes decorative radial gradients, dead glass/gradient rules, lift translateY, and status glow", () => {
    expect(bodyBlock).not.toContain("radial-gradient");
    expect(cleanedCss).not.toMatch(/\.glass-card\b/);
    expect(cleanedCss).not.toMatch(/\.gradient-text\b/);
    expect(hoverLiftHoverBlock).not.toContain("translateY");
    expect(statusOnlineBlock).not.toContain("box-shadow");
  });

  it("replaces legacy UniFi blue primary tokens", () => {
    expect(lightVars["--primary"]?.toLowerCase()).not.toBe("#0063ff");
    expect(darkVars["--primary"]?.toLowerCase()).not.toBe("#3b82f6");
    expect(cleanedCss).not.toContain("--color-unifi-");
  });

  it("meets WCAG AA (>= 4.5) contrast for light/dark primary and muted foregrounds", () => {
    // 校验对比度函数本身能拦截亮橙 + 白字（约 3.3:1）回退
    expect(contrastRatio("#FF4B1F", "#FFFFFF")).toBeLessThan(4.5);

    expect(
      contrastRatio(lightVars["--primary"], lightVars["--primary-foreground"]),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(lightVars["--muted-foreground"], lightVars["--background"]),
    ).toBeGreaterThanOrEqual(4.5);

    expect(
      contrastRatio(darkVars["--primary"], darkVars["--primary-foreground"]),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(darkVars["--muted-foreground"], darkVars["--background"]),
    ).toBeGreaterThanOrEqual(4.5);
  });
});
