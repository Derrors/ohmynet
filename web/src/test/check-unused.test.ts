import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  analyzeUnused,
  UNUSED_EXPORT_WHITELIST,
} from "../../scripts/check-unused.mjs";

const tempDirs: string[] = [];

function createFixtureProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ohmynet-unused-test-"));
  tempDirs.push(dir);
  const tsconfig = {
    compilerOptions: {
      target: "ES2022",
      module: "ESNext",
      moduleResolution: "bundler",
      jsx: "react-jsx",
      baseUrl: ".",
      paths: {
        "@/*": ["./src/*"],
      },
    },
  };
  fs.writeFileSync(
    path.join(dir, "tsconfig.json"),
    JSON.stringify(tsconfig, null, 2),
  );
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("check-unused reachability guard", () => {
  it("passes on real web workspace with zero dead files or unwhitelisted exports", () => {
    const webRoot = path.resolve(__dirname, "../..");
    const res = analyzeUnused({ webRoot });
    expect(res.unreachableFiles).toEqual([]);
    expect(res.testOnlyFiles).toEqual([]);
    expect(res.unusedExports).toEqual([]);
    expect(res.testOnlyExports).toEqual([]);
    expect(res.invalidWhitelistEntries).toEqual([]);
    expect(res.staleWhitelistEntries).toEqual([]);
    expect(res.hasErrors).toBe(false);
    expect(res.whitelistedCount).toBe(UNUSED_EXPORT_WHITELIST.size);
  });

  it("supports lazy routes, @/* aliases, type-only imports, re-export chains, namespace members, and ambient declarations", () => {
    const dir = createFixtureProject({
      "src/vite-env.d.ts": '/// <reference types="vite/client" />\n',
      "src/test/setup.ts": "export {};\n",
      "src/test/helper.ts": "export const makeMock = () => 1;\n",
      "src/lib/types.ts": "export interface Widget { id: string }\n",
      "src/lib/inner.ts": "export const coreVal = 42;\nexport const starVal = 7;\n",
      "src/lib/reexport.ts":
        'export { coreVal } from "./inner";\nexport * from "./inner";\n',
      "src/lib/ns.ts": "export const usedMember = () => true;\n",
      "src/pages/default-lazy.tsx":
        "export default function DefaultLazy() { return null; }\n",
      "src/pages/named-lazy.tsx":
        "export function NamedLazy() { return null; }\n",
      "src/main.tsx": `
        import { lazy } from "react";
        import type { Widget } from "@/lib/types";
        import { coreVal, starVal } from "@/lib/reexport";
        import * as ns from "@/lib/ns";
        const DefaultLazy = lazy(() => import("@/pages/default-lazy"));
        const NamedLazy = lazy(() =>
          import("@/pages/named-lazy").then((m) => ({ default: m.NamedLazy })),
        );
        const w: Widget = { id: String(coreVal + starVal) };
        void DefaultLazy;
        void NamedLazy;
        void ns.usedMember();
        void w;
      `,
      "src/main.test.ts": `
        import { makeMock } from "./test/helper";
        void makeMock();
      `,
    });

    const res = analyzeUnused({ webRoot: dir, whitelist: new Map() });
    expect(res.hasErrors).toBe(false);
    expect(res.ambientFiles).toEqual(["src/vite-env.d.ts"]);
    expect(res.unreachableFiles).toEqual([]);
    expect(res.testOnlyFiles).toEqual([]);
    expect(res.unusedExports).toEqual([]);
    expect(res.testOnlyExports).toEqual([]);
  });

  it("flags unreachable files, test-only non-test files, unused exports, and test-only exports", () => {
    const dir = createFixtureProject({
      "src/lib/dead-file.ts": "export const dead = 1;\n",
      "src/lib/test-only-file.ts": "export const helper = 2;\n",
      "src/lib/mixed.ts": `
        export const prodUsed = 1;
        export const completelyUnused = 2;
        export const onlyForTests = 3;
        export type UnusedType = { x: number };
      `,
      "src/lib/ns.ts": `
        export const usedProp = 1;
        export const unusedProp = 2;
      `,
      "src/main.tsx": `
        import { prodUsed } from "@/lib/mixed";
        import * as ns from "@/lib/ns";
        void prodUsed;
        void ns.usedProp;
      `,
      "src/lib/mixed.test.ts": `
        import { onlyForTests } from "./mixed";
        import { helper } from "./test-only-file";
        void onlyForTests;
        void helper;
      `,
    });

    const res = analyzeUnused({ webRoot: dir, whitelist: new Map() });
    expect(res.hasErrors).toBe(true);
    expect(res.unreachableFiles).toEqual(["src/lib/dead-file.ts"]);
    expect(res.testOnlyFiles).toEqual(["src/lib/test-only-file.ts"]);
    expect(res.unusedExports.map((e) => `${e.file}::${e.symbol}`)).toEqual([
      "src/lib/mixed.ts::completelyUnused",
      "src/lib/mixed.ts::UnusedType",
      "src/lib/ns.ts::unusedProp",
    ]);
    expect(res.testOnlyExports.map((e) => `${e.file}::${e.symbol}`)).toEqual([
      "src/lib/mixed.ts::onlyForTests",
    ]);
  });

  it("enforces exact non-wildcard whitelist entries and detects stale entries", () => {
    const dir = createFixtureProject({
      "src/lib/mod.ts": `
        export const prodUsed = 1;
        export const allowedHook = 2;
      `,
      "src/main.tsx": `
        import { prodUsed } from "./lib/mod";
        void prodUsed;
      `,
      "src/lib/mod.test.ts": `
        import { allowedHook } from "./mod";
        void allowedHook;
      `,
    });

    // 有效白名单应通过
    const okRes = analyzeUnused({
      webRoot: dir,
      whitelist: new Map([["src/lib/mod.ts::allowedHook", "单测专用钩子"]]),
    });
    expect(okRes.hasErrors).toBe(false);
    expect(okRes.whitelistedCount).toBe(1);

    // 过时条目（已生产使用或不存在）和通配符/空理由必须报错
    const badRes = analyzeUnused({
      webRoot: dir,
      whitelist: new Map([
        ["src/lib/mod.ts::allowedHook", "有效理由"],
        ["src/lib/mod.ts::prodUsed", "已被生产代码消费应报过期"],
        ["src/lib/mod.ts::missingSym", "已删除符号应报过期"],
        ["src/lib/*::anything", "通配符禁止"],
        ["src/lib/mod.ts::emptyReason", "   "],
      ]),
    });
    expect(badRes.hasErrors).toBe(true);
    expect(badRes.staleWhitelistEntries).toEqual([
      "src/lib/mod.ts::missingSym",
      "src/lib/mod.ts::prodUsed",
    ]);
    expect(badRes.invalidWhitelistEntries).toEqual([
      "src/lib/*::anything",
      "src/lib/mod.ts::emptyReason",
    ]);
  });

  it("flags whitelisted test-only export as both stale and unused once its last test consumer is removed", () => {
    const dir = createFixtureProject({
      "src/lib/mod.ts": `
        export const prodUsed = 1;
        export const droppedHook = 2;
      `,
      "src/main.tsx": `
        import { prodUsed } from "./lib/mod";
        void prodUsed;
      `,
      "src/lib/mod.test.ts": `
        import { prodUsed } from "./mod";
        void prodUsed;
      `,
    });

    const res = analyzeUnused({
      webRoot: dir,
      whitelist: new Map([
        ["src/lib/mod.ts::droppedHook", "曾用于单测，但最后一条测试引用已删除"],
      ]),
    });

    expect(res.hasErrors).toBe(true);
    expect(res.staleWhitelistEntries).toEqual(["src/lib/mod.ts::droppedHook"]);
    expect(res.unusedExports.map((e) => `${e.file}::${e.symbol}`)).toEqual([
      "src/lib/mod.ts::droppedHook",
    ]);
    expect(res.testOnlyExports).toEqual([]);
    expect(res.whitelistedCount).toBe(0);
  });

  it("distinguishes runtime module evaluation through re-exports from export symbol liveness", () => {
    // 1. 副作用导入 barrel -> export * from "./setup"：setup.ts 会被求值，不应报不可达
    const okDir = createFixtureProject({
      "src/setup.ts": `
        (globalThis as Record<string, unknown>).__INIT_OK__ = true;
        export {};
      `,
      "src/barrel.ts": 'export * from "./setup";\n',
      "src/main.tsx": 'import "./barrel";\n',
    });
    const okRes = analyzeUnused({ webRoot: okDir, whitelist: new Map() });
    expect(okRes.hasErrors).toBe(false);
    expect(okRes.unreachableFiles).toEqual([]);
    expect(okRes.unusedExports).toEqual([]);

    // 2. 同一条求值链下，setup.ts 中未被任何消费者引用的导出仍必须报 unusedExports；
    //    同时 export type * 不会传播运行时求值边，无消费者的纯类型模块仍报 unreachableFiles。
    const mixedDir = createFixtureProject({
      "src/setup.ts": `
        (globalThis as Record<string, unknown>).__INIT_MIXED__ = true;
        export const unusedHelper = 42;
      `,
      "src/dead-types.ts": "export type DeadType = { id: string };\n",
      "src/barrel.ts": `
        export * from "./setup";
        export type * from "./dead-types";
      `,
      "src/main.tsx": 'import "./barrel";\n',
    });
    const mixedRes = analyzeUnused({ webRoot: mixedDir, whitelist: new Map() });
    expect(mixedRes.hasErrors).toBe(true);
    expect(mixedRes.unreachableFiles).toEqual(["src/dead-types.ts"]);
    expect(mixedRes.unusedExports.map((e) => `${e.file}::${e.symbol}`)).toEqual([
      "src/setup.ts::unusedHelper",
    ]);
  });

  it("traces ambient .d.ts type imports into production reachability without masking unrelated unused exports", () => {
    const okDir = createFixtureProject({
      "src/meta.ts": "export interface Meta { version: string; }\n",
      "src/extra-meta.ts": "export interface ExtraMeta { build: number; }\n",
      "src/env.d.ts": `
        import type { Meta } from "./meta";
        declare global {
          interface Window {
            __APP_META__?: Meta;
            __EXTRA_META__?: import("./extra-meta").ExtraMeta;
          }
        }
        export {};
      `,
      "src/main.tsx": `
        const version = window.__APP_META__?.version;
        const build = window.__EXTRA_META__?.build;
        void version;
        void build;
      `,
    });

    const okRes = analyzeUnused({ webRoot: okDir, whitelist: new Map() });
    expect(okRes.hasErrors).toBe(false);
    expect(okRes.ambientFiles).toEqual(["src/env.d.ts"]);
    expect(okRes.unreachableFiles).toEqual([]);
    expect(okRes.unusedExports).toEqual([]);

    // 同文件中未被 ambient 或生产引用的其他导出仍应报错
    const unusedSiblingDir = createFixtureProject({
      "src/meta.ts": `
        export interface Meta { version: string; }
        export interface UnusedMeta { stale: boolean; }
      `,
      "src/env.d.ts": `
        import type { Meta } from "./meta";
        declare global {
          interface Window {
            __APP_META__?: Meta;
          }
        }
        export {};
      `,
      "src/main.tsx": "void window.__APP_META__?.version;\n",
    });

    const unusedSiblingRes = analyzeUnused({
      webRoot: unusedSiblingDir,
      whitelist: new Map(),
    });
    expect(unusedSiblingRes.hasErrors).toBe(true);
    expect(unusedSiblingRes.unreachableFiles).toEqual([]);
    expect(
      unusedSiblingRes.unusedExports.map((e) => `${e.file}::${e.symbol}`),
    ).toEqual(["src/meta.ts::UnusedMeta"]);
  });
});
