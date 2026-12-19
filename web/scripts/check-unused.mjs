#!/usr/bin/env node
/**
 * 离线前端可达性与死代码守卫（基于 TypeScript 编译器 AST 与模块解析）：
 * 1. 从真实入口（src/main.tsx、测试文件与 Vitest setup、环境声明 *.d.ts）出发，
 *    解析 tsconfig.json 的 @/* 别名、静态/动态 import、type-only import、namespace import 与 re-export；
 * 2. 区分生产可达与仅测试可达，报告：
 *    - 生产与测试均不可达的死文件（unreachableFiles）；
 *    - 仅测试可达的业务文件（testOnlyFiles）；
 *    - 生产可达文件中完全未被引用的导出（unusedExports）；
 *    - 生产可达文件中仅被测试引用的导出（testOnlyExports）；
 * 3. 白名单必须按 "<相对路径>::<导出名>" 逐项登记并附非空理由，禁止目录/通配符豁免，
 *    并自动校验过期白名单条目（staleWhitelistEntries）。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultWebRoot = path.resolve(__dirname, "..");

/**
 * 逐项白名单：键为 "<相对于 web/ 的 POSIX 路径>::<导出符号名>"，值为保留理由。
 * 严禁使用目录前缀或通配符；若符号已删除或已被生产代码引用，守卫会按过时条目报错。
 */
export const UNUSED_EXPORT_WHITELIST = new Map([
  [
    "src/lib/hooks/use-favicon.ts::clearFaviconMemoryCache",
    "测试隔离钩子：重置模块级 LRU 正/负缓存与配置代次，避免用例间共享内存缓存状态",
  ],
  [
    "src/lib/hooks/use-favicon.ts::fetchFaviconDataURL",
    "缓存引擎单测入口：直接验证 200 条 LRU 淘汰、60s 失败 TTL、429/5xx 不缓存与 409/响应头不匹配丢弃",
  ],
  [
    "src/lib/hooks/use-favicon.ts::useFaviconConfig",
    "只读配置轮询单测入口：在测试探针中观察 cache_clear_pending 轮询与收敛状态",
  ],
  [
    "src/lib/hooks/use-traffic-ws.ts::computeReconnectDelayMs",
    "退避算法单测入口：注入确定性 RNG 校验满抖动指数退避边界与上限",
  ],
]);

function toPosixRel(rootDir, absPath) {
  return path.relative(rootDir, absPath).split(path.sep).join("/");
}

function isTestFileRel(relPath) {
  return /\.(test|spec)\.(ts|tsx)$/.test(relPath);
}

function isAmbientFileRel(relPath) {
  return relPath.endsWith(".d.ts") || relPath.endsWith(".d.mts");
}

function collectTsFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTsFiles(full, out);
    } else if (/\.(ts|tsx|d\.mts)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out.sort();
}

function loadCompilerOptions(webRoot) {
  const tsconfigPath = path.join(webRoot, "tsconfig.json");
  if (fs.existsSync(tsconfigPath)) {
    const readRes = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (!readRes.error) {
      const parsed = ts.parseJsonConfigFileContent(
        readRes.config,
        ts.sys,
        webRoot,
      );
      return parsed.options;
    }
  }
  return {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.ReactJSX,
    baseUrl: webRoot,
    paths: { "@/*": ["./src/*"] },
  };
}

function resolveInternalModule(specifier, containingFile, compilerOptions, srcRoot) {
  if (!specifier || typeof specifier !== "string") return null;
  const resolved = ts.resolveModuleName(
    specifier,
    containingFile,
    compilerOptions,
    ts.sys,
  );
  const fileName = resolved.resolvedModule?.resolvedFileName;
  if (!fileName) return null;
  const normalized = path.resolve(fileName);
  const relToSrc = path.relative(srcRoot, normalized);
  if (relToSrc.startsWith("..") || path.isAbsolute(relToSrc)) {
    return null;
  }
  if (!/\.(ts|tsx)$/.test(normalized) || normalized.endsWith(".d.ts")) {
    return null;
  }
  return normalized;
}

function hasExportModifier(node) {
  return Boolean(
    node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword),
  );
}

function hasDefaultModifier(node) {
  return Boolean(
    node.modifiers?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword),
  );
}

function collectBindingNames(nameNode, out = []) {
  if (ts.isIdentifier(nameNode)) {
    out.push(nameNode.text);
  } else if (
    ts.isObjectBindingPattern(nameNode) ||
    ts.isArrayBindingPattern(nameNode)
  ) {
    for (const elem of nameNode.elements) {
      if (ts.isBindingElement(elem)) {
        collectBindingNames(elem.name, out);
      }
    }
  }
  return out;
}

function getLine(sf, node) {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

/**
 * 扫描某个标识符（例如 namespace import `ns` 或动态 import 回调参数 `m`）在给定子树中的属性访问。
 * 若该标识符被直接作为整体传递/展开/索引变量，返回 { wildcard: true }；
 * 否则返回精确访问到的属性名集合。
 */
function collectMemberAccesses(rootNode, targetIdentName, declIdentifierNode) {
  const members = new Set();
  let wildcard = false;

  function visit(node) {
    if (wildcard) return;

    // 跳过重新绑定了同名局部变量的块/函数参数作用域
    if (
      node !== rootNode &&
      (ts.isFunctionLike(node) || ts.isCatchClause(node)) &&
      declaresLocalName(node, targetIdentName)
    ) {
      return;
    }

    if (ts.isIdentifier(node) && node.text === targetIdentName) {
      if (node === declIdentifierNode) return;
      const parent = node.parent;
      if (!parent) return;

      // 忽略属性名/类型成员名/导入导出别名位置（不是对该绑定的引用）
      if (
        (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
        (ts.isQualifiedName(parent) && parent.right === node) ||
        (ts.isPropertyAssignment(parent) && parent.name === node) ||
        (ts.isPropertySignature(parent) && parent.name === node) ||
        (ts.isMethodDeclaration(parent) && parent.name === node) ||
        (ts.isMethodSignature(parent) && parent.name === node) ||
        (ts.isBindingElement(parent) && parent.propertyName === node) ||
        (ts.isImportSpecifier(parent) &&
          (parent.propertyName === node || parent.name === node)) ||
        (ts.isNamespaceImport(parent) && parent.name === node) ||
        (ts.isImportClause(parent) && parent.name === node) ||
        (ts.isExportSpecifier(parent) && parent.name === node && parent.propertyName) ||
        (ts.isParameter(parent) && parent.name === node) ||
        (ts.isVariableDeclaration(parent) && parent.name === node) ||
        (ts.isFunctionDeclaration(parent) && parent.name === node) ||
        (ts.isTypeAliasDeclaration(parent) && parent.name === node) ||
        (ts.isInterfaceDeclaration(parent) && parent.name === node)
      ) {
        return;
      }

      if (ts.isPropertyAccessExpression(parent) && parent.expression === node) {
        members.add(parent.name.text);
        return;
      }
      if (ts.isQualifiedName(parent) && parent.left === node) {
        members.add(parent.right.text);
        return;
      }
      if (
        ts.isElementAccessExpression(parent) &&
        parent.expression === node &&
        parent.argumentExpression &&
        ts.isStringLiteralLike(parent.argumentExpression)
      ) {
        members.add(parent.argumentExpression.text);
        return;
      }

      // 识别测试中的 vi.spyOn(ns, "exportName")，精确记录被 spy 的符号而非退化为 "*"
      if (
        ts.isCallExpression(parent) &&
        parent.arguments[0] === node &&
        parent.arguments[1] &&
        ts.isStringLiteralLike(parent.arguments[1]) &&
        ((ts.isPropertyAccessExpression(parent.expression) &&
          parent.expression.name.text === "spyOn") ||
          (ts.isIdentifier(parent.expression) &&
            parent.expression.text === "spyOn"))
      ) {
        members.add(parent.arguments[1].text);
        return;
      }

      // 其他任意用法（整体传参、展开、动态键索引等）保守视为使用全部导出
      wildcard = true;
      return;
    }

    ts.forEachChild(node, visit);
  }

  visit(rootNode);
  return { wildcard, members };
}

function declaresLocalName(node, name) {
  if (ts.isCatchClause(node)) {
    return (
      node.variableDeclaration &&
      collectBindingNames(node.variableDeclaration.name).includes(name)
    );
  }
  if (ts.isFunctionLike(node)) {
    for (const p of node.parameters) {
      if (collectBindingNames(p.name).includes(name)) return true;
    }
  }
  return false;
}

function unwrapParens(node) {
  let cur = node;
  while (cur && ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

/**
 * 推断动态 import("./mod") 所消费的符号集合。
 */
function inferDynamicImportSymbols(callExpr) {
  // 场景 1：import("./mod").then((m) => ...)
  let parent = callExpr.parent;
  while (parent && ts.isParenthesizedExpression(parent)) {
    parent = parent.parent;
  }
  if (
    parent &&
    ts.isPropertyAccessExpression(parent) &&
    parent.name.text === "then" &&
    parent.parent &&
    ts.isCallExpression(parent.parent)
  ) {
    const thenCall = parent.parent;
    const cb = thenCall.arguments[0];
    if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
      const firstParam = cb.parameters[0];
      if (!firstParam) return new Set();
      if (ts.isObjectBindingPattern(firstParam.name)) {
        const syms = new Set();
        for (const el of firstParam.name.elements) {
          if (ts.isBindingElement(el)) {
            if (el.dotDotDotToken) return new Set(["*"]);
            const prop = el.propertyName
              ? ts.isIdentifier(el.propertyName) ||
                ts.isStringLiteralLike(el.propertyName)
                ? el.propertyName.text
                : null
              : ts.isIdentifier(el.name)
                ? el.name.text
                : null;
            if (prop) syms.add(prop);
          }
        }
        return syms;
      }
      if (ts.isIdentifier(firstParam.name)) {
        const res = collectMemberAccesses(cb.body, firstParam.name.text, firstParam.name);
        return res.wildcard ? new Set(["*"]) : res.members;
      }
    }
    return new Set(["*"]);
  }

  // 场景 2：await import("./mod")
  if (parent && ts.isAwaitExpression(parent)) {
    const awaitParent = parent.parent;
    if (awaitParent && ts.isVariableDeclaration(awaitParent)) {
      if (ts.isObjectBindingPattern(awaitParent.name)) {
        const syms = new Set();
        for (const el of awaitParent.name.elements) {
          if (ts.isBindingElement(el)) {
            if (el.dotDotDotToken) return new Set(["*"]);
            const prop = el.propertyName
              ? ts.isIdentifier(el.propertyName) ||
                ts.isStringLiteralLike(el.propertyName)
                ? el.propertyName.text
                : null
              : ts.isIdentifier(el.name)
                ? el.name.text
                : null;
            if (prop) syms.add(prop);
          }
        }
        return syms;
      }
      if (ts.isIdentifier(awaitParent.name)) {
        // 查找包围块
        let scope = awaitParent.parent;
        while (
          scope &&
          !ts.isBlock(scope) &&
          !ts.isSourceFile(scope)
        ) {
          scope = scope.parent;
        }
        if (scope) {
          const res = collectMemberAccesses(
            scope,
            awaitParent.name.text,
            awaitParent.name,
          );
          return res.wildcard ? new Set(["*"]) : res.members;
        }
      }
    }
    if (awaitParent && ts.isExpressionStatement(awaitParent)) {
      return new Set();
    }
    return new Set(["*"]);
  }

  // 场景 3：React.lazy(() => import("./page")) / lazy(() => import("./page"))
  if (parent && (ts.isArrowFunction(parent) || ts.isReturnStatement(parent))) {
    let fnNode = parent;
    if (ts.isReturnStatement(parent)) {
      let p = parent.parent;
      while (p && !ts.isFunctionLike(p)) p = p.parent;
      fnNode = p;
    }
    if (fnNode && fnNode.parent && ts.isCallExpression(fnNode.parent)) {
      const callee = unwrapParens(fnNode.parent.expression);
      const isLazy =
        (ts.isIdentifier(callee) && callee.text === "lazy") ||
        (ts.isPropertyAccessExpression(callee) && callee.name.text === "lazy");
      if (isLazy) {
        return new Set(["default"]);
      }
    }
  }

  // 场景 4：纯副作用 void import("./mod") / import("./mod");
  if (
    parent &&
    (ts.isExpressionStatement(parent) || ts.isVoidExpression(parent))
  ) {
    return new Set();
  }

  return new Set(["*"]);
}

function parseModuleInfo(absPath, webRoot, srcRoot, compilerOptions) {
  const text = fs.readFileSync(absPath, "utf8");
  const scriptKind = absPath.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(
    absPath,
    text,
    ts.ScriptTarget.ES2022,
    true,
    scriptKind,
  );

  /** @type {Map<string, { name: string, line: number, isTypeOnly: boolean, reExportTarget?: { target: string, origName: string } }>} */
  const exportsMap = new Map();
  /** @type {Array<{ target: string, symbols: Set<string>, kind: string, evaluatesTarget: boolean }>} */
  const imports = [];
  /** @type {Array<{ target: string }>} */
  const starReExports = [];

  function addImport(specifier, symbols, kind, evaluatesTarget) {
    const target = resolveInternalModule(
      specifier,
      absPath,
      compilerOptions,
      srcRoot,
    );
    if (!target) return null;
    imports.push({
      target,
      symbols: new Set(symbols),
      kind,
      evaluatesTarget,
    });
    return target;
  }

  function recordImportDeclaration(stmt, scopeNode) {
    if (!ts.isStringLiteral(stmt.moduleSpecifier)) return;
    const spec = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (!clause) {
      // 副作用导入 import "./mod"
      addImport(spec, [], "side-effect", true);
      return;
    }
    const syms = new Set();
    let hasValueBinding = false;
    if (clause.name) {
      syms.add("default");
      if (!clause.isTypeOnly) hasValueBinding = true;
    }
    const bindings = clause.namedBindings;
    if (bindings) {
      if (ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          syms.add(el.propertyName ? el.propertyName.text : el.name.text);
          if (!clause.isTypeOnly && !el.isTypeOnly) {
            hasValueBinding = true;
          }
        }
      } else if (ts.isNamespaceImport(bindings)) {
        if (!clause.isTypeOnly) hasValueBinding = true;
        const access = collectMemberAccesses(
          scopeNode,
          bindings.name.text,
          bindings.name,
        );
        if (access.wildcard) {
          syms.add("*");
        } else {
          for (const m of access.members) syms.add(m);
        }
      }
    }
    const isPureTypeImport = clause.isTypeOnly || !hasValueBinding;
    addImport(
      spec,
      syms,
      isPureTypeImport ? "import-type" : "import",
      !isPureTypeImport,
    );
  }

  function addExport(name, node, isTypeOnly, reExportTarget = undefined) {
    if (!exportsMap.has(name)) {
      exportsMap.set(name, {
        name,
        line: getLine(sf, node),
        isTypeOnly,
        reExportTarget,
      });
    }
  }

  for (const stmt of sf.statements) {
    // 1. 静态 import
    if (ts.isImportDeclaration(stmt)) {
      recordImportDeclaration(stmt, sf);
      continue;
    }

    // 2. export ... from "./mod" 或 export { a, b }
    if (ts.isExportDeclaration(stmt)) {
      const spec =
        stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
          ? stmt.moduleSpecifier.text
          : null;
      const target = spec
        ? resolveInternalModule(spec, absPath, compilerOptions, srcRoot)
        : null;

      if (!stmt.exportClause) {
        // export * from "./mod"
        if (target) {
          starReExports.push({ target });
          // 区分运行时模块求值边与符号消费：仅当非 type-only 且当前模块被求值时传播模块求值，
          // 具体导出符号仍由下游消费者按需沿 starReExports 传播。
          imports.push({
            target,
            symbols: new Set(),
            kind: "export-star",
            evaluatesTarget: !stmt.isTypeOnly,
          });
        }
      } else if (ts.isNamespaceExport(stmt.exportClause)) {
        // export * as ns from "./mod"
        const nsName = stmt.exportClause.name.text;
        addExport(
          nsName,
          stmt.exportClause,
          stmt.isTypeOnly,
          target ? { target, origName: "*" } : undefined,
        );
        if (target) {
          imports.push({
            target,
            symbols: new Set(),
            kind: "export-ns",
            evaluatesTarget: !stmt.isTypeOnly,
          });
        }
      } else if (ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          const exportedName = el.name.text;
          const origName = el.propertyName ? el.propertyName.text : el.name.text;
          addExport(
            exportedName,
            el,
            stmt.isTypeOnly || el.isTypeOnly,
            target ? { target, origName } : undefined,
          );
        }
        if (target) {
          const hasRuntimeReExport =
            !stmt.isTypeOnly &&
            (stmt.exportClause.elements.length === 0 ||
              stmt.exportClause.elements.some((el) => !el.isTypeOnly));
          imports.push({
            target,
            symbols: new Set(),
            kind: "re-export",
            evaluatesTarget: hasRuntimeReExport,
          });
        }
      }
      continue;
    }

    // 3. export default ...
    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      addExport("default", stmt, false);
      continue;
    }

    // 4. export declaration statements
    if (hasExportModifier(stmt)) {
      if (hasDefaultModifier(stmt)) {
        addExport("default", stmt, false);
      } else if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          for (const name of collectBindingNames(decl.name)) {
            addExport(name, decl, false);
          }
        }
      } else if (
        ts.isFunctionDeclaration(stmt) ||
        ts.isClassDeclaration(stmt) ||
        ts.isEnumDeclaration(stmt)
      ) {
        if (stmt.name) {
          addExport(stmt.name.text, stmt, false);
        }
      } else if (
        ts.isInterfaceDeclaration(stmt) ||
        ts.isTypeAliasDeclaration(stmt)
      ) {
        addExport(stmt.name.text, stmt, true);
      } else if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
        addExport(stmt.name.text, stmt, false);
      }
    }
  }

  // 扫描 AST 中的动态 import()、import("./mod").Type 以及 declare module 块内 import
  function visitExpr(node) {
    if (ts.isModuleBlock(node)) {
      for (const stmt of node.statements) {
        if (ts.isImportDeclaration(stmt)) {
          recordImportDeclaration(stmt, node);
        }
      }
    }
    if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length >= 1 &&
      ts.isStringLiteralLike(node.arguments[0])
    ) {
      const syms = inferDynamicImportSymbols(node);
      addImport(node.arguments[0].text, syms, "dynamic-import", true);
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument) &&
      ts.isStringLiteral(node.argument.literal)
    ) {
      const spec = node.argument.literal.text;
      let sym = "*";
      if (node.qualifier) {
        if (ts.isIdentifier(node.qualifier)) {
          sym = node.qualifier.text;
        } else if (ts.isQualifiedName(node.qualifier)) {
          let left = node.qualifier.left;
          while (ts.isQualifiedName(left)) left = left.left;
          if (ts.isIdentifier(left)) sym = left.text;
        }
      }
      addImport(spec, [sym], "import-type-node", false);
    }
    ts.forEachChild(node, visitExpr);
  }
  visitExpr(sf);

  return {
    absPath,
    relPath: toPosixRel(webRoot, absPath),
    exports: exportsMap,
    imports,
    starReExports,
  };
}

/**
 * 在解析后的模块图上执行从指定入口集合出发的按需可达性分析。
 * 区分：
 * - reachableFiles：类型或运行时可达的模块集合（含 ambient 类型入口引用的目标模块）；
 * - evaluatedFiles：在运行时会被实际求值的模块集合（仅沿非 type-only 边传播，
 *   可让 `export * from "./setup"` 这类副作用求值链标记目标文件可达，但不将其导出标记为已使用）；
 * - usedSymbols：被真实消费者按需消费的导出符号集合。
 */
function traceReachability(evaluatedEntries, modules, typeOnlyEntries = []) {
  const reachableFiles = new Set();
  const evaluatedFiles = new Set();
  /** @type {Map<string, Set<string>>} */
  const usedSymbols = new Map();
  const fileQueue = [];
  const evalQueue = [];
  /** @type {Array<{ file: string, symbol: string }>} */
  const symbolQueue = [];

  function markFile(absPath) {
    if (!modules.has(absPath) || reachableFiles.has(absPath)) return;
    reachableFiles.add(absPath);
    fileQueue.push(absPath);
  }

  function markEvaluated(absPath) {
    if (!modules.has(absPath)) return;
    markFile(absPath);
    if (evaluatedFiles.has(absPath)) return;
    evaluatedFiles.add(absPath);
    evalQueue.push(absPath);
  }

  function markSymbol(absPath, symbol) {
    if (!modules.has(absPath)) return;
    markFile(absPath);
    let set = usedSymbols.get(absPath);
    if (!set) {
      set = new Set();
      usedSymbols.set(absPath, set);
    }
    if (set.has(symbol)) return;
    set.add(symbol);
    symbolQueue.push({ file: absPath, symbol });
  }

  for (const entry of evaluatedEntries) {
    markEvaluated(entry);
  }
  for (const entry of typeOnlyEntries) {
    markFile(entry);
  }

  while (
    fileQueue.length > 0 ||
    evalQueue.length > 0 ||
    symbolQueue.length > 0
  ) {
    while (fileQueue.length > 0) {
      const curr = fileQueue.shift();
      const mod = modules.get(curr);
      if (!mod) continue;
      const isEval = evaluatedFiles.has(curr);
      for (const imp of mod.imports) {
        // re-export 语句本身不提前拉活源文件的具体符号，只由真实消费者按需驱动；
        // 其模块求值边在 evalQueue 中仅当当前模块会被求值且为非 type-only 时传播。
        if (
          imp.kind === "re-export" ||
          imp.kind === "export-star" ||
          imp.kind === "export-ns"
        ) {
          continue;
        }
        if (imp.kind === "side-effect" && !isEval) {
          continue;
        }
        markFile(imp.target);
        if (isEval && imp.evaluatesTarget) {
          markEvaluated(imp.target);
        }
        for (const sym of imp.symbols) {
          markSymbol(imp.target, sym);
        }
      }
    }

    while (evalQueue.length > 0) {
      const curr = evalQueue.shift();
      const mod = modules.get(curr);
      if (!mod) continue;
      for (const imp of mod.imports) {
        if (!imp.evaluatesTarget) continue;
        // 运行时求值边（含非 type-only 的 side-effect / import / dynamic-import / re-export / export *）：
        // 仅将目标模块记为已求值（可达），绝不将目标模块的导出符号标记为已使用。
        markEvaluated(imp.target);
      }
    }

    while (symbolQueue.length > 0) {
      const { file, symbol } = symbolQueue.shift();
      const mod = modules.get(file);
      if (!mod) continue;

      if (symbol === "*") {
        for (const exp of mod.exports.values()) {
          markSymbol(file, exp.name);
        }
        for (const star of mod.starReExports) {
          markSymbol(star.target, "*");
        }
        continue;
      }

      const exp = mod.exports.get(symbol);
      if (exp) {
        if (exp.reExportTarget) {
          markSymbol(exp.reExportTarget.target, exp.reExportTarget.origName);
        }
      } else {
        // 通过 export * from 链继续定位声明该符号的目标模块
        for (const star of mod.starReExports) {
          const targetMod = modules.get(star.target);
          if (targetMod && hasExportThroughStar(targetMod, symbol, modules, new Set())) {
            markSymbol(star.target, symbol);
          }
        }
      }
    }
  }

  return { reachableFiles, evaluatedFiles, usedSymbols };
}

function hasExportThroughStar(mod, symbol, modules, seen) {
  if (seen.has(mod.absPath)) return false;
  seen.add(mod.absPath);
  if (mod.exports.has(symbol)) return true;
  for (const star of mod.starReExports) {
    const next = modules.get(star.target);
    if (next && hasExportThroughStar(next, symbol, modules, seen)) {
      return true;
    }
  }
  return false;
}

export function analyzeUnused(options = {}) {
  const webRoot = path.resolve(options.webRoot ?? defaultWebRoot);
  const srcRoot = path.join(webRoot, "src");
  const whitelist = options.whitelist ?? UNUSED_EXPORT_WHITELIST;
  const compilerOptions = loadCompilerOptions(webRoot);

  const allFiles = collectTsFiles(srcRoot);
  const ambientFiles = [];
  const prodAmbientEntries = [];
  const testAmbientEntries = [];
  const testEntries = [];
  const sourceFiles = [];

  const configuredProdEntries = (options.prodEntries ?? ["src/main.tsx"]).map(
    (p) => path.resolve(webRoot, p),
  );
  const configuredTestSetup = (
    options.testSetupFiles ?? ["src/test/setup.ts"]
  ).map((p) => path.resolve(webRoot, p));
  const testSetupSet = new Set(configuredTestSetup);

  for (const absPath of allFiles) {
    const rel = toPosixRel(webRoot, absPath);
    if (isAmbientFileRel(rel)) {
      ambientFiles.push(rel);
      if (rel.startsWith("src/test/")) {
        testAmbientEntries.push(absPath);
      } else {
        prodAmbientEntries.push(absPath);
      }
      continue;
    }
    sourceFiles.push(absPath);
    if (isTestFileRel(rel) || testSetupSet.has(absPath)) {
      testEntries.push(absPath);
    }
  }

  /** @type {Map<string, ReturnType<typeof parseModuleInfo>>} */
  const modules = new Map();
  for (const absPath of [
    ...sourceFiles,
    ...prodAmbientEntries,
    ...testAmbientEntries,
  ]) {
    modules.set(
      absPath,
      parseModuleInfo(absPath, webRoot, srcRoot, compilerOptions),
    );
  }

  // 可选把 vite.config.ts 也作为配置入口（若其导入了 src/ 文件）
  const viteConfigPath = path.join(webRoot, "vite.config.ts");
  const extraProdEntries = [...configuredProdEntries];
  if (fs.existsSync(viteConfigPath)) {
    modules.set(
      viteConfigPath,
      parseModuleInfo(viteConfigPath, webRoot, srcRoot, compilerOptions),
    );
    extraProdEntries.push(viteConfigPath);
  }

  const prod = traceReachability(
    extraProdEntries,
    modules,
    prodAmbientEntries,
  );
  const test = traceReachability(testEntries, modules, testAmbientEntries);

  const testEntrySet = new Set(testEntries);
  const prodEntrySet = new Set(extraProdEntries);

  const unreachableFiles = [];
  const testOnlyFiles = [];
  const unusedExports = [];
  const testOnlyExports = [];
  const usedWhitelistKeys = new Set();
  const invalidWhitelistEntries = [];

  for (const [key, reason] of whitelist.entries()) {
    if (
      !key.includes("::") ||
      key.includes("*") ||
      typeof reason !== "string" ||
      reason.trim().length === 0
    ) {
      invalidWhitelistEntries.push(key);
    }
  }

  for (const absPath of sourceFiles) {
    const mod = modules.get(absPath);
    const rel = mod.relPath;
    if (testEntrySet.has(absPath)) continue;

    const isTestHelperDir = rel.startsWith("src/test/");
    const inProd = prod.reachableFiles.has(absPath);
    const inTest = test.reachableFiles.has(absPath);

    if (!inProd) {
      if (isTestHelperDir && inTest) {
        // src/test/ 下被测试引用的辅助模块是合法测试工具
        continue;
      }
      if (inTest) {
        testOnlyFiles.push(rel);
      } else {
        unreachableFiles.push(rel);
      }
      continue;
    }

    // 生产可达文件：逐个检查导出符号
    const prodSyms = prod.usedSymbols.get(absPath) ?? new Set();
    const testSyms = test.usedSymbols.get(absPath) ?? new Set();
    const isProdAllUsed = prodSyms.has("*");

    for (const exp of mod.exports.values()) {
      if (isProdAllUsed || prodSyms.has(exp.name)) {
        continue;
      }
      // 入口文件通常不对外导出，若存在未使用导出同样报错
      if (prodEntrySet.has(absPath) && exp.name === "default") {
        continue;
      }
      const isTestUsed = testSyms.has("*") || testSyms.has(exp.name);
      const wlKey = `${rel}::${exp.name}`;
      if (isTestUsed && whitelist.has(wlKey)) {
        usedWhitelistKeys.add(wlKey);
        continue;
      }
      const entry = {
        file: rel,
        symbol: exp.name,
        line: exp.line,
        isTypeOnly: exp.isTypeOnly,
      };
      if (isTestUsed) {
        testOnlyExports.push(entry);
      } else {
        unusedExports.push(entry);
      }
    }
  }

  const staleWhitelistEntries = [];
  for (const key of whitelist.keys()) {
    if (!usedWhitelistKeys.has(key) && !invalidWhitelistEntries.includes(key)) {
      staleWhitelistEntries.push(key);
    }
  }

  const hasErrors =
    unreachableFiles.length > 0 ||
    testOnlyFiles.length > 0 ||
    unusedExports.length > 0 ||
    testOnlyExports.length > 0 ||
    invalidWhitelistEntries.length > 0 ||
    staleWhitelistEntries.length > 0;

  return {
    hasErrors,
    scannedFiles: sourceFiles.length,
    prodReachableCount: [...prod.reachableFiles].filter((f) =>
      sourceFiles.includes(f),
    ).length,
    ambientFiles: ambientFiles.sort(),
    testEntryCount: testEntries.length,
    whitelistedCount: usedWhitelistKeys.size,
    unreachableFiles: unreachableFiles.sort(),
    testOnlyFiles: testOnlyFiles.sort(),
    unusedExports: unusedExports.sort((a, b) =>
      `${a.file}:${a.line}:${a.symbol}`.localeCompare(
        `${b.file}:${b.line}:${b.symbol}`,
      ),
    ),
    testOnlyExports: testOnlyExports.sort((a, b) =>
      `${a.file}:${a.line}:${a.symbol}`.localeCompare(
        `${b.file}:${b.line}:${b.symbol}`,
      ),
    ),
    invalidWhitelistEntries: invalidWhitelistEntries.sort(),
    staleWhitelistEntries: staleWhitelistEntries.sort(),
  };
}

function main() {
  const result = analyzeUnused({ webRoot: defaultWebRoot });

  if (result.invalidWhitelistEntries.length > 0) {
    console.error("[check-unused] Invalid whitelist entries (must be exact '<file>::<symbol>' with non-empty reason):");
    for (const k of result.invalidWhitelistEntries) console.error(`  - ${k}`);
  }
  if (result.staleWhitelistEntries.length > 0) {
    console.error("[check-unused] Stale whitelist entries (delete them; symbol is missing, has no test consumer, or is now used in production):");
    for (const k of result.staleWhitelistEntries) console.error(`  - ${k}`);
  }
  if (result.unreachableFiles.length > 0) {
    console.error(`[check-unused] Unreachable files (${result.unreachableFiles.length}):`);
    for (const f of result.unreachableFiles) console.error(`  - ${f}`);
  }
  if (result.testOnlyFiles.length > 0) {
    console.error(`[check-unused] Test-only non-test files (${result.testOnlyFiles.length}):`);
    for (const f of result.testOnlyFiles) console.error(`  - ${f}`);
  }
  if (result.unusedExports.length > 0) {
    console.error(`[check-unused] Unused exports (${result.unusedExports.length}):`);
    for (const e of result.unusedExports) {
      console.error(`  - ${e.file}:${e.line} ${e.symbol}${e.isTypeOnly ? " (type)" : ""}`);
    }
  }
  if (result.testOnlyExports.length > 0) {
    console.error(`[check-unused] Test-only exports (${result.testOnlyExports.length}):`);
    for (const e of result.testOnlyExports) {
      console.error(`  - ${e.file}:${e.line} ${e.symbol}${e.isTypeOnly ? " (type)" : ""}`);
    }
  }

  if (result.hasErrors) {
    process.exit(1);
  }

  console.log(
    `[check-unused] OK: ${result.prodReachableCount} production files reachable, ${result.testEntryCount} test entries, ${result.ambientFiles.length} ambient declarations, ${result.whitelistedCount} whitelisted exports.`,
  );
}

const isEntrypoint =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  main();
}
