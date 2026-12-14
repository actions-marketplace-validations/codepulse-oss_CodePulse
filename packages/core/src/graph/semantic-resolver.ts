import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import type * as TsType from 'typescript';
import type { AstEdgeRecord, AstNodeRecord } from '../types/review.js';
import { commandExists } from '../utils/process.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface SemanticEdgeResolution {
  edges: AstEdgeRecord[];
  resolvedTargetCount: number;
  compilerUsed: 'typescript' | 'tsconfig-paths';
  availableLsps: Array<{ language: string; server: string; available: boolean }>;
}

const require = createRequire(import.meta.url);

function loadTypeScriptModule(repoPath: string): typeof TsType | null {
  for (const base of [repoPath, process.cwd()]) {
    try {
      const req = createRequire(path.join(base, 'package.json'));
      const mod = req('typescript') as Partial<typeof TsType> | undefined;
      if (mod && typeof mod.createProgram === 'function') return mod as typeof TsType;
    } catch {
      // try next base
    }
  }
  try {
    const mod = require('typescript') as Partial<typeof TsType> | undefined;
    if (mod && typeof mod.createProgram === 'function') return mod as typeof TsType;
  } catch {
    // fallback cleanly
  }
  return null;
}

let cachedAvailableLspsPromise: Promise<Array<{ language: string; server: string; available: boolean }>> | null = null;

/**
 * Probe optional local LSP binaries (pyright, gopls, rust-analyzer) cleanly on PATH (cached per process).
 */
export async function detectAvailableLsps(): Promise<Array<{ language: string; server: string; available: boolean }>> {
  if (!cachedAvailableLspsPromise) {
    cachedAvailableLspsPromise = Promise.all([
      commandExists('pyright-langserver').then((ok) => ok || commandExists('pyright')),
      commandExists('gopls'),
      commandExists('rust-analyzer')
    ]).then(([pyright, gopls, rustAnalyzer]) => [
      { language: 'python', server: 'pyright', available: pyright },
      { language: 'go', server: 'gopls', available: gopls },
      { language: 'rust', server: 'rust-analyzer', available: rustAnalyzer }
    ]);
  }
  return cachedAvailableLspsPromise;
}

export function stripJsonComments(text: string): string {
  let out = '';
  let inString = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < text.length) {
        out += text[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i++;
      }
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  // Also strip JSONC trailing commas outside strings
  let cleaned = '';
  inString = false;
  for (let j = 0; j < out.length; j++) {
    const c = out[j]!;
    if (inString) {
      cleaned += c;
      if (c === '\\' && j + 1 < out.length) {
        cleaned += out[++j]!;
        continue;
      }
      if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
      cleaned += c;
      continue;
    }
    if (c === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k]!)) k++;
      if (out[k] === '}' || out[k] === ']') continue;
    }
    cleaned += c;
  }
  return cleaned;
}

export async function loadTsPathAliases(repoPath: string): Promise<{
  baseUrl: string;
  paths: Array<{ prefix: string; suffix: string; targets: string[] }>;
}> {
  const safeRoot = resolveSafeDirectory(repoPath);
  try {
    const raw = await fs.readFile(safeResolveInside(safeRoot, 'tsconfig.json'), 'utf8');
    const tsMod = loadTypeScriptModule(safeRoot);
    let parsed: { compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> } } | undefined;
    if (tsMod && typeof tsMod.parseConfigFileTextToJson === 'function') {
      const res = tsMod.parseConfigFileTextToJson('tsconfig.json', raw);
      if (!res.error && res.config) parsed = res.config;
    }
    if (!parsed) {
      parsed = JSON.parse(stripJsonComments(raw)) as {
        compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> };
      };
    }
    const baseUrl = parsed.compilerOptions?.baseUrl ?? '.';
    const rawPaths = parsed.compilerOptions?.paths ?? {};
    const paths = Object.entries(rawPaths).map(([pat, targets]) => {
      const star = pat.indexOf('*');
      return {
        prefix: star >= 0 ? pat.slice(0, star) : pat,
        suffix: star >= 0 ? pat.slice(star + 1) : '',
        targets: Array.isArray(targets) ? targets : []
      };
    });
    return { baseUrl, paths };
  } catch {
    return { baseUrl: '.', paths: [] };
  }
}

export function resolveModuleSpecifierToFile(
  specifier: string,
  fromFile: string,
  knownFiles: Set<string>,
  aliasCfg: { baseUrl: string; paths: Array<{ prefix: string; suffix: string; targets: string[] }> }
): string | null {
  const tryExts = ['', '.ts', '.tsx', '.js', '.jsx', '/index.ts', '/index.tsx', '/index.js'];
  const tryResolveCandidate = (relNoExt: string): string | null => {
    const norm = toPosixPath(relNoExt).replace(/^\.\//, '');
    const strippedJs = norm.replace(/\.(?:js|mjs|cjs|jsx)$/i, '');
    for (const base of [norm, strippedJs]) {
      for (const ext of tryExts) {
        const candidate = ext ? (base.endsWith(ext) ? base : `${base}${ext}`) : base;
        if (knownFiles.has(candidate)) return candidate;
      }
    }
    return null;
  };

  if (specifier.startsWith('.')) {
    const dir = path.posix.dirname(toPosixPath(fromFile));
    const joined = path.posix.normalize(path.posix.join(dir, specifier));
    return tryResolveCandidate(joined);
  }

  for (const rule of aliasCfg.paths) {
    if (specifier.startsWith(rule.prefix) && specifier.endsWith(rule.suffix)) {
      const mid = specifier.slice(rule.prefix.length, specifier.length - rule.suffix.length);
      for (const t of rule.targets) {
        const replaced = t.replaceAll('*', mid);
        const joined = path.posix.normalize(path.posix.join(aliasCfg.baseUrl, replaced));
        const hit = tryResolveCandidate(joined);
        if (hit) return hit;
      }
    }
  }
  return null;
}

/**
 * Pillar 3: Semantic TypeScript Compiler API + tsconfig alias + barrel re-export symbol resolver.
 * Resolves ambiguous bare call targets (e.g. `get`, `save`, `handler`) into canonical `file::symbol` IDs.
 */
export async function resolveSemanticCallEdges(options: {
  repoId: string;
  repoPath: string;
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
}): Promise<SemanticEdgeResolution> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const tsMod = loadTypeScriptModule(safeRoot);
  const aliasCfg = await loadTsPathAliases(safeRoot);
  const availableLsps = await detectAvailableLsps();

  const knownFiles = new Set(options.nodes.map((n) => toPosixPath(n.file)));
  const resolvedEdges: AstEdgeRecord[] = [];
  let resolvedTargetCount = 0;

  // Map exports/definitions per file
  const defsByFileAndName = new Map<string, AstNodeRecord>();
  for (const n of options.nodes) {
    if (n.kind === 'module') continue;
    defsByFileAndName.set(`${toPosixPath(n.file)}::${n.name}`, n);
  }

  // Track file imports -> canonical target files from existing AST `imports` edges
  const importedFilesBySource = new Map<string, Set<string>>();
  for (const e of options.edges) {
    if (e.kind !== 'imports') continue;
    const src = toPosixPath(e.file);
    const resolvedFile = resolveModuleSpecifierToFile(e.targetName, src, knownFiles, aliasCfg);
    if (resolvedFile) {
      const set = importedFilesBySource.get(src) ?? new Set<string>();
      set.add(resolvedFile);
      importedFilesBySource.set(src, set);
    }
  }

  // Optional TypeScript Compiler API deep program check for canonical symbol declarations
  const tsCallTargets = new Map<string, string>(); // `${srcFile}:${line}:${callName}` -> `${targetFile}::${sym}`
  if (tsMod) {
    try {
      const tsFiles = Array.from(knownFiles)
        .filter((f) => /\.(ts|tsx|mts|cts)$/i.test(f) && !f.endsWith('.d.ts'))
        .slice(0, 220)
        .map((f) => safeResolveInside(safeRoot, f));
      if (tsFiles.length > 0) {
        const configPath = tsMod.findConfigFile(safeRoot, tsMod.sys.fileExists, 'tsconfig.json');
        let compilerOpts: TsType.CompilerOptions = {
          allowJs: true,
          checkJs: false,
          noEmit: true,
          skipLibCheck: true,
          target: tsMod.ScriptTarget.ES2022,
          moduleResolution: tsMod.ModuleResolutionKind.Bundler
        };
        if (configPath) {
          const cfgFile = tsMod.readConfigFile(configPath, tsMod.sys.readFile);
          if (!cfgFile.error && cfgFile.config) {
            const parsed = tsMod.parseJsonConfigFileContent(cfgFile.config, tsMod.sys, path.dirname(configPath));
            compilerOpts = { ...parsed.options, noEmit: true, skipLibCheck: true };
          }
        }
        const program = tsMod.createProgram(tsFiles, compilerOpts);
        const checker = program.getTypeChecker();

        for (const sf of program.getSourceFiles()) {
          if (sf.isDeclarationFile || sf.fileName.includes('node_modules')) continue;
          const relSrc = toPosixPath(path.relative(safeRoot, sf.fileName));
          if (!knownFiles.has(relSrc)) continue;

          const visitTs = (node: TsType.Node) => {
            if (tsMod.isCallExpression(node)) {
              const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
              const expr = tsMod.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
              const sym = checker.getSymbolAtLocation(expr);
              const targetSym = sym && (sym.flags & tsMod.SymbolFlags.Alias) ? checker.getAliasedSymbol(sym) : sym;
              const decl = targetSym?.valueDeclaration ?? targetSym?.declarations?.[0];
              if (decl) {
                const declFile = toPosixPath(path.relative(safeRoot, decl.getSourceFile().fileName));
                if (knownFiles.has(declFile) && targetSym?.name) {
                  tsCallTargets.set(`${relSrc}:${line}:${targetSym.name}`, `${declFile}::${targetSym.name}`);
                }
              }
            }
            tsMod.forEachChild(node, visitTs);
          };
          visitTs(sf);
        }
      }
    } catch {
      // Fallback cleanly to tsconfig alias + AST resolution
    }
  }

  for (const e of options.edges) {
    if (e.kind !== 'calls') {
      resolvedEdges.push(e);
      continue;
    }
    const src = toPosixPath(e.file);
    const tsHit = tsCallTargets.get(`${src}:${e.line}:${e.targetName}`);
    if (tsHit) {
      resolvedEdges.push({ ...e, targetName: tsHit });
      resolvedTargetCount++;
      continue;
    }

    // Scoped import-backed resolution (avoids colliding unrelated `get()`/`save()` symbols)
    const importedTargets = importedFilesBySource.get(src);
    let scopedTarget: string | null = null;
    if (importedTargets) {
      for (const tf of importedTargets) {
        if (defsByFileAndName.has(`${tf}::${e.targetName}`)) {
          scopedTarget = `${tf}::${e.targetName}`;
          break;
        }
      }
    }
    if (!scopedTarget && defsByFileAndName.has(`${src}::${e.targetName}`)) {
      scopedTarget = `${src}::${e.targetName}`;
    }

    if (scopedTarget) {
      resolvedEdges.push({ ...e, targetName: scopedTarget });
      resolvedTargetCount++;
    } else {
      resolvedEdges.push(e);
    }
  }

  return {
    edges: resolvedEdges,
    resolvedTargetCount,
    compilerUsed: tsCallTargets.size > 0 ? 'typescript' : 'tsconfig-paths',
    availableLsps
  };
}
