import fs from 'node:fs/promises';
import { builtinModules } from 'node:module';
import path from 'node:path';
import type { AstNodeRecord, NormalizedDiagnostic } from '../types/review.js';
import { safeResolveInside, sha256, toPosixPath } from '../utils/platform.js';

const NODE_BUILTINS = new Set([
  ...builtinModules,
  ...builtinModules.map((m) => (m.startsWith('node:') ? m.slice(5) : `node:${m}`))
]);

const RELATIVE_RESOLVE_EXTS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js'];

export interface SlopDetectionOptions {
  repoPath: string;
  files: string[];
  astNodes?: AstNodeRecord[];
}

function isTestLikeFile(file: string): boolean {
  return /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks?|benchmarks?)\/|(?:\.test\.|\.spec\.|\.d\.ts$)/i.test(file);
}

async function readPackageDeps(repoPath: string, files: string[] = []): Promise<Set<string>> {
  const deps = new Set<string>();
  const manifests = new Set<string>(['package.json']);
  for (const f of files) {
    const posix = toPosixPath(f);
    if (/(?:^|\/)package\.json$/.test(posix) && !/(?:^|\/)node_modules\//.test(posix)) {
      manifests.add(posix);
    }
  }
  for (const rel of manifests) {
    try {
      const pkgPath = safeResolveInside(repoPath, rel);
      const raw = JSON.parse(await fs.readFile(pkgPath, 'utf8')) as {
        name?: string;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        peerDependencies?: Record<string, string>;
        optionalDependencies?: Record<string, string>;
      };
      if (raw.name) deps.add(raw.name);
      for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'] as const) {
        const rec = raw[field];
        if (rec && typeof rec === 'object') {
          for (const key of Object.keys(rec)) deps.add(key);
        }
      }
    } catch {
      // Optional package.json
    }
  }
  return deps;
}

function getPackageRootName(spec: string): string {
  if (spec.startsWith('@')) {
    const parts = spec.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : spec;
  }
  return spec.split('/')[0] ?? spec;
}

async function resolveRelativeTarget(repoPath: string, fromFile: string, specifier: string): Promise<string | null> {
  const fromDir = path.posix.dirname(toPosixPath(fromFile));
  const normalizedBase = path.posix.normalize(path.posix.join(fromDir, specifier));
  const tsJsMapped = normalizedBase.replace(/\.(?:js|mjs|cjs)$/i, '');

  const candidates = new Set<string>();
  for (const ext of RELATIVE_RESOLVE_EXTS) {
    candidates.add(`${normalizedBase}${ext}`);
    if (tsJsMapped !== normalizedBase) {
      candidates.add(`${tsJsMapped}${ext}`);
    }
  }

  for (const rel of candidates) {
    if (rel.startsWith('..')) continue;
    try {
      const abs = safeResolveInside(repoPath, rel);
      const st = await fs.stat(abs);
      if (st.isFile()) return toPosixPath(rel);
    } catch {
      // keep trying
    }
  }
  return null;
}

function normalizeBodyForCloneHash(lines: string[]): string {
  return lines
    .join('\n')
    .replace(/\/\/.*$/gm, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/['"`][^'"`]*['"`]/g, 'STR')
    .replace(/\b[0-9]+(?:\.[0-9]+)?\b/g, 'NUM')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Built-in AI Hallucination & Slop Detector (`CP-SLOP-*`):
 * 1. Phantom imports & non-existent local exported symbol imports
 * 2. Placeholder / silent stub implementations left in production files
 * 3. Near-identical duplicated helper functions across files
 */
export async function detectAiSlopAndHallucinations(options: SlopDetectionOptions): Promise<NormalizedDiagnostic[]> {
  const { repoPath, files, astNodes = [] } = options;
  const diagnostics: NormalizedDiagnostic[] = [];
  const deps = await readPackageDeps(repoPath, files);
  const hasRootPkg = deps.size > 0;

  const symbolsByFile = new Map<string, Set<string>>();
  for (const node of astNodes) {
    if (node.kind === 'module') continue;
    const set = symbolsByFile.get(node.file) ?? new Set<string>();
    set.add(node.name);
    symbolsByFile.set(node.file, set);
  }

  const cloneBuckets = new Map<string, Array<{ file: string; name: string; lineStart: number; lineEnd: number }>>();

  for (const rel of files) {
    const file = toPosixPath(rel);
    if (!/\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|py)$/i.test(file) || isTestLikeFile(file)) {
      continue;
    }

    let content: string;
    try {
      const abs = safeResolveInside(repoPath, file);
      const stat = await fs.stat(abs);
      if (!stat.isFile() || stat.size > 800_000) continue;
      content = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);

    // 1. Check JS/TS imports & placeholders line by line
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const ln = i + 1;

      // Placeholder / silent stub detection
      if (/\/\/\s*(?:TODO|FIXME)\s*:?\s*(?:implement|placeholder|stub|mock|later)\b/i.test(line)) {
        diagnostics.push({
          ruleId: 'CP-SLOP-PLACEHOLDER-TODO',
          tool: 'codepulse-slop',
          severity: 'medium',
          category: 'logic',
          file,
          lineStart: ln,
          lineEnd: ln,
          message: 'Unfinished AI/placeholder TODO stub left in non-test source file.',
          suggestion: 'Complete the implementation cleanly before merging.',
          snippet: line.trim()
        });
      } else if (/throw\s+new\s+Error\(\s*['"`](?:not\s+implemented|todo|stub)['"`]\s*\)/i.test(line) || /\braise\s+NotImplementedError\b/.test(line)) {
        diagnostics.push({
          ruleId: 'CP-SLOP-NOT-IMPLEMENTED',
          tool: 'codepulse-slop',
          severity: 'high',
          category: 'reliability',
          file,
          lineStart: ln,
          lineEnd: ln,
          message: 'Runtime `Not implemented` placeholder throws in production module.',
          suggestion: 'Implement required logic or remove dead handler path.',
          snippet: line.trim()
        });
      }

      // Check JS/TS import specifiers
      const esImport = /^\s*import\s+(?:(\{[^}]+\})|\*\s+as\s+\w+|\w+(?:\s*,\s*\{[^}]+\})?)\s+from\s+['"]([^'"]+)['"]/.exec(line);
      if (esImport && /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i.test(file)) {
        const namedGroup = esImport[1] ?? '';
        const spec = esImport[2] ?? '';

        if (spec.startsWith('./') || spec.startsWith('../')) {
          const resolved = await resolveRelativeTarget(repoPath, file, spec);
          if (!resolved) {
            diagnostics.push({
              ruleId: 'CP-SLOP-PHANTOM-IMPORT',
              tool: 'codepulse-slop',
              severity: 'high',
              category: 'logic',
              file,
              lineStart: ln,
              lineEnd: ln,
              message: `Phantom relative import \`${spec}\` does not resolve to any file in the repository.`,
              suggestion: 'Verify the exact module path or create the missing file.',
              snippet: line.trim()
            });
          } else if (namedGroup && symbolsByFile.has(resolved)) {
            const targetSymbols = symbolsByFile.get(resolved)!;
            const importedNames = namedGroup
              .replace(/[{}]/g, '')
              .split(',')
              .map((s) => s.trim().replace(/^type\s+/, '').split(/\s+as\s+/)[0]?.trim())
              .filter((s): s is string => Boolean(s && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s)));

            if (targetSymbols.size > 0) {
              // Confirm via raw target export search too before flagging to keep 0% false positives on re-exports/consts
              let resolvedText = '';
              try {
                resolvedText = await fs.readFile(safeResolveInside(repoPath, resolved), 'utf8');
              } catch {
                // ignore
              }
              for (const sym of importedNames) {
                if (!targetSymbols.has(sym) && !new RegExp(`\\bexport\\s+(?:declare\\s+)?(?:const|let|var|type|interface|enum|class|function|async\\s+function)\\s+${sym}\\b|\\bexport\\s*\\{[^}]*\\b${sym}\\b`).test(resolvedText)) {
                  diagnostics.push({
                    ruleId: 'CP-SLOP-PHANTOM-SYMBOL',
                    tool: 'codepulse-slop',
                    severity: 'medium',
                    category: 'logic',
                    file,
                    lineStart: ln,
                    lineEnd: ln,
                    message: `Imported symbol \`${sym}\` was not found in target module \`${resolved}\`.`,
                    suggestion: 'Verify exported symbol name against target module definitions.',
                    snippet: line.trim()
                  });
                }
              }
            }
          }
        } else if (hasRootPkg && !spec.startsWith('#') && !spec.startsWith('@/') && !spec.startsWith('~/') && !NODE_BUILTINS.has(spec)) {
          const pkgRoot = getPackageRootName(spec);
          if (pkgRoot && !pkgRoot.startsWith('@codepulse-oss/') && !deps.has(pkgRoot)) {
            diagnostics.push({
              ruleId: 'CP-SLOP-PHANTOM-PKG',
              tool: 'codepulse-slop',
              severity: 'high',
              category: 'logic',
              file,
              lineStart: ln,
              lineEnd: ln,
              message: `Imported npm package \`${pkgRoot}\` is missing from repository package.json dependencies.`,
              suggestion: `Run \`npm install ${pkgRoot}\` or replace the hallucinated package import.`,
              snippet: line.trim()
            });
          }
        }
      }
    }

    // 2. Collect multi-line function bodies from AST nodes to detect duplicated helper bloat
    const fileFns = astNodes.filter(
      (n) => n.file === file && (n.kind === 'function' || n.kind === 'method') && n.lineEnd - n.lineStart >= 5
    );
    for (const fnNode of fileFns) {
      const slice = lines.slice(fnNode.lineStart - 1, fnNode.lineEnd);
      const normalized = normalizeBodyForCloneHash(slice);
      // Strip function name header to catch structurally copied helpers with different names
      const bodyOnly = normalized.replace(/^[^{]*\{/, '{');
      if (bodyOnly.length < 90) continue;
      const hash = sha256(bodyOnly).slice(0, 16);
      const bucket = cloneBuckets.get(hash) ?? [];
      bucket.push({ file, name: fnNode.name, lineStart: fnNode.lineStart, lineEnd: fnNode.lineEnd });
      cloneBuckets.set(hash, bucket);
    }
  }

  for (const [, occurrences] of cloneBuckets) {
    if (occurrences.length < 2) continue;
    const first = occurrences[0]!;
    for (const dup of occurrences.slice(1, 4)) {
      if (dup.file === first.file && dup.lineStart === first.lineStart) continue;
      diagnostics.push({
        ruleId: 'CP-SLOP-DUPLICATE-HELPER',
        tool: 'codepulse-slop',
        severity: 'low',
        category: 'architecture',
        file: dup.file,
        lineStart: dup.lineStart,
        lineEnd: dup.lineEnd,
        message: `Function \`${dup.name}\` structurally duplicates \`${first.name}\` in \`${first.file}:${first.lineStart}\`.`,
        suggestion: 'Extract one shared helper into a utility module instead of duplicating AI-generated helper code.'
      });
    }
  }

  return diagnostics;
}
