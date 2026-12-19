import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { buildSharedModuleGraph, UnifiedModuleResolver } from '../graph/module-resolver.js';
import {
  mapSeverityToTier,
  type AstEdgeRecord,
  type AstNodeRecord,
  type NormalizedDiagnostic,
  type ReviewFinding
} from '../types/review.js';
import { toPosixPath } from '../utils/platform.js';

export interface DeadCodeReport {
  unusedExports: Array<{ file: string; symbol: string; kind: string; lineStart: number }>;
  orphanedFiles: string[];
  unusedDependencies: Array<{ dependency: string; manifest: string }>;
  groupedSummary: {
    unusedFilesCount: number;
    deadExportsCount: number;
    unusedDepsCount: number;
    cleanupListMarkdown: string;
  };
  findings: ReviewFinding[];
  diagnostics: NormalizedDiagnostic[];
}

const ENTRYPOINT_FILE_RE = /(?:^|\/)(?:index|main|server|app|cli|bin|preload|worker|vite\.config|playwright\.config|next\.config|astro\.config)\b|(?:^|\/)(?:pages|app|routes?|api)\/|(?:\.(?:test|spec)\.)|(?:__tests__|e2e|benchmarks?|scripts?)\//i;
const RUNTIME_PLUGIN_RE = /^(?:@types\/|typescript$|esbuild$|vite$|tsx$|tsup$|rollup$|webpack$|@playwright\/|vitest$|jest$|eslint|prettier|oxlint|tailwindcss$|postcss$|autoprefixer$)/;

function collectReferencedPackages(contents: string[]): Set<string> {
  const used = new Set<string>();
  const importRe = /(?:from\s+['"]|import\s*\(\s*['"]|require\s*\(\s*['"])([^'"]+)['"]/g;
  const pyGoRe = /^\s*(?:import|from)\s+([A-Za-z0-9_.-]+)/gm;
  for (const text of contents) {
    importRe.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = importRe.exec(text)) !== null) {
      const spec = m[1]!;
      if (spec.startsWith('.')) continue;
      const parts = spec.split('/');
      const pkg = spec.startsWith('@') && parts.length >= 2 ? `${parts[0]}/${parts[1]}` : parts[0]!;
      used.add(pkg);
    }
    pyGoRe.lastIndex = 0;
    while ((m = pyGoRe.exec(text)) !== null) {
      used.add(m[1]!);
    }
  }
  return used;
}

/**
 * Knip-inspired cross-repo reachability analyzer for dead exports, orphaned files,
 * and unused `package.json` dependencies across JS/TS/Python/Go repositories.
 */
export async function analyzeDeadCodeAndUnusedDeps(
  repoPath: string,
  nodes: AstNodeRecord[],
  edges: AstEdgeRecord[],
  fileLimit = Number.POSITIVE_INFINITY
): Promise<DeadCodeReport> {
  const allRepoFiles = Array.from(new Set(nodes.map((n) => toPosixPath(n.file))));
  const repoFiles = Number.isFinite(fileLimit) ? allRepoFiles.slice(0, fileLimit) : allRepoFiles;
  const resolver = new UnifiedModuleResolver({ repoPath, knownFiles: repoFiles });
  const { graph } = buildSharedModuleGraph(nodes, edges, {
    repoPath,
    resolver,
    extraFiles: repoFiles
  });
  const importedFiles = new Set<string>();
  const importedOrCalledNames = new Set<string>();

  for (const e of edges) {
    importedOrCalledNames.add(e.targetName);
    const bare = path.posix.basename(e.targetName);
    if (bare) importedOrCalledNames.add(bare);
    if (e.kind === 'imports') {
      const resolved = resolver.resolve(e.file, e.targetName);
      if (resolved) importedFiles.add(resolved);
    }
  }
  for (const edgeKey of graph.edges()) {
    importedFiles.add(graph.target(edgeKey));
  }

  // Load package.json entrypoints & read sampled files for identifier usage + dep references
  const rootPkgPath = path.join(repoPath, 'package.json');
  const pkgEntrypoints = new Set<string>();
  let declaredDeps: Record<string, string> = {};
  let pkgScripts = '';
  try {
    const rawPkg = await fs.readFile(rootPkgPath, 'utf8');
    const pkg = JSON.parse(rawPkg) as {
      main?: string;
      module?: string;
      bin?: string | Record<string, string>;
      exports?: unknown;
      dependencies?: Record<string, string>;
      scripts?: Record<string, string>;
    };
    const addEntryCandidate = (raw: string): void => {
      const resolved = resolver.resolve('package.json', raw.startsWith('.') ? raw : `./${raw}`);
      if (resolved) pkgEntrypoints.add(resolved);
      const mapped = toPosixPath(raw)
        .replace(/^\.\//, '')
        .replace(/^dist\//, 'src/')
        .replace(/\.m?js$/, '.ts');
      pkgEntrypoints.add(mapped);
    };
    for (const candidate of [pkg.main, pkg.module]) {
      if (typeof candidate === 'string') addEntryCandidate(candidate);
    }
    if (typeof pkg.bin === 'string') {
      addEntryCandidate(pkg.bin);
    } else if (pkg.bin && typeof pkg.bin === 'object') {
      for (const v of Object.values(pkg.bin)) addEntryCandidate(v);
    }
    if (pkg.exports && typeof pkg.exports === 'object') {
      const visitExports = (val: unknown): void => {
        if (typeof val === 'string') addEntryCandidate(val);
        else if (Array.isArray(val)) val.forEach(visitExports);
        else if (val && typeof val === 'object') Object.values(val).forEach(visitExports);
      };
      visitExports(pkg.exports);
    }
    declaredDeps = pkg.dependencies ?? {};
    pkgScripts = Object.values(pkg.scripts ?? {}).join(' ');
  } catch {
    // non-Node repo or workspace root without dependencies
  }

  // Trace HTML/template asset entrypoints (`<script src>`, `<link rel="modulepreload|stylesheet">`) and vercel.json routes
  const htmlEntrypoints = new Set<string>();
  const allFileLowerMap = new Map<string, string>();
  for (const rf of repoFiles) allFileLowerMap.set(rf.toLowerCase(), rf);

  const registerAssetRef = (sourceFile: string, rawRef: string): void => {
    const cleanRef = rawRef.split(/[?#]/)[0]?.trim();
    if (!cleanRef || /^(?:https?:|data:|\/\/|javascript:|mailto:)/i.test(cleanRef)) return;
    const baseDir = path.posix.dirname(sourceFile);
    const candidates = cleanRef.startsWith('/')
      ? [cleanRef.replace(/^\/+/, ''), `public/${cleanRef.replace(/^\/+/, '')}`]
      : [
          path.posix.normalize(path.posix.join(baseDir, cleanRef)),
          cleanRef.replace(/^\.\//, ''),
          `public/${cleanRef.replace(/^\.\//, '')}`
        ];
    for (const c of candidates) {
      const normalized = toPosixPath(c).replace(/^\/+/, '');
      const match = allFileLowerMap.get(normalized.toLowerCase());
      if (match) {
        htmlEntrypoints.add(match);
        importedFiles.add(match);
      }
    }
  };

  // Scan HTML/template files + vercel.json on disk (even if not in AstNodeRecord list)
  try {
    const allDiskEntries = await fs.readdir(repoPath, { withFileTypes: true }).catch(() => []);
    for (const entry of allDiskEntries) {
      if (!entry.isFile()) continue;
      if (/\.(?:html?|astro|svelte|vue)$/i.test(entry.name)) {
        const htmlRaw = await fs.readFile(path.join(repoPath, entry.name), 'utf8').catch(() => '');
        for (const m of htmlRaw.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
          if (m[1]) registerAssetRef(entry.name, m[1]);
        }
        for (const m of htmlRaw.matchAll(/<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload|stylesheet)["'][^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
          if (m[1]) registerAssetRef(entry.name, m[1]);
        }
      }
    }
    const vercelRaw = await fs.readFile(path.join(repoPath, 'vercel.json'), 'utf8').catch(() => '');
    if (vercelRaw) {
      const vj = JSON.parse(vercelRaw) as {
        rewrites?: Array<{ destination?: string }>;
        routes?: Array<{ dest?: string }>;
        functions?: Record<string, unknown>;
      };
      for (const rw of vj.rewrites ?? []) {
        if (typeof rw.destination === 'string') registerAssetRef('vercel.json', rw.destination);
      }
      for (const rt of vj.routes ?? []) {
        if (typeof rt.dest === 'string') registerAssetRef('vercel.json', rt.dest);
      }
      for (const fnPath of Object.keys(vj.functions ?? {})) {
        if (fnPath && !fnPath.includes('*')) registerAssetRef('vercel.json', fnPath);
      }
    }
  } catch {
    // ignore optional config/html read errors
  }

  for (const rel of repoFiles) {
    if (!/\.(?:html?|astro|svelte|vue)$/i.test(rel)) continue;
    const htmlRaw = await fs.readFile(path.join(repoPath, rel), 'utf8').catch(() => '');
    for (const m of htmlRaw.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
      if (m[1]) registerAssetRef(rel, m[1]);
    }
    for (const m of htmlRaw.matchAll(/<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload|stylesheet)["'][^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
      if (m[1]) registerAssetRef(rel, m[1]);
    }
  }

  // Trace transitive reachability from known entrypoints across the shared graphology graph
  const reachableFromEntrypoint = new Set<string>();
  const bfsQueue: string[] = [];
  for (const f of repoFiles) {
    const isRouteFile = nodes.some((n) => toPosixPath(n.file) === f && n.kind === 'route');
    if (ENTRYPOINT_FILE_RE.test(f) || pkgEntrypoints.has(f) || htmlEntrypoints.has(f) || isRouteFile) {
      reachableFromEntrypoint.add(f);
      bfsQueue.push(f);
    }
  }
  while (bfsQueue.length > 0) {
    const cur = bfsQueue.shift()!;
    if (!graph.hasNode(cur)) continue;
    for (const neighbor of graph.outNeighbors(cur)) {
      importedFiles.add(neighbor);
      if (!reachableFromEntrypoint.has(neighbor)) {
        reachableFromEntrypoint.add(neighbor);
        bfsQueue.push(neighbor);
      }
    }
  }

  const fileContents = new Map<string, string>();
  for (const rel of repoFiles) {
    try {
      const content = await fs.readFile(path.join(repoPath, rel), 'utf8');
      fileContents.set(rel, content);
    } catch {
      // skip missing
    }
  }

  // Orphaned source files unreachable from entrypoints and never imported anywhere
  const orphanedFiles: string[] = [];
  for (const f of repoFiles) {
    if (!/\.(ts|tsx|js|jsx|mjs|py|go)$/i.test(f)) continue;
    if (/(?:^|\/)(?:_astro|_next|dist|build|vendor|out|coverage)\//i.test(f)) continue;
    if (ENTRYPOINT_FILE_RE.test(f) || pkgEntrypoints.has(f) || htmlEntrypoints.has(f) || importedFiles.has(f)) continue;
    const isRouteFile = nodes.some((n) => toPosixPath(n.file) === f && n.kind === 'route');
    if (isRouteFile) continue;
    orphanedFiles.push(f);
  }

  // Unused exports: `export function|const|class <Name>` never referenced in any OTHER file
  const unusedExports: DeadCodeReport['unusedExports'] = [];
  const otherFileBodies = new Map<string, string>();
  const allTexts = Array.from(fileContents.entries());

  for (const [rel, content] of allTexts) {
    if (ENTRYPOINT_FILE_RE.test(rel) || pkgEntrypoints.has(rel) || /index\.(?:ts|js)$/i.test(rel)) continue;
    const exportRe = /^\s*export\s+(?:async\s+)?(?:function\*?|class|const|let|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/gm;
    let m: RegExpExecArray | null;
    while ((m = exportRe.exec(content)) !== null) {
      const sym = m[1]!;
      if (sym.length <= 2) continue;
      const lineStart = content.slice(0, m.index).split('\n').length;
      if (!otherFileBodies.has(rel)) {
        otherFileBodies.set(
          rel,
          allTexts
            .filter(([other]) => other !== rel)
            .map(([, txt]) => txt)
            .join('\n')
        );
      }
      const externalText = otherFileBodies.get(rel)!;
      const wordRe = new RegExp(`\\b${sym}\\b`);
      if (!wordRe.test(externalText) && !importedOrCalledNames.has(sym)) {
        unusedExports.push({ file: rel, symbol: sym, kind: 'export', lineStart });
      }
    }
  }

  // Unused declared dependencies in package.json
  const usedPkgs = collectReferencedPackages(Array.from(fileContents.values()));
  const unusedDependencies: DeadCodeReport['unusedDependencies'] = [];
  for (const dep of Object.keys(declaredDeps)) {
    if (RUNTIME_PLUGIN_RE.test(dep)) continue;
    if (pkgScripts.includes(dep) || usedPkgs.has(dep)) continue;
    unusedDependencies.push({ dependency: dep, manifest: 'package.json' });
  }

  const findings: ReviewFinding[] = [];
  const diagnostics: NormalizedDiagnostic[] = [];

  for (const orphan of orphanedFiles.slice(0, 15)) {
    const id = `knip-file-${crypto.createHash('sha1').update(orphan).digest('hex').slice(0, 10)}`;
    const title = `Orphaned module unreachable from entrypoints: ${orphan}`;
    const body = `No entrypoint, route, test, or AST import edge reaches \`${orphan}\`. Removing or wiring orphaned modules shrinks bundle size and attack surface.`;
    const rec = 'Remove the dead file or export/wire it from an active entrypoint.';
    findings.push({
      id,
      severity: 'low',
      tier: mapSeverityToTier('low'),
      confidence: 0.85,
      category: 'dead-code',
      title,
      body,
      file: orphan,
      line_start: 1,
      line_end: 1,
      source: 'sast',
      rule_id: 'CP-KNIP-001',
      cwe: 'CWE-561',
      blast_radius: { risk_score: 18, direct_callers: [], affected_tests: [], impacted_files: [orphan] },
      recommendation: rec,
      status: 'open'
    });
    diagnostics.push({
      ruleId: 'CP-KNIP-001',
      tool: 'codepulse-knip',
      severity: 'low',
      category: 'dead-code',
      file: orphan,
      lineStart: 1,
      lineEnd: 1,
      message: title,
      cwe: 'CWE-561',
      suggestion: rec
    });
  }

  for (const deadExp of unusedExports.slice(0, 20)) {
    const id = `knip-exp-${crypto.createHash('sha1').update(`${deadExp.file}:${deadExp.symbol}`).digest('hex').slice(0, 10)}`;
    const title = `Unused export \`${deadExp.symbol}\` in ${deadExp.file}`;
    const body = `Symbol \`${deadExp.symbol}\` is exported at line ${deadExp.lineStart} but is never imported or referenced in any other indexed file.`;
    const rec = `Remove \`export\` or delete \`${deadExp.symbol}\` if it is no longer needed.`;
    findings.push({
      id,
      severity: 'low',
      tier: mapSeverityToTier('low'),
      confidence: 0.84,
      category: 'dead-code',
      title,
      body,
      file: deadExp.file,
      line_start: deadExp.lineStart,
      line_end: deadExp.lineStart,
      symbol: deadExp.symbol,
      source: 'sast',
      rule_id: 'CP-KNIP-002',
      cwe: 'CWE-561',
      blast_radius: { risk_score: 12, direct_callers: [], affected_tests: [], impacted_files: [deadExp.file] },
      recommendation: rec,
      status: 'open'
    });
    diagnostics.push({
      ruleId: 'CP-KNIP-002',
      tool: 'codepulse-knip',
      severity: 'low',
      category: 'dead-code',
      file: deadExp.file,
      lineStart: deadExp.lineStart,
      lineEnd: deadExp.lineStart,
      message: title,
      cwe: 'CWE-561',
      suggestion: rec
    });
  }

  for (const dep of unusedDependencies.slice(0, 10)) {
    const id = `knip-dep-${crypto.createHash('sha1').update(dep.dependency).digest('hex').slice(0, 10)}`;
    const title = `Potentially unused dependency "${dep.dependency}" in package.json`;
    const body = `"${dep.dependency}" is declared in \`package.json\` dependencies but zero source files or scripts reference it.`;
    const rec = `Run \`npm uninstall ${dep.dependency}\` if unused to reduce install footprint and supply-chain risk.`;
    findings.push({
      id,
      severity: 'low',
      tier: mapSeverityToTier('low'),
      confidence: 0.8,
      category: 'dead-code',
      title,
      body,
      file: dep.manifest,
      line_start: 1,
      line_end: 1,
      source: 'sast',
      rule_id: 'CP-KNIP-003',
      blast_radius: { risk_score: 20, direct_callers: [], affected_tests: [], impacted_files: [dep.manifest] },
      recommendation: rec,
      status: 'open'
    });
    diagnostics.push({
      ruleId: 'CP-KNIP-003',
      tool: 'codepulse-knip',
      severity: 'low',
      category: 'dead-code',
      file: dep.manifest,
      lineStart: 1,
      lineEnd: 1,
      message: title,
      suggestion: rec
    });
  }

  const cleanupLines = [
    '# CodePulse Dead-Code & Cleanup Checklist',
    '',
    `## Unused Files (${orphanedFiles.length})`,
    ...orphanedFiles.map((f) => `- [ ] Remove/wire \`${f}\``),
    '',
    `## Dead Exports (${unusedExports.length})`,
    ...unusedExports.map((e) => `- [ ] \`${e.symbol}\` (${e.kind}) in \`${e.file}:${e.lineStart}\``),
    '',
    `## Unused Dependencies (${unusedDependencies.length})`,
    ...unusedDependencies.map((d) => `- [ ] \`npm uninstall ${d.dependency}\` (${d.manifest})`)
  ];

  return {
    unusedExports,
    orphanedFiles,
    unusedDependencies,
    groupedSummary: {
      unusedFilesCount: orphanedFiles.length,
      deadExportsCount: unusedExports.length,
      unusedDepsCount: unusedDependencies.length,
      cleanupListMarkdown: cleanupLines.join('\n')
    },
    findings,
    diagnostics
  };
}
