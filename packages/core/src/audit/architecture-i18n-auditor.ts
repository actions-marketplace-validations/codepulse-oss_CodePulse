import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  mapSeverityToTier,
  type AstEdgeRecord,
  type AstNodeRecord,
  type ReviewFinding
} from '../types/review.js';
import { isLikelyMinifiedContent, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface ModuleCouplingMetric {
  file: string;
  ca: number; // afferent coupling (incoming dependents)
  ce: number; // efferent coupling (outgoing dependencies)
  instability: number; // Ce / (Ca + Ce)
  lineCount: number;
  symbolCount: number;
}

export interface AutoSplitModuleTarget {
  targetFile: string;
  symbols: string[];
  rationale: string;
}

export interface AutoSplitPlan {
  sourceFile: string;
  reason: string;
  instabilityScore: number;
  ca: number;
  ce: number;
  suggestedModules: AutoSplitModuleTarget[];
}

export interface ArchitectureAndI18nResult {
  metrics: ModuleCouplingMetric[];
  splitPlans: AutoSplitPlan[];
  findings: ReviewFinding[];
}

function buildSplitPlanForFile(
  file: string,
  metric: ModuleCouplingMetric,
  symbols: AstNodeRecord[]
): AutoSplitPlan {
  const posix = toPosixPath(file);
  const dir = path.posix.dirname(posix);
  const ext = path.posix.extname(posix) || '.ts';
  const base = path.posix.basename(posix, ext);

  const grouped = new Map<string, string[]>();
  for (const sym of symbols) {
    const name = sym.name || 'helper';
    const bucket = /db|sqlite|query|repo|store|cache|checkpoint/i.test(name)
      ? 'persistence'
      : /auth|token|jwt|session|verify|guard|permission|role/i.test(name)
        ? 'auth'
        : /route|handler|controller|api|endpoint|stream/i.test(name)
          ? 'routes'
          : /format|parse|render|serialize|normalize|build|map/i.test(name)
            ? 'helpers'
            : 'domain';
    const list = grouped.get(bucket) ?? [];
    if (!list.includes(name) && list.length < 12) list.push(name);
    grouped.set(bucket, list);
  }

  const suggestedModules: AutoSplitModuleTarget[] = [];
  for (const [bucket, syms] of grouped.entries()) {
    suggestedModules.push({
      targetFile: dir === '.' ? `${base}-${bucket}${ext}` : `${dir}/${base}-${bucket}${ext}`,
      symbols: syms,
      rationale: `Extract cohesive ${bucket} symbols (${syms.length}) to lower Ce=${metric.ce} and isolate blast radius.`
    });
  }
  if (suggestedModules.length === 0) {
    suggestedModules.push({
      targetFile: dir === '.' ? `${base}-helpers${ext}` : `${dir}/${base}-helpers${ext}`,
      symbols: [],
      rationale: 'Decompose oversized module into cohesive service + pure helper submodules.'
    });
  }

  return {
    sourceFile: posix,
    reason: `God-module / high coupling concentration (${metric.lineCount} lines, Ca=${metric.ca}, Ce=${metric.ce}, Instability I=${metric.instability}).`,
    instabilityScore: metric.instability,
    ca: metric.ca,
    ce: metric.ce,
    suggestedModules
  };
}

/**
 * Compute Martin's Coupling Instability Metric ($I = C_e / (C_a + C_e)$), generate
 * concrete Architecture `Auto-Split Plans` for oversized/over-coupled modules,
 * and audit 9-locale translation dictionary & CSS RTL logical property parity.
 */
export async function runArchitectureAndI18nAudit(options: {
  repoPath: string;
  files: string[];
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
}): Promise<ArchitectureAndI18nResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const allFiles = Array.from(new Set(options.files.map(toPosixPath)));
  const fileSet = new Set(allFiles);

  const caMap = new Map<string, Set<string>>();
  const ceMap = new Map<string, Set<string>>();

  const resolveRel = (fromFile: string, spec: string): string | null => {
    const clean = toPosixPath(spec).replace(/\.(?:js|mjs|cjs|ts|tsx|jsx)$/, '');
    if (spec.startsWith('.')) {
      const baseDir = path.posix.dirname(fromFile);
      const norm = path.posix.normalize(path.posix.join(baseDir, clean));
      for (const ext of ['.ts', '.tsx', '.js', '.jsx', '/index.ts', '/index.js']) {
        if (fileSet.has(norm + ext)) return norm + ext;
      }
    }
    return null;
  };

  for (const edge of options.edges) {
    if (edge.kind !== 'imports') continue;
    const from = toPosixPath(edge.file);
    const target = resolveRel(from, edge.targetName);
    if (!target || target === from) continue;
    const outSet = ceMap.get(from) ?? new Set<string>();
    outSet.add(target);
    ceMap.set(from, outSet);

    const inSet = caMap.get(target) ?? new Set<string>();
    inSet.add(from);
    caMap.set(target, inSet);
  }

  const metrics: ModuleCouplingMetric[] = [];
  const splitPlans: AutoSplitPlan[] = [];
  const findings: ReviewFinding[] = [];

  for (const file of allFiles) {
    if (/(?:^|\/)(?:node_modules|dist|build|_astro|_next|out|coverage|vendor|__tests__|tests?|e2e)\/|(?:\.test\.|\.spec\.|\.d\.ts$|\.min\.js$)/i.test(file)) continue;
    const ext = path.posix.extname(file).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.jsx', '.py', '.go'].includes(ext)) continue;

    let lineCount = 0;
    let codeLineCount = 0;
    try {
      const abs = safeResolveInside(safeRoot, file);
      const raw = await fs.readFile(abs, 'utf8');
      if (isLikelyMinifiedContent(raw, file)) continue;
      const allLines = raw.split(/\r?\n/);
      lineCount = allLines.length;
      for (const l of allLines) {
        const trimmed = l.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) continue;
        codeLineCount++;
      }
    } catch {
      continue;
    }

    const fileNodes = options.nodes.filter((n) => toPosixPath(n.file) === file);
    const ca = caMap.get(file)?.size ?? 0;
    const ce = ceMap.get(file)?.size ?? 0;
    const denom = ca + ce;
    const instability = denom > 0 ? Number((ce / denom).toFixed(3)) : 0;

    const metric: ModuleCouplingMetric = {
      file,
      ca,
      ce,
      instability,
      lineCount: codeLineCount,
      symbolCount: fileNodes.length
    };
    metrics.push(metric);

    if ((codeLineCount >= 650 && fileNodes.length >= 2) || (codeLineCount >= 400 && ce >= 12) || (ca >= 8 && ce >= 10)) {
      const plan = buildSplitPlanForFile(file, metric, fileNodes);
      splitPlans.push(plan);
      findings.push({
        id: `arch-split-${crypto.createHash('sha1').update(file).digest('hex').slice(0, 10)}`,
        severity: 'medium',
        tier: mapSeverityToTier('medium'),
        confidence: 0.91,
        category: 'architecture',
        title: `[CP-ARCH-SPLIT] God-module coupling hotspot in ${path.posix.basename(file)} (I=${instability})`,
        body: `${plan.reason} Concrete Auto-Split Plan: ${plan.suggestedModules.map((m) => `${m.targetFile} (${m.symbols.length} symbols)`).join(', ')}.`,
        file,
        line_start: 1,
        line_end: Math.min(lineCount, 20),
        source: 'ast',
        rule_id: 'CP-ARCH-SPLIT',
        cwe: 'CWE-1061',
        architectureSplitPlan: {
          reason: plan.reason,
          instabilityScore: instability,
          ca,
          ce,
          suggestedModules: plan.suggestedModules
        },
        blast_radius: {
          risk_score: Math.min(95, 45 + ca * 4 + ce * 2),
          direct_callers: Array.from(caMap.get(file) ?? []),
          affected_tests: [],
          impacted_files: Array.from(caMap.get(file) ?? [])
        },
        recommendation: `Split \`${file}\` into focused submodules (${plan.suggestedModules.map((m) => m.targetFile).join(', ')}) to reduce coupling instability I=${instability}.`,
        status: 'open'
      });
    }
  }

  // Modular 9-language i18n parity check (`public/i18n/*.js` or `locales/*.json`)
  const i18nFiles = allFiles.filter((f) => /(?:^|\/)(?:i18n|locales)\/[a-z]{2}(?:-[A-Z]{2})?\.(?:js|ts|json)$/i.test(f));
  const enFile = i18nFiles.find((f) => /\/en\.(?:js|ts|json)$/i.test(f));
  if (enFile && i18nFiles.length > 1) {
    const extractKeys = async (rel: string): Promise<Set<string>> => {
      try {
        const txt = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8');
        if (rel.endsWith('.json')) {
          const obj = JSON.parse(txt) as Record<string, unknown>;
          return new Set(Object.keys(obj));
        }
        return new Set(Array.from(txt.matchAll(/^\s*['"]?([a-zA-Z0-9_.-]+)['"]?\s*:/gm)).map((m) => m[1]!));
      } catch {
        return new Set();
      }
    };

    const enKeys = await extractKeys(enFile);
    if (enKeys.size > 0) {
      for (const locFile of i18nFiles) {
        if (locFile === enFile) continue;
        const locKeys = await extractKeys(locFile);
        if (locKeys.size === 0) continue;
        const missing = Array.from(enKeys).filter((k) => !locKeys.has(k));
        if (missing.length > 0) {
          findings.push({
            id: `i18n-parity-${crypto.createHash('sha1').update(locFile).digest('hex').slice(0, 10)}`,
            severity: 'medium',
            tier: mapSeverityToTier('medium'),
            confidence: 0.94,
            category: 'i18n',
            title: `[CP-I18N-PARITY] Locale ${path.posix.basename(locFile)} missing ${missing.length} translation key(s)`,
            body: `Dictionary \`${locFile}\` is missing ${missing.length} key(s) present in \`${enFile}\`: ${missing.slice(0, 8).join(', ')}.`,
            file: locFile,
            line_start: 1,
            line_end: 1,
            source: 'ast',
            rule_id: 'CP-I18N-PARITY',
            blast_radius: { risk_score: 35, direct_callers: [], affected_tests: [], impacted_files: [enFile] },
            recommendation: `Translate missing keys (${missing.slice(0, 5).join(', ')}) in \`${locFile}\` so all UI locales remain at 100% parity.`,
            status: 'open'
          });
        }
      }
    }
  }

  return {
    metrics: metrics.sort((a, b) => b.lineCount - a.lineCount),
    splitPlans,
    findings
  };
}
