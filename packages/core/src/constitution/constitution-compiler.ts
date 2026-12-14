import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { defu } from 'defu';
import YAML from 'yaml';
import { z } from 'zod';
import { createGlobMatcher } from '../utils/config-parsers.js';
import { extractProseRules } from './prose-rule-extractor.js';
import {
  FindingCategorySchema,
  FindingSeveritySchema,
  mapSeverityToTier,
  type ReviewFinding
} from '../types/review.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath, writeFileAtomic } from '../utils/platform.js';

export const ConstitutionRuleKindSchema = z.enum([
  'forbidden_identifier',
  'forbidden_pattern',
  'require_pair',
  'require_guard',
  'forbidden_import'
]);

export const ConstitutionRuleSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  kind: ConstitutionRuleKindSchema.default('forbidden_pattern'),
  severity: FindingSeveritySchema.default('high'),
  category: FindingCategorySchema.default('architecture'),
  enabled: z.boolean().default(true),
  locked: z.boolean().default(false),
  sourceFile: z.string().default('AGENTS.md'),
  sourceLine: z.number().int().positive().default(1),
  pathGlob: z.string().optional(),
  pattern: z.string().min(1),
  requiredPattern: z.string().optional(),
  replacement: z.string().optional(),
  message: z.string().min(1),
  suggestion: z.string().optional()
});

export type ConstitutionRule = z.infer<typeof ConstitutionRuleSchema>;

export const RepoConstitutionSchema = z.object({
  version: z.number().int().positive().default(1),
  compiledAt: z.string(),
  sources: z.array(z.string()).default([]),
  rules: z.array(ConstitutionRuleSchema).default([])
});

export type RepoConstitution = z.infer<typeof RepoConstitutionSchema>;

const CONSTITUTION_REL_PATH = '.codepulse/constitution.yml';

function makeRuleId(seed: string, fallbackPrefix = 'CP-CONST'): string {
  const hash = crypto.createHash('sha1').update(seed).digest('hex').slice(0, 6).toUpperCase();
  return `${fallbackPrefix}-${hash}`;
}

function escapeRegexLiteral(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegExp(glob?: string): RegExp | null {
  if (!glob || !glob.trim()) return null;
  const escaped = glob
    .trim()
    .replace(/\\/g, '/')
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '__GLOBSTAR__')
    .replace(/\*/g, '[^/]*')
    .replace(/__GLOBSTAR__/g, '.*');
  try {
    return new RegExp(`^${escaped}$`, 'i');
  } catch {
    return null;
  }
}

async function discoverRuleMarkdownFiles(safeRoot: string): Promise<string[]> {
  const fixedCandidates = [
    'AGENTS.md',
    'CLAUDE.md',
    '.cursorrules',
    '.windsurfrules',
    '.github/copilot-instructions.md',
    '.agents/AGENTS.md'
  ];
  const discovered: string[] = [];
  const seen = new Set<string>();

  for (const rel of fixedCandidates) {
    try {
      const abs = safeResolveInside(safeRoot, rel);
      const st = await fs.stat(abs);
      if (st.isFile() && !seen.has(rel)) {
        seen.add(rel);
        discovered.push(rel);
      }
    } catch {
      // Optional source file
    }
  }

  // Also check top-level `.agents/*.md` and `.agents/rules/*.md` (exclude huge installed skill packs)
  for (const sub of ['.agents', '.agents/rules', '.cursor/rules']) {
    try {
      const dir = safeResolveInside(safeRoot, sub);
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isFile()) continue;
        if (!/\.(md|mdc|txt)$/i.test(entry.name)) continue;
        if (/^(task|walkthrough|implementation_plan|ORIGINAL_REQUEST)\.md$/i.test(entry.name)) continue;
        const rel = toPosixPath(path.posix.join(sub, entry.name));
        if (!seen.has(rel) && discovered.length < 20) {
          seen.add(rel);
          discovered.push(rel);
        }
      }
    } catch {
      // Optional dir
    }
  }

  return discovered;
}

/**
 * Compile natural-language engineering constraints from AGENTS.md / CLAUDE.md / .cursorrules
 * into deterministic regex/AST-evaluable rules for `.codepulse/constitution.yml`.
 */
export function extractRulesFromInstructionText(sourceFile: string, content: string): ConstitutionRule[] {
  const rules: ConstitutionRule[] = [];
  const lines = content.split(/\r?\n/);
  let inFence = false;
  const AMBIGUOUS_DOTTED_TAILS = new Set([
    'log',
    'info',
    'warn',
    'error',
    'debug',
    'get',
    'set',
    'run',
    'map',
    'env',
    'now',
    'parse',
    'stringify',
    'exec',
    'push',
    'join'
  ]);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const line = rawLine.trim();
    if (line.startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || !line || line.startsWith('<!--')) continue;
    const lineNum = i + 1;
    const plain = line.replace(/\*\*/g, '');

    // Pattern 1: "named `X` (NOT `Y`)" or "use `X` (NOT `Y`)" or "use `X` instead of `Y`"
    const notSwap =
      /(?:named|use|prefer|called)\s+`([A-Za-z0-9_.$-]+)`\s*(?:\(\s*NOT\s+`([A-Za-z0-9_.$-]+)`\s*\)|instead\s+of\s+`([A-Za-z0-9_.$-]+)`)/i.exec(
        line
      );
    if (notSwap?.[1] && (notSwap[2] || notSwap[3])) {
      const preferred = notSwap[1];
      const forbidden = (notSwap[2] ?? notSwap[3])!;
      if (preferred !== forbidden && forbidden.length >= 2) {
        const tail = forbidden.split('.').pop() ?? forbidden;
        const keepFullDotted = forbidden.includes('.') && (tail.length < 6 || AMBIGUOUS_DOTTED_TAILS.has(tail.toLowerCase()));
        const cleanForbidden = keepFullDotted ? forbidden : tail;
        rules.push({
          id: makeRuleId(`${sourceFile}:not-swap:${forbidden}:${preferred}`),
          title: `Use "${preferred}" instead of forbidden "${forbidden}"`,
          kind: 'forbidden_identifier',
          severity: 'high',
          category: 'migration-drift',
          enabled: true,
          locked: false,
          sourceFile,
          sourceLine: lineNum,
          pattern: `\\b${escapeRegexLiteral(cleanForbidden)}\\b`,
          replacement: preferred,
          message: `Forbidden identifier \`${cleanForbidden}\` referenced (${sourceFile}:${lineNum}). Must use \`${preferred}\`.`,
          suggestion: `Replace \`${cleanForbidden}\` with \`${preferred}\`.`
        });
        continue;
      }
    }

    // Pattern 2: "never use `X`" / "do not use `X`" / "never use eval()" / "forbidden: `X`"
    const forbidMatch =
      /(?:never\s+use|do\s+not\s+use|don't\s+use|forbidden(?:\s+pattern)?\s*[:\-]|must\s+not\s+(?:call|use))\s+(?:`([^`]{2,80})`|([A-Za-z_$.][A-Za-z0-9_$.]*\s*\(\s*\)))/i.exec(
        line
      );
    const forbidTarget = (forbidMatch?.[1] ?? forbidMatch?.[2])?.trim();
    if (forbidTarget) {
      const target = forbidTarget;
      const cleanFnTarget = target.trimEnd().endsWith(')') && target.includes('(')
        ? target.slice(0, target.lastIndexOf('(')).trimEnd()
        : target;
      const pattern = /\(\s*\)$/.test(target)
        ? `${escapeRegexLiteral(cleanFnTarget)}\\s*\\(`
        : escapeRegexLiteral(target);
      rules.push({
        id: makeRuleId(`${sourceFile}:forbid:${target}`),
        title: `Forbidden pattern "${target}"`,
        kind: 'forbidden_pattern',
        severity: 'high',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        pattern,
        message: `Forbidden code construct \`${target}\` violates ${sourceFile}:${lineNum}.`,
        suggestion: `Remove \`${target}\` and follow ${sourceFile}:${lineNum}.`
      });
      continue;
    }

    // Pattern 3: Dual role requirement e.g. "EITHER `admin` OR `super_admin`"
    const eitherRole =
      /EITHER\s+`([A-Za-z0-9_-]+)`\s+OR\s+`([A-Za-z0-9_-]+)`/i.exec(line);
    if (eitherRole?.[1] && eitherRole[2]) {
      const r1 = eitherRole[1];
      const r2 = eitherRole[2];
      rules.push({
        id: makeRuleId(`${sourceFile}:role-pair:${r1}:${r2}`),
        title: `Admin check must accept both "${r1}" and "${r2}"`,
        kind: 'require_pair',
        severity: 'critical',
        category: 'auth',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        pattern: `\\brole\\s*(?:===?|!==?)\\s*['"]${escapeRegexLiteral(r1)}['"]`,
        requiredPattern: escapeRegexLiteral(r2),
        replacement: `${r1} | ${r2}`,
        message: `Role check matches \`${r1}\` without checking \`${r2}\` (${sourceFile}:${lineNum}).`,
        suggestion: `Accept either \`${r1}\` or \`${r2}\` in authorization checks (e.g., \`['${r1}', '${r2}'].includes(role)\`).`
      });
      continue;
    }

    // Pattern 4: CSRF / header enforcement on mutating routes or fetches
    const csrfBacktickToken = /csrf/i.test(plain)
      ? Array.from(line.matchAll(/`([^`]{1,80})`/g))
          .map((m) => m[1]?.trim() ?? '')
          .find((tok) => /csrf/i.test(tok) && /^[A-Za-z0-9_.*()-]+$/.test(tok))
      : undefined;
    const csrfReq =
      /(?:mutating\s+endpoints?|POST|PUT|DELETE)[\s\S]{0,90}require[sd]?\s+(?:the\s+)?`([A-Za-z0-9_-]*csrf[A-Za-z0-9_-]*)`/i.exec(
        plain
      ) ??
      (csrfBacktickToken ? ([csrfBacktickToken, csrfBacktickToken] as unknown as RegExpExecArray) : null);
    if (csrfReq && csrfReq[1]) {
      const tokenHint = csrfReq[1];
      rules.push({
        id: makeRuleId(`${sourceFile}:csrf:${tokenHint}`),
        title: `Mutating API routes/requests require "${tokenHint}"`,
        kind: 'require_guard',
        severity: 'high',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        pathGlob: '**/api/**',
        pattern: `(?:export\\s+async\\s+function\\s+(?:POST|PUT|PATCH|DELETE)\\b|\\.(?:post|put|patch|delete)\\s*\\()`,
        requiredPattern: `(?:csrf|x-csrf-token|xsrf|verifyCsrf)`,
        replacement: tokenHint,
        message: `Mutating endpoint lacks visible CSRF guard (\`${tokenHint}\` required per ${sourceFile}:${lineNum}).`,
        suggestion: `Validate or attach \`${tokenHint}\` / \`csrfHeaders()\` on state-changing routes.`
      });
      continue;
    }

    // Pattern 5: Forbidden architectural imports e.g. "`ui/` must not import `db/`"
    const importBan =
      /`([^`]+)`\s+must\s+not\s+import\s+`([^`]+)`/i.exec(line);
    if (importBan?.[1] && importBan[2]) {
      let trimmedScope = importBan[1];
      while (trimmedScope.startsWith('/')) trimmedScope = trimmedScope.slice(1);
      while (trimmedScope.endsWith('/')) trimmedScope = trimmedScope.slice(0, -1);
      rules.push({
        id: makeRuleId(`${sourceFile}:import-ban:${importBan[1]}:${importBan[2]}`),
        title: `${importBan[1]} must not import ${importBan[2]}`,
        kind: 'forbidden_import',
        severity: 'high',
        category: 'architecture',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        pathGlob: `*${trimmedScope}*`,
        pattern: `from\\s+['"][^'"]*${escapeRegexLiteral(importBan[2])}[^'"]*['"]`,
        message: `Forbidden cross-layer import from \`${importBan[2]}\` inside \`${importBan[1]}\` (${sourceFile}:${lineNum}).`,
        suggestion: `Route data through an approved service/API boundary instead of importing \`${importBan[2]}\` directly.`
      });
    }
  }

  // Append NLP-extracted English (compromise) & Arabic prose policies cleanly
  for (const r of extractProseRules(sourceFile, content)) {
    rules.push(r);
  }

  // Deduplicate by id
  const deduped = new Map<string, ConstitutionRule>();
  for (const r of rules) {
    if (!deduped.has(r.id)) deduped.set(r.id, r);
  }
  return Array.from(deduped.values());
}

export async function loadRepoConstitution(repoPath: string): Promise<RepoConstitution> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const absPath = safeResolveInside(safeRoot, CONSTITUTION_REL_PATH);
  try {
    const raw = await fs.readFile(absPath, 'utf8');
    const parsed = RepoConstitutionSchema.parse(YAML.parse(raw));
    return parsed;
  } catch {
    return {
      version: 1,
      compiledAt: new Date().toISOString(),
      sources: [],
      rules: []
    };
  }
}

export async function saveRepoConstitution(repoPath: string, constitution: RepoConstitution): Promise<string> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const absPath = safeResolveInside(safeRoot, CONSTITUTION_REL_PATH);
  const header =
    '# Auto-compiled by CodePulse Repo Constitution (0ms / 0-token enforcement)\n' +
    '# Edit enabled: false to mute a rule, or locked: true to preserve custom overrides during sync.\n';
  const yml = header + YAML.stringify(constitution);
  await writeFileAtomic(absPath, yml, safeRoot);
  return CONSTITUTION_REL_PATH;
}

/**
 * Compile AGENTS.md, CLAUDE.md, .cursorrules & .agents/*.md into `.codepulse/constitution.yml`,
 * preserving user toggles (`enabled`) and custom `locked` rules.
 */
export async function syncRepoConstitution(options: {
  repoPath: string;
}): Promise<{ constitution: RepoConstitution; configPath: string; newlyCompiledCount: number }> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const existing = await loadRepoConstitution(safeRoot);
  const existingById = new Map(existing.rules.map((r) => [r.id, r]));

  const sources = await discoverRuleMarkdownFiles(safeRoot);
  const compiledRules: ConstitutionRule[] = [];
  for (const rel of sources) {
    const content = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8').catch(() => '');
    if (!content) continue;
    compiledRules.push(...extractRulesFromInstructionText(rel, content));
  }

  const mergedMap = new Map<string, ConstitutionRule>();
  // Keep locked or user-created custom rules
  for (const prev of existing.rules) {
    if (prev.locked || prev.sourceFile === 'custom') {
      mergedMap.set(prev.id, prev);
    }
  }

  for (const rule of compiledRules) {
    const prev = existingById.get(rule.id);
    if (prev?.locked) {
      mergedMap.set(prev.id, prev);
      continue;
    }
    mergedMap.set(rule.id, {
      ...rule,
      enabled: prev ? prev.enabled : rule.enabled
    });
  }

  const next: RepoConstitution = {
    version: 1,
    compiledAt: new Date().toISOString(),
    sources,
    rules: Array.from(mergedMap.values())
  };
  const configPath = await saveRepoConstitution(safeRoot, next);
  return {
    constitution: next,
    configPath,
    newlyCompiledCount: compiledRules.length
  };
}

export async function toggleConstitutionRule(
  repoPath: string,
  ruleId: string,
  enabled: boolean
): Promise<RepoConstitution> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const current = await loadRepoConstitution(safeRoot);
  const updated: RepoConstitution = {
    ...current,
    rules: current.rules.map((r) => (r.id === ruleId ? { ...r, enabled } : r))
  };
  await saveRepoConstitution(safeRoot, updated);
  return updated;
}

/**
 * Deterministically evaluate `.codepulse/constitution.yml` rules against target files in ~0-5ms (0 LLM tokens).
 */
export async function evaluateConstitutionRules(options: {
  repoPath: string;
  files: string[];
  rules?: ConstitutionRule[];
  contentByFile?: Map<string, string>;
}): Promise<{ findings: ReviewFinding[]; evaluatedRules: number; elapsedMs: number }> {
  const t0 = Date.now();
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const loaded = options.rules ?? (await loadRepoConstitution(safeRoot)).rules;
  const activeRules = loaded.filter((r) => r.enabled);
  if (activeRules.length === 0 || options.files.length === 0) {
    return { findings: [], evaluatedRules: activeRules.length, elapsedMs: Date.now() - t0 };
  }

  const compiled = activeRules
    .map((r) => {
      try {
        const cleanGlob = r.pathGlob?.trim();
        let globMatch: ((p: string) => boolean) | null = null;
        if (cleanGlob) {
          const picomatchFn = createGlobMatcher(cleanGlob, true);
          const fallbackRe = globToRegExp(cleanGlob);
          globMatch = (p: string) => picomatchFn(p) || (fallbackRe ? fallbackRe.test(p) : false);
        }
        return {
          rule: r,
          regex: new RegExp(r.pattern),
          reqRegex: r.requiredPattern ? new RegExp(r.requiredPattern, 'i') : null,
          globMatch
        };
      } catch {
        return null;
      }
    })
    .filter((x): x is NonNullable<typeof x> => Boolean(x));

  const _mergeExample = (override: Partial<RepoConstitution>, base: RepoConstitution) => defu(override, base);
  void _mergeExample;

  const findings: ReviewFinding[] = [];
  const seenKeys = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (!/\.(ts|tsx|js|jsx|mjs|cjs|py|go|java|cs|rs|php|rb|kt|sql|prisma)$/i.test(posix)) continue;
    if (/(?:^|\/)(?:__tests__|tests?|spec|e2e|benchmarks?|fixtures?)\/|(?:\.test\.|\.spec\.)/i.test(posix)) {
      continue;
    }

    let content = options.contentByFile?.get(posix);
    if (content === undefined) {
      content = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8').catch(() => '');
    }
    if (!content) continue;
    const lines = content.split(/\r?\n/);

    for (const item of compiled) {
      if (item.globMatch && !item.globMatch(posix)) continue;

      if (item.rule.kind === 'require_guard') {
        if (item.regex.test(content) && item.reqRegex && !item.reqRegex.test(content)) {
          const hitIdx = Math.max(0, lines.findIndex((l) => item.regex.test(l)));
          const key = `${item.rule.id}:${posix}:${hitIdx + 1}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          findings.push({
            id: `const-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
            severity: item.rule.severity,
            tier: mapSeverityToTier(item.rule.severity),
            confidence: 0.92,
            category: item.rule.category,
            title: `[Constitution] ${item.rule.title}`,
            body: `${item.rule.message}\n\nCompiled from \`${item.rule.sourceFile}:${item.rule.sourceLine}\`.`,
            file: posix,
            line_start: hitIdx + 1,
            line_end: hitIdx + 1,
            source: 'ast',
            rule_id: item.rule.id,
            blast_radius: { risk_score: 76, direct_callers: [], affected_tests: [], impacted_files: [item.rule.sourceFile] },
            recommendation: item.rule.suggestion ?? item.rule.message,
            evidence: maskSecrets((lines[hitIdx] ?? '').trim().slice(0, 180)),
            status: 'open'
          });
        }
        continue;
      }

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? '';
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;
        if (!item.regex.test(line)) continue;

        if (item.rule.kind === 'require_pair' && item.reqRegex) {
          const windowText = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join('\n');
          if (item.reqRegex.test(windowText)) continue;
        }

        const key = `${item.rule.id}:${posix}:${i + 1}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        findings.push({
          id: `const-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
          severity: item.rule.severity,
          tier: mapSeverityToTier(item.rule.severity),
          confidence: 0.93,
          category: item.rule.category,
          title: `[Constitution] ${item.rule.title}`,
          body: `${item.rule.message}\n\nCompiled from \`${item.rule.sourceFile}:${item.rule.sourceLine}\`.`,
          file: posix,
          line_start: i + 1,
          line_end: i + 1,
          source: 'ast',
          rule_id: item.rule.id,
          blast_radius: { risk_score: 74, direct_callers: [], affected_tests: [], impacted_files: [item.rule.sourceFile] },
          recommendation: item.rule.suggestion ?? item.rule.message,
          evidence: maskSecrets(trimmed.slice(0, 180)),
          status: 'open'
        });
      }
    }
  }

  return {
    findings,
    evaluatedRules: activeRules.length,
    elapsedMs: Date.now() - t0
  };
}
