import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import {
  FindingCategorySchema,
  FindingSeveritySchema,
  type NormalizedDiagnostic
} from '../types/review.js';
import { maskSecrets, toPosixPath } from '../utils/platform.js';

export const DomainRuleSchema = z.object({
  id: z.string().min(1),
  severity: FindingSeveritySchema,
  category: FindingCategorySchema,
  extensions: z.array(z.string()).optional(),
  pattern: z.string().min(1),
  excludePattern: z.string().optional(),
  message: z.string().min(1),
  suggestion: z.string().optional()
});

export const DomainRulePackSchema = z.object({
  id: z.string().min(1).optional(),
  name: z.string().min(1),
  version: z.string().default('1.0.0'),
  tier: z.enum(['community', 'enterprise']).default('community'),
  description: z.string().optional(),
  controls: z.array(z.string()).optional(),
  rules: z.array(DomainRuleSchema)
});

export type DomainRulePack = z.infer<typeof DomainRulePackSchema>;

export interface RulePackLoadError {
  file: string;
  error: string;
}

export async function loadRulePacksWithDiagnostics(repoPath: string): Promise<{
  packs: DomainRulePack[];
  errors: RulePackLoadError[];
}> {
  const dirs = [
    path.join(repoPath, '.codepulse', 'rule-packs'),
    path.join(repoPath, 'rule-packs')
  ];
  const packs: DomainRulePack[] = [];
  const errors: RulePackLoadError[] = [];
  const seenNames = new Set<string>();

  for (const dir of dirs) {
    let entries: string[] = [];
    try {
      entries = await fs.readdir(dir);
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (!entry.endsWith('.json')) continue;
      const fullPath = path.join(dir, entry);
      try {
        const raw = await fs.readFile(fullPath, 'utf8');
        const parsed = DomainRulePackSchema.parse(JSON.parse(raw));
        if (!seenNames.has(parsed.name)) {
          seenNames.add(parsed.name);
          packs.push(parsed);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push({ file: toPosixPath(fullPath), error: msg });
      }
    }
  }

  return { packs, errors };
}

/**
 * Load pluggable JSON rule packs from `<repoPath>/.codepulse/rule-packs/*.json`
 * and `<repoPath>/rule-packs/*.json`, logging explicit validation errors for invalid packs.
 */
export async function loadRulePacks(repoPath: string): Promise<DomainRulePack[]> {
  const { packs, errors } = await loadRulePacksWithDiagnostics(repoPath);
  for (const e of errors) {
    console.warn(`[CodePulse] Invalid rule pack "${e.file}": ${e.error}`);
  }
  return packs;
}

/**
 * Execute loaded domain rule packs against file contents.
 */
export function runRulePacksOnContent(
  filePath: string,
  content: string,
  packs: DomainRulePack[]
): NormalizedDiagnostic[] {
  if (packs.length === 0) return [];
  const posixPath = toPosixPath(filePath);
  const isTestOrBench = /(?:^|\/)(?:__tests__|tests?|spec|benchmarks?|fixtures?|e2e)\/|(?:\.test\.|\.spec\.|_test\.)/i.test(posixPath);
  const isScannerSelfFile = /(?:^|\/)(?:sast\/(?:builtin-rules|secret-registry|ast-queries|ast-grep-runner|rule-packs)|audit\/(?:extended-detectors|variant-hunter|taint-tracker|passive-dast-headers|universal-domain-scanners|llm-security-scanner))\.ts$/i.test(posixPath);
  if (isTestOrBench || isScannerSelfFile) return [];
  const dotIdx = posixPath.lastIndexOf('.');
  const ext = dotIdx >= 0 ? posixPath.slice(dotIdx).toLowerCase() : '';
  const lines = content.split(/\r?\n/);
  const diagnostics: NormalizedDiagnostic[] = [];

  for (const pack of packs) {
    for (const rule of pack.rules) {
      if (rule.extensions && rule.extensions.length > 0 && !rule.extensions.includes(ext)) {
        continue;
      }
      let regex: RegExp;
      let excludeRegex: RegExp | null = null;
      try {
        regex = new RegExp(rule.pattern, 'i');
        if (rule.excludePattern) excludeRegex = new RegExp(rule.excludePattern, 'i');
      } catch {
        continue;
      }

      let inBlockComment = false;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? '';
        const trimmed = line.trim();
        if (inBlockComment) {
          if (trimmed.includes('*/')) inBlockComment = false;
          continue;
        }
        if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;
        if (trimmed.startsWith('/*')) {
          if (!trimmed.includes('*/')) inBlockComment = true;
          continue;
        }
        // Skip metadata/rule-description string literals (`message:`, `title:`, `body:`, `pattern:`, `suggestion:`)
        if (/^(?:title|message|body|description|pattern|suggestion|recommendation)\s*:\s*['"`]/i.test(trimmed)) {
          continue;
        }
        if (!regex.test(line)) continue;
        if (excludeRegex && excludeRegex.test(line)) continue;

        diagnostics.push({
          ruleId: rule.id,
          tool: `pack:${pack.name}`,
          severity: rule.severity,
          category: rule.category,
          file: posixPath,
          lineStart: i + 1,
          lineEnd: i + 1,
          message: rule.message,
          suggestion: rule.suggestion,
          snippet: maskSecrets(trimmed.slice(0, 200))
        });
      }
    }
  }

  return diagnostics;
}
