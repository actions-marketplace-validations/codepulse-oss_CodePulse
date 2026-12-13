import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory } from '../utils/platform.js';

export interface CommitLintReport {
  valid: boolean;
  input: string;
  errors: Array<{ name: string; message: string; level: number }>;
  warnings: Array<{ name: string; message: string; level: number }>;
  finding?: ReviewFinding;
}

const DEFAULT_COMMITLINT_RULES: Record<string, [number, 'always' | 'never', unknown?]> = {
  'type-enum': [
    2,
    'always',
    ['build', 'chore', 'ci', 'docs', 'feat', 'fix', 'perf', 'refactor', 'release', 'revert', 'style', 'test', 'security']
  ],
  'type-empty': [2, 'never'],
  'subject-empty': [2, 'never'],
  'header-max-length': [1, 'always', 120]
};

/**
 * Validate a PR title or git commit message via `@commitlint/core` against repository
 * `.commitlintrc*` config (or clean Conventional Commits defaults).
 */
export async function validateCommitOrPrTitle(options: {
  repoPath?: string;
  message: string;
}): Promise<CommitLintReport> {
  const { lint: commitlintLint, load: commitlintLoad } = await import('@commitlint/core');
  const input = options.message.trim();
  let rules: Record<string, unknown> = DEFAULT_COMMITLINT_RULES;

  if (options.repoPath) {
    try {
      const safeRoot = resolveSafeDirectory(options.repoPath);
      const hasConfig = await Promise.all(
        ['.commitlintrc.json', '.commitlintrc.yml', '.commitlintrc.yaml', '.commitlintrc.js', 'commitlint.config.js', 'commitlint.config.cjs'].map((f) =>
          fs.stat(path.join(safeRoot, f)).then(() => true).catch(() => false)
        )
      );
      if (hasConfig.some(Boolean)) {
        const loaded = await commitlintLoad({}, { cwd: safeRoot }).catch(() => null);
        if (loaded?.rules && Object.keys(loaded.rules).length > 0) {
          rules = loaded.rules as Record<string, unknown>;
        }
      }
    } catch {
      // Fall back to standard Conventional Commits defaults cleanly
    }
  }

  const res = await commitlintLint(
    input,
    rules as Parameters<typeof commitlintLint>[1],
    { defaultIgnores: true }
  );

  const errors = (res.errors ?? []).map((e) => ({
    name: e.name || 'commitlint',
    message: e.message,
    level: e.level ?? 2
  }));
  const warnings = (res.warnings ?? []).map((w) => ({
    name: w.name || 'commitlint',
    message: w.message,
    level: w.level ?? 1
  }));

  let finding: ReviewFinding | undefined;
  if (!res.valid && errors.length > 0) {
    const idSeed = `commitlint:${input.slice(0, 64)}`;
    finding = {
      id: `cmt-${crypto.createHash('sha1').update(idSeed).digest('hex').slice(0, 10)}`,
      severity: 'low',
      tier: mapSeverityToTier('low'),
      confidence: 0.98,
      category: 'style',
      title: `[Commitlint] Non-conforming commit/PR title: "${input.slice(0, 60)}"`,
      body: `Conventional Commit / repository commitlint check failed:\n${errors.map((e) => `- **${e.name}**: ${e.message}`).join('\n')}`,
      file: '.commitlintrc',
      line_start: 1,
      line_end: 1,
      source: 'ast',
      rule_id: 'CP-CONST-COMMITLINT',
      blast_radius: { risk_score: 18, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Use Conventional Commits format, e.g. `feat(scope): concise imperative summary` or `fix(auth): prevent token reuse`.',
      status: 'open'
    };
  }

  return {
    valid: res.valid,
    input,
    errors,
    warnings,
    ...(finding ? { finding } : {})
  };
}
