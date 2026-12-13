import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import YAML from 'yaml';
import { mapSeverityToTier, type FindingSeverity, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

/**
 * Curated canonical 40-char commit SHAs for ubiquitous GitHub Actions so auto-fix patches
 * pin immutable tags deterministically offline (`B16`).
 */
export const CURATED_PINNED_ACTION_SHAS: Record<string, string> = {
  'actions/checkout@v4': 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
  'actions/checkout@v3': 'actions/checkout@f43a0e5ff2bd294095638e18286ca9a3d1956744',
  'actions/setup-node@v4': 'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020',
  'actions/setup-python@v5': 'actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
  'actions/upload-artifact@v4': 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
  'actions/download-artifact@v4': 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093',
  'github/codeql-action/upload-sarif@v3': 'github/codeql-action/upload-sarif@45775bd8235c68ba998cffa5171334d58593da47',
  'docker/setup-buildx-action@v3': 'docker/setup-buildx-action@b5ca514318bd6ebac0fb2aedd5d36ec1b5c232a2',
  'docker/build-push-action@v6': 'docker/build-push-action@263435318d21b7e681c204cd9e86eddd69e5082a'
};

function addCiHit(
  out: ReviewFinding[],
  seen: Set<string>,
  opts: {
    ruleId: string;
    severity: FindingSeverity;
    cwe: string;
    file: string;
    line: number;
    title: string;
    body: string;
    recommendation: string;
    patch?: string;
  }
) {
  const key = `${opts.ruleId}:${opts.file}:${opts.line}`;
  if (seen.has(key)) return;
  seen.add(key);
  out.push({
    id: `cicd-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
    severity: opts.severity,
    tier: mapSeverityToTier(opts.severity),
    confidence: 0.93,
    category: 'iac-docker',
    title: `[CI/CD] ${opts.title}`,
    body: opts.body,
    file: opts.file,
    line_start: opts.line,
    line_end: opts.line,
    source: 'sast',
    rule_id: opts.ruleId,
    cwe: opts.cwe,
    compliance_tags: ['SLSA', 'CI-HARDENING'],
    blast_radius: {
      risk_score: opts.severity === 'critical' ? 92 : opts.severity === 'high' ? 76 : 42,
      direct_callers: [],
      affected_tests: [],
      impacted_files: [opts.file]
    },
    recommendation: opts.recommendation,
    ...(opts.patch ? { patch_suggestion: opts.patch } : {}),
    status: 'open'
  });
}

/**
 * Audit `.github/workflows/*.yml` and `.gitlab-ci.yml` for supply chain hazards,
 * unpinned Actions (with 40-char SHA autofix suggestions), pwn-requests, cache misses,
 * and missing concurrency cancellation (`B16`).
 */
export async function runCicdOptimizerAudit(options: {
  repoPath: string;
  files: string[];
}): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    const isGha = /^\.github\/workflows\/.*\.ya?ml$/i.test(posix);
    const isGitlab = /(?:^|\/)\.gitlab-ci\.ya?ml$/i.test(posix);
    if (!isGha && !isGitlab) continue;

    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 300_000) continue;
      content = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);

    if (isGha) {
      let parsed: Record<string, unknown> | null = null;
      try {
        parsed = YAML.parse(content) as Record<string, unknown> | null;
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== 'object') continue;

      const onCfg = parsed.on ?? (parsed as Record<string, unknown>)['true'];
      const hasPrTrigger =
        typeof onCfg === 'object' &&
        onCfg !== null &&
        ('pull_request' in onCfg || 'pull_request_target' in onCfg);
      const hasPrTarget =
        (typeof onCfg === 'object' && onCfg !== null && 'pull_request_target' in onCfg) ||
        /^\s*pull_request_target\s*:/m.test(content);

      // 1. Pwn-request checkout or untrusted PR interpolation under pull_request_target
      if (hasPrTarget) {
        const unsafeCheckout = /uses:\s*actions\/checkout[\s\S]{0,200}ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)/i.exec(content);
        if (unsafeCheckout) {
          const line = content.slice(0, unsafeCheckout.index).split(/\r?\n/).length;
          addCiHit(findings, seen, {
            ruleId: 'CP-CICD-PWN-REQUEST',
            severity: 'critical',
            cwe: 'CWE-94',
            file: posix,
            line,
            title: '`pull_request_target` checks out untrusted PR head code with write secrets',
            body: 'Checking out `github.event.pull_request.head.sha` inside `pull_request_target` lets external forks execute arbitrary CI scripts with repo write tokens.',
            recommendation: 'Never check out PR head inside `pull_request_target`; split into unprivileged `pull_request` + `workflow_run`.'
          });
        }
      }

      // 2. Unpinned third-party or mutable @vX/@main uses: with 40-char SHA auto-fix
      lines.forEach((lineText, idx) => {
        const m = /^(\s*(?:-\s+)?uses\s*:\s*)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s#]+)/.exec(lineText);
        if (!m) return;
        const actionName = m[2]!;
        const ref = m[3]!.replace(/['"]/g, '');
        if (/^[0-9a-f]{40}$/i.test(ref)) return;
        const lookupKey = `${actionName}@${ref}`;
        const pinnedTarget = CURATED_PINNED_ACTION_SHAS[lookupKey];
        const suggestion = pinnedTarget
          ? `${m[1]}${pinnedTarget} # ${ref}`
          : `${m[1]}${actionName}@<40-char-commit-sha> # ${ref}`;
        const sev: FindingSeverity = !actionName.startsWith('actions/') && (ref === 'main' || ref === 'master') ? 'high' : 'medium';
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-UNPINNED-SHA',
          severity: sev,
          cwe: 'CWE-829',
          file: posix,
          line: idx + 1,
          title: `GitHub Action \`${actionName}@${ref}\` not pinned to an immutable 40-char commit SHA`,
          body: `Mutable tag/branch references (\`@${ref}\`) expose CI workflows to upstream tag hijacking.`,
          recommendation: pinnedTarget
            ? `Pin to verified immutable commit SHA: \`${pinnedTarget}\`.`
            : `Pin \`${actionName}\` to a full 40-character commit SHA.`,
          patch: `-${lineText}\n+${suggestion}`
        });
      });

      // 3. Missing least-privilege permissions block
      if (!parsed.permissions) {
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-MISSING-PERMS',
          severity: 'medium',
          cwe: 'CWE-269',
          file: posix,
          line: 1,
          title: 'Workflow omits explicit least-privilege `permissions` block',
          body: 'Default GITHUB_TOKEN permissions can inherit repo-level read/write defaults across jobs.',
          recommendation: 'Add `permissions:\\n  contents: read` at the top level and elevate per job only where required.'
        });
      }

      // 4. Missing concurrency cancellation on PR workflows
      if (hasPrTrigger && !parsed.concurrency) {
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-CONCURRENCY',
          severity: 'low',
          cwe: 'CWE-400',
          file: posix,
          line: 1,
          title: 'PR workflow lacks `concurrency` cancel-in-progress guard',
          body: 'Rapid follow-up pushes queue redundant stale runs, wasting runner minutes and delaying merge gates.',
          recommendation: 'Add `concurrency: { group: "${{ github.workflow }}-${{ github.ref }}", cancel-in-progress: true }`.'
        });
      }

      // 5. Missing package manager cache in Node/Python workflows
      const usesSetupNode = /actions\/setup-node@/i.test(content) && !/cache\s*:/i.test(content) && !/actions\/cache@/i.test(content);
      const usesSetupPy = /actions\/setup-python@/i.test(content) && !/cache\s*:/i.test(content) && !/actions\/cache@/i.test(content);
      if (usesSetupNode || usesSetupPy) {
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-NO-CACHE',
          severity: 'low',
          cwe: 'CWE-400',
          file: posix,
          line: 1,
          title: 'Workflow installs dependencies without `cache:` enabled',
          body: 'Re-downloading dependencies on every CI run increases pipeline runtime and registry egress.',
          recommendation: usesSetupNode ? "Set `with: { cache: 'npm' }` on `actions/setup-node`." : "Set `with: { cache: 'pip' }` on `actions/setup-python`."
        });
      }
    } else if (isGitlab) {
      if (/\bimage:\s*[^\s:]+:latest\b/i.test(content)) {
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-GITLAB-LATEST',
          severity: 'medium',
          cwe: 'CWE-1104',
          file: posix,
          line: 1,
          title: 'GitLab CI pipeline image uses mutable `:latest` tag',
          body: 'Using `:latest` runner images prevents deterministic CI reproduction.',
          recommendation: 'Pin an immutable image tag with SHA256 digest.'
        });
      }
      if (!/\binterruptible\s*:\s*true\b/i.test(content)) {
        addCiHit(findings, seen, {
          ruleId: 'CP-CICD-GITLAB-INTERRUPTIBLE',
          severity: 'low',
          cwe: 'CWE-400',
          file: posix,
          line: 1,
          title: 'GitLab CI lacks `default: interruptible: true` auto-cancel for redundant pipelines',
          body: 'Superseded MR commits keep stale CI pipelines running unless `interruptible: true` is configured.',
          recommendation: 'Enable `default: { interruptible: true }`.'
        });
      }
    }
  }

  return findings;
}
