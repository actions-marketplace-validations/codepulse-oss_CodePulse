import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import YAML from 'yaml';
import type { Octokit } from '@octokit/rest';
import { CodePulseDatabase, type ReviewFinding, type ReviewOutput } from '@codepulse-oss/core';
import {
  babysitPrThreads,
  buildPrChecksReply,
  buildPrDescribeReply,
  createWebhookRouter,
  findSimilarHistoricalIssues,
  generateChangelogEntryUpdate,
  mapFindingsToGitHubPr,
  parseFinishingTouchesSelections,
  parsePrCommentCommand,
  pollPrCommentFeedbackSignals,
  resolveStackedPrBase
} from '../index.js';

function makeFinding(id: string, overrides: Partial<ReviewFinding> = {}): ReviewFinding {
  return {
    id,
    severity: 'high',
    confidence: 0.92,
    category: 'security',
    title: `Finding ${id}`,
    body: `Detailed cause for ${id}.`,
    file: 'src/api/orders.ts',
    line_start: 12,
    line_end: 12,
    source: 'sast',
    rule_id: `CP-SEC-${id}`,
    blast_radius: { risk_score: 75, direct_callers: ['checkoutHandler'], affected_tests: ['orders.test.ts'], impacted_files: [] },
    recommendation: `Fix ${id} cleanly.`,
    patch_suggestion: '-  const q = `SELECT * FROM orders WHERE id=${id}`;\n+  const q = "SELECT * FROM orders WHERE id=$1";',
    status: 'open',
    ...overrides
  };
}

test('CP5 Quiet mode filters minor style/low nits out of inline comments while enforcing IDE deep links & AI Agent prompts', () => {
  const diff = `diff --git a/src/api/orders.ts b/src/api/orders.ts
--- a/src/api/orders.ts
+++ b/src/api/orders.ts
@@ -10,4 +10,5 @@ export function getOrder(id: string) {
   const ok = true;
+  const q = \`SELECT * FROM orders WHERE id=\${id}\`;
+  console.log(q);
   return ok;
 }`;

  const output: ReviewOutput = {
    verdict: 'needs-attention',
    summary: 'Security & minor style findings detected.',
    merge_gate: { passed: false, blockers_count: 1, high_count: 0, reason: 'Critical SQLi' },
    findings: [
      makeFinding('CRIT1', { severity: 'critical', line_start: 11, line_end: 11 }),
      makeFinding('NIT1', { severity: 'low', category: 'style', line_start: 12, line_end: 12, rule_id: 'CP-STYLE-LOG' }),
      makeFinding('DEMOTED1', { severity: 'high', line_start: 11, line_end: 11, rule_id: 'CP-NOISY-DEMO' })
    ],
    next_steps: ['Parameterize query']
  };

  const quietMapped = mapFindingsToGitHubPr(output, diff, {
    owner: 'codepulse-oss',
    repo: 'CodePulse',
    commitSha: 'deadbeef1234',
    reviewNoise: 'quiet',
    demotedRuleIds: ['CP-NOISY-DEMO'],
    isIncrementalDelta: true,
    incrementalCommits: ['abc1234'],
    stackedParentPrNumber: 88
  });

  assert.equal(quietMapped.inlineComments.length, 1);
  assert.equal(quietMapped.inlineComments[0]?.findingId, 'CRIT1');
  assert.equal(quietMapped.quietCollapsedCount, 2);
  const body = quietMapped.inlineComments[0]!.body;
  assert.ok(body.includes('Prompt for AI Agents'));
  assert.ok(body.includes('Claude Code / Cursor / Codex / Copilot'));
  assert.ok(body.includes('codepulse://open?'));
  assert.ok(body.includes('vscode://file/'));
  assert.ok(quietMapped.summaryBody.includes('Incremental Delta'));
  assert.ok(quietMapped.summaryBody.includes('Stacked Base: `PR #88`'));
  assert.ok(quietMapped.summaryBody.includes('collapsed in quiet mode'));
});

test('CP5 30+ file PR triggers Structured PR Walkthrough (chapters, mechanical collapse, 3 intent Qs) + sequenceDiagram + Finishing Touches', () => {
  const sections: string[] = [];
  for (let i = 0; i < 30; i++) {
    const filePath =
      i === 0
        ? 'package-lock.json'
        : i < 10
          ? `src/auth/guard-${i}.ts`
          : i < 20
            ? `src/db/migration-${i}.sql`
            : `src/routes/endpoint-${i}.ts`;
    sections.push(
      `diff --git a/${filePath} b/${filePath}\n--- a/${filePath}\n+++ b/${filePath}\n@@ -1,1 +1,2 @@\n const a = 1;\n+const b = ${i};`
    );
  }
  const largeDiff = sections.join('\n');

  const output: ReviewOutput = {
    verdict: 'approve',
    summary: 'Large multi-layer PR.',
    merge_gate: { passed: true, blockers_count: 0, high_count: 0, reason: 'Clean' },
    findings: [],
    next_steps: []
  };

  const mapped = mapFindingsToGitHubPr(output, largeDiff);
  assert.equal(mapped.structuredWalkthroughUsed, true);
  assert.ok(mapped.summaryBody.includes('Structured PR Walkthrough (30 files'));
  assert.ok(mapped.summaryBody.includes('Chapter 1: Security, Auth & Access Control'));
  assert.ok(mapped.summaryBody.includes('Mechanical / Lockfile / Generated Changes'));
  assert.ok(mapped.summaryBody.includes('3 Business-Intent Verification Questions'));
  assert.ok(mapped.summaryBody.includes('sequenceDiagram'));
  assert.ok(mapped.summaryBody.includes('flowchart LR'));
  assert.ok(mapped.summaryBody.includes('codepulse:ft:docstrings'));
  assert.ok(mapped.summaryBody.includes('codepulse:ft:tests'));
});

test('CP5 Slash commands (/describe, /checks, /ask, /similar_issue, /update_changelog), stacked PRs & synchronize auto-resolve work', async () => {
  assert.equal(parsePrCommentCommand('/describe')?.command, 'describe');
  assert.equal(parsePrCommentCommand('/checks')?.command, 'checks');
  assert.equal(parsePrCommentCommand('/ask why does auth fail?')?.command, 'ask');
  assert.equal(parsePrCommentCommand('/similar_issue sqli')?.command, 'similar_issue');
  assert.equal(parsePrCommentCommand('/update_changelog feat(auth): enforce mfa')?.command, 'update_changelog');

  const stacked = resolveStackedPrBase(102, [
    { number: 101, title: 'feat: base auth', headRef: 'feat/auth-base', baseRef: 'main' },
    { number: 102, title: 'feat: oauth layer', headRef: 'feat/oauth', baseRef: 'feat/auth-base' }
  ]);
  assert.equal(stacked?.isStacked, true);
  assert.equal(stacked?.parentPrNumber, 101);
  assert.equal(stacked?.baseRef, 'feat/auth-base');

  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'cp5-pr-bot-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await fs.writeFile(path.join(tmpRepo, 'AGENTS.md'), '- Never use `eval()`.\n', 'utf8');
    await fs.mkdir(path.join(tmpRepo, 'src'), { recursive: true });
    await fs.writeFile(path.join(tmpRepo, 'src', 'index.ts'), 'export function ok() { return eval("1"); }\n', 'utf8');
    await fs.writeFile(path.join(tmpRepo, 'CHANGELOG.md'), '# Changelog\n\n## [Unreleased]\n\n', 'utf8');

    const diff = `diff --git a/src/index.ts b/src/index.ts\n--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1,1 +1,1 @@\n-export const x = 1;\n+export const x = 2;\ndiff --git a/AGENTS.md b/AGENTS.md\n--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1,1 +1,1 @@\n-old\n+new`;
    const desc = buildPrDescribeReply({ prTitle: 'feat: auth cleanup', prDiffText: diff });
    assert.ok(desc.includes('sequenceDiagram'));

    const checks = await buildPrChecksReply({
      repoPath: tmpRepo,
      changedFiles: ['src/index.ts'],
      prTitle: 'feat(core): update evaluator',
      prDiffText: diff
    });
    assert.ok(checks.markdown.includes('Repo Constitution'));
    assert.ok(checks.markdown.includes('Commitlint PR Title'));
    assert.ok(checks.constitutionViolations >= 1);

    const repo = db.upsertRepo({ name: 'acme/app', localPath: tmpRepo, githubOwner: 'acme', githubRepo: 'app' });
    const job = db.createJob({ repoId: repo.id, target: 'pr', mode: 'debate', prNumber: 12 });
    db.saveFindings(job.id, repo.id, [
      makeFinding('SQL1', { title: 'SQL injection in checkout query', rule_id: 'CP-SQL-001' })
    ]);
    const similar = findSimilarHistoricalIssues({ db, repoId: repo.id, query: 'SQL injection checkout' });
    assert.ok(similar.matches.length >= 1);
    assert.ok(similar.markdown.includes('SQL injection'));

    const cl = await generateChangelogEntryUpdate({
      repoPath: tmpRepo,
      prNumber: 45,
      commits: ['feat(auth): add hardware key support', 'fix(sql): parameterize order lookup'],
      writeToDisk: true
    });
    assert.ok(cl.updatedContent?.includes('### Added'));
    assert.ok(cl.updatedContent?.includes('### Fixed'));
    assert.ok(cl.updatedContent?.includes('#45'));

    // Synchronize auto-resolve thread test
    db.upsertPrThread({
      id: `${repo.id}:pr12:SQL1`,
      repoId: repo.id,
      prNumber: 12,
      githubCommentId: null,
      file: 'src/index.ts',
      line: 1,
      findingId: 'SQL1',
      status: 'open',
      lastCommitSha: '1111111',
      roundNumber: 1
    });
    const bab = await babysitPrThreads({
      db,
      repoId: repo.id,
      owner: 'acme',
      repo: 'app',
      prNumber: 12,
      headSha: '2222222',
      latestReview: {
        verdict: 'approve',
        summary: 'Fixed',
        merge_gate: { passed: true, blockers_count: 0, high_count: 0, reason: 'Clean' },
        findings: [],
        next_steps: []
      },
      prDiffText: diff,
      isIncrementalScope: true
    });
    assert.deepEqual(bab.resolvedThreads, [`${repo.id}:pr12:SQL1`]);
  } finally {
    db.close();
    await fs.rm(tmpRepo, { recursive: true, force: true }).catch(() => undefined);
  }
});

test('CP5 Reaction/reply feedback persists weighted suppression telemetry, Finishing Touches webhook fires & action.yml is valid', async () => {
  const db = new CodePulseDatabase(':memory:');
  try {
    const repo = db.upsertRepo({ name: 'acme/app', githubOwner: 'acme', githubRepo: 'app' });
    const fakeOctokit = {
      pulls: {
        listReviewComments: async () => ({
          data: [
            { id: 100, body: 'Rule: `CP-NOISY-99`\n<sub>CodePulse Finding ID: `f-99`</sub>' },
            { id: 101, in_reply_to_id: 100, body: 'False positive in test helper', user: { login: 'dev1' } }
          ]
        })
      },
      reactions: {
        listForPullRequestReviewComment: async () => ({
          data: [
            { id: 9001, content: '-1', user: { login: 'dev2' } },
            { id: 9002, content: '-1', user: { login: 'dev3' } }
          ]
        })
      }
    } as unknown as Octokit;

    const count = await pollPrCommentFeedbackSignals({
      octokit: fakeOctokit,
      db,
      repoId: repo.id,
      owner: 'acme',
      repo: 'app',
      prNumber: 77
    });
    assert.equal(count, 3);
    const fb = db.getRepoRuleFeedback(repo.id, 'CP-NOISY-99');
    assert.ok(fb);
    assert.equal(fb!.thumbsDown, 2);
    assert.equal(fb!.fpReports, 1);
    assert.equal(fb!.autoDemoted, true);

    // Finishing Touches selection + webhook routing check
    const prevBody = '<!-- codepulse-summary -->\n- [ ] <!-- codepulse:ft:docstrings --> Add docstrings\n- [ ] <!-- codepulse:ft:tests --> Generate unit tests';
    const nextBody = '<!-- codepulse-summary -->\n- [x] <!-- codepulse:ft:docstrings --> Add docstrings\n- [ ] <!-- codepulse:ft:tests --> Generate unit tests';
    assert.deepEqual(parseFinishingTouchesSelections(nextBody, prevBody), ['add_docs']);

    const secret = 'cp5-secret';
    let capturedFt: string[] | undefined;
    const hooks = createWebhookRouter(secret, (t) => {
      if (t.type === 'pr_finishing_touches') capturedFt = t.finishingTouches;
    });
    const payloadStr = JSON.stringify({
      action: 'edited',
      issue: { number: 77, pull_request: {} },
      comment: { id: 500, body: nextBody, user: { login: 'maintainer' } },
      changes: { body: { from: prevBody } },
      repository: { name: 'app', default_branch: 'main', owner: { login: 'acme' } }
    });
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(payloadStr).digest('hex');
    await hooks.verifyAndReceive({ id: 'evt-ft-1', name: 'issue_comment', signature: sig, payload: payloadStr });
    assert.deepEqual(capturedFt, ['add_docs']);

    // Validate root action.yml YAML cleanly
    const actionYmlPath = path.resolve(import.meta.dirname, '../../../../action.yml');
    const parsedAction = YAML.parse(await fs.readFile(actionYmlPath, 'utf8')) as {
      name: string;
      inputs: Record<string, unknown>;
      runs: { using: string };
    };
    assert.ok(parsedAction.name.includes('CodePulse'));
    assert.ok(parsedAction.inputs.review_noise);
    assert.ok(parsedAction.inputs.post_pr);
    assert.equal(parsedAction.runs.using, 'composite');
  } finally {
    db.close();
  }
});
