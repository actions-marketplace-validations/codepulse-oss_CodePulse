import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { SourceMapGenerator } from 'source-map';
import {
  CodePulseDatabase,
  TreeSitterGraphIndexer,
  buildRopaDataFlowMap,
  correlateIncidentStackTrace,
  diffGraphqlSchemas,
  diffOpenApiContracts,
  evaluateConstitutionRules,
  extractRulesFromInstructionText,
  indexRegressionHistory,
  runCrossLayerDriftRadar,
  syncRepoConstitution,
  validateCommitOrPrTitle,
  verifyTicketAcceptanceCriteria
} from '../index.js';
import { runCommand } from '../utils/process.js';

test('CP4 Repo Constitution (compromise EN + AR prose rules) and Commitlint catch violations deterministically', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp4-const-'));
  try {
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'AGENTS.md'),
      `# Team Engineering Constitution
- Never log PII or passwords in application logs.
- لا تسجل البيانات الشخصية email أو token في السجلات
- Always wrap multi-step mutations in database transactions.
- No raw SQL string concatenation.
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src', 'bad.ts'),
      `export function handler(email: string, db: any) {
  console.log('User signing in:', email);
  return db.$queryRawUnsafe(\`SELECT * FROM users WHERE email = '\${email}'\`);
}
`,
      'utf8'
    );

    const extracted = extractRulesFromInstructionText('AGENTS.md', await fs.readFile(path.join(dir, 'AGENTS.md'), 'utf8'));
    assert.ok(extracted.length >= 3, 'Expected prose EN + AR rules compiled');

    await syncRepoConstitution({ repoPath: dir });
    const evalRes = await evaluateConstitutionRules({ repoPath: dir, files: ['src/bad.ts'] });
    assert.ok(evalRes.findings.some((f) => /PII|credentials/i.test(f.title)));
    assert.ok(evalRes.findings.some((f) => /raw.*SQL/i.test(f.title)));

    const badCommit = await validateCommitOrPrTitle({ message: 'fixed stuff quickly' });
    assert.equal(badCommit.valid, false);
    assert.ok(badCommit.finding?.rule_id === 'CP-CONST-COMMITLINT');

    const okCommit = await validateCommitOrPrTitle({ message: 'fix(auth): reject expired JWT session tokens' });
    assert.equal(okCommit.valid, true);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP4 Cross-Layer Pricing/Consent Contradiction Oracle ($5/500c vs $2/mo) + Privacy RoPA Sankey PII flow', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp4-oracle-ropa-'));
  try {
    await fs.mkdir(path.join(dir, 'src/web'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src/api'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'PRIVACY.md'),
      `# Privacy Policy
We require explicit cookie consent before loading analytics or tracking scripts.
Users have the right to erasure and can delete personal data at any time under GDPR and Saudi PDPL.
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'TERMS.md'),
      `# Pricing Terms
Pro Plan costs $2/month per workspace. Rate limit is 100 req/min across public APIs.
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src', 'web', 'Pricing.tsx'),
      `export function PricingCard() {
  posthog.init('phc_demo_token');
  return '<div>Pro Tier: $2/mo or Free plan</div>';
}
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src', 'api', 'checkout.ts'),
      `export const rateLimitConfig = { windowMs: 60000, max: 60 };
export async function createCheckoutSession(userEmail: string, nationalId: string) {
  console.log('Charging customer', userEmail, nationalId);
  return { priceCents: 500, planCheck: 'pro' };
}
`,
      'utf8'
    );

    const db = new CodePulseDatabase(':memory:');
    try {
      const repo = db.upsertRepo({ name: 'oracle-test', localPath: dir });
      const indexer = new TreeSitterGraphIndexer(db);
      await indexer.indexRepository(repo.id, dir);
      const nodes = db.getAstNodesForRepo(repo.id);

      const radarFindings = await runCrossLayerDriftRadar(dir, nodes);
      assert.ok(
        radarFindings.some((f) => f.rule_id === 'CP-ORACLE-PRICE-MISMATCH' && f.title.includes('$2') && f.title.includes('500 cents')),
        'Expected $2 vs 500 cents ($5) contradiction'
      );
      assert.ok(radarFindings.some((f) => f.rule_id === 'CP-ORACLE-RATELIMIT-MISMATCH'), 'Expected 100 vs 60 req/min mismatch');
      assert.ok(radarFindings.some((f) => f.rule_id === 'CP-ORACLE-CONSENT'), 'Expected unguarded posthog analytics consent violation');
      assert.ok(radarFindings.some((f) => f.rule_id === 'CP-ORACLE-ERASURE'), 'Expected missing DELETE account erasure endpoint');

      const ropa = await buildRopaDataFlowMap({
        repoPath: dir,
        files: ['src/api/checkout.ts', 'src/web/Pricing.tsx']
      });
      assert.ok(ropa.edges.some((e) => e.piiClass === 'EMAIL' && e.sinkType === 'logger'));
      assert.ok(ropa.edges.some((e) => e.piiClass === 'NATIONAL_ID' && e.sinkType === 'logger'));
      assert.ok(ropa.sankey.nodes.length >= 3 && ropa.sankey.links.length >= 2);
      assert.ok(ropa.findings.some((f) => f.compliance_tags?.includes('Saudi PDPL Art. 11')));
    } finally {
      db.close();
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP4 OpenAPI + GraphQL Breaking Contract Diff catches removed routes/fields accurately', async () => {
  const oasBase = `openapi: 3.0.3
info: { title: Test, version: 1.0.0 }
paths:
  /v1/orders:
    get:
      responses: { '200': { description: OK } }
    post:
      parameters: []
      responses: { '201': { description: Created } }
  /v1/legacy:
    delete:
      responses: { '204': { description: Deleted } }
`;
  const oasHead = `openapi: 3.0.3
info: { title: Test, version: 2.0.0 }
paths:
  /v1/orders:
    get:
      responses: { '200': { description: OK } }
    post:
      parameters:
        - name: idempotencyKey
          in: header
          required: true
      responses: { '201': { description: Created } }
`;

  const oasFindings = await diffOpenApiContracts({
    file: 'openapi.yaml',
    baseContent: oasBase,
    headContent: oasHead
  });
  assert.ok(oasFindings.some((f) => f.rule_id === 'CP-CONTRACT-OAS-BREAKING' && f.title.includes('/v1/legacy')));
  assert.ok(oasFindings.some((f) => f.rule_id === 'CP-CONTRACT-OAS-BREAKING' && f.title.includes('idempotencyKey')));

  const gqlFindings = await diffGraphqlSchemas({
    file: 'schema.graphql',
    baseSdl: 'type Query { order(id: ID!): String, legacySearch: String }',
    headSdl: 'type Query { order(id: ID!): String }'
  });
  assert.ok(gqlFindings.some((f) => f.rule_id === 'CP-CONTRACT-GQL-BREAKING' && f.title.includes('legacySearch')));
});

test('CP4 Incident Correlator (source-map + revert regression history) & Ticket Acceptance Criteria verifier work end-to-end', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp4-inc-tkt-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });
    await fs.mkdir(path.join(dir, 'dist'), { recursive: true });
    await fs.mkdir(path.join(dir, 'docs/rfcs'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'src', 'worker.ts'),
      `export function processPayment(amount: number) {
  if (amount <= 0) throw new Error('Invalid amount');
  return amount * 100;
}
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'dist', 'worker.js'),
      `export function processPayment(amount) { if (amount <= 0) throw new Error('Invalid amount'); return amount * 100; }\n//# sourceMappingURL=worker.js.map\n`,
      'utf8'
    );

    const smGen = new SourceMapGenerator({ file: 'worker.js' });
    smGen.addMapping({
      generated: { line: 1, column: 64 },
      source: '../src/worker.ts',
      original: { line: 2, column: 18 },
      name: 'processPayment'
    });
    await fs.writeFile(path.join(dir, 'dist', 'worker.js.map'), smGen.toString(), 'utf8');

    // Initialize tiny git repo with a revert commit touching src/worker.ts
    await runCommand('git', ['init'], { cwd: dir });
    await runCommand('git', ['config', 'user.email', 'ci@codepulse.dev'], { cwd: dir });
    await runCommand('git', ['config', 'user.name', 'CodePulse CI'], { cwd: dir });
    await runCommand('git', ['add', '.'], { cwd: dir });
    await runCommand('git', ['commit', '-m', 'revert: fix payment rounding regression in worker'], { cwd: dir });

    const repo = db.upsertRepo({ name: 'inc-repo', localPath: dir });
    const regIdx = await indexRegressionHistory({ repoPath: dir, db, repoId: repo.id });
    assert.ok(regIdx.indexedCommits >= 1);

    const sentryPayload = JSON.stringify({
      exception: {
        values: [
          {
            type: 'Error',
            value: 'Invalid amount',
            stacktrace: {
              frames: [
                { filename: 'dist/worker.js', lineno: 1, colno: 65, function: 'processPayment' }
              ]
            }
          }
        ]
      }
    });
    const incReport = await correlateIncidentStackTrace({
      repoPath: dir,
      traceOrPayload: sentryPayload,
      db,
      repoId: repo.id
    });
    assert.equal(incReport.rootCauseCandidate?.mappedViaSourceMap, true);
    assert.equal(incReport.rootCauseCandidate?.resolvedFile, 'src/worker.ts');
    assert.equal(incReport.rootCauseCandidate?.line, 2);
    assert.ok(incReport.historicalRegressions.some((r) => r.kind === 'revert'));

    // Ticket / RFC Acceptance Criteria verification (offline + strict Air-Gap check)
    await fs.writeFile(
      path.join(dir, 'docs/rfcs', 'RFC-042.md'),
      `# RFC-042: Payment Validation
- [x] Must reject non-positive \`amount\` with an error in \`processPayment\`.
- [ ] Must emit \`billing.audit.logged\` telemetry event with HTTP 429 rate-limit guard.
`,
      'utf8'
    );
    const tktReport = await verifyTicketAcceptanceCriteria({
      repoPath: dir,
      files: ['src/worker.ts', 'docs/rfcs/RFC-042.md'],
      connector: {
        provider: 'github',
        airGapMode: true,
        endpointUrl: 'https://api.github.com/repos/acme/app/issues/42'
      }
    });
    assert.ok(tktReport.blockedReason && /Air-Gap/i.test(tktReport.blockedReason));
    assert.equal(tktReport.totalCriteria, 2);
    assert.equal(tktReport.satisfiedCount, 1);
    assert.equal(tktReport.missingCount, 1);
    assert.ok(tktReport.findings.some((f) => f.rule_id === 'CP-TICKET-MISSING-AC' && f.body.includes('billing.audit.logged')));
  } finally {
    db.close();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});
