import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  ByokAiClient,
  CodePulseDatabase,
  TokenBudgetExceededError,
  TokenBudgeter,
  TreeSitterGraphIndexer,
  filterDiagnosticsToDiff,
  maskSecrets,
  parseErrorFormat,
  parseRdFormat,
  parseSarif,
  parseUnifiedDiff,
  runBuiltinSastOnContent,
  safeResolveInside,
  toPosixPath,
  writeFileAtomic
} from '../index.js';

test('Platform security: path traversal is blocked and secrets are masked', async () => {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-p1-'));
  try {
    const inside = safeResolveInside(tmpRoot, 'sub/report.md');
    assert.ok(inside.startsWith(path.resolve(tmpRoot)));

    assert.throws(() => safeResolveInside(tmpRoot, '../../Windows/System32/evil.md'), /Path traversal blocked/);
    assert.throws(() => safeResolveInside(tmpRoot, 'bad\0file.md'), /null byte/);

    const atomicPath = path.join(tmpRoot, 'atomic.txt');
    await writeFileAtomic(atomicPath, 'hello codepulse', tmpRoot);
    assert.equal(await fs.readFile(atomicPath, 'utf8'), 'hello codepulse');

    assert.equal(toPosixPath('src\\auth\\login.ts'), 'src/auth/login.ts');

    const dummyGeminiKey = ['AIza', 'SyDummyKey', '1234567890123456789012345'].join('');
    const dummyGhToken = ['ghp_', '1234567890abcdefghij', '1234567890'].join('');
    const leaky = `GEMINI=${dummyGeminiKey} GH=${dummyGhToken} DB=postgres://admin:supersecretpass@db.example.com:5432/app`;
    const masked = maskSecrets(leaky);
    assert.ok(!masked.includes(dummyGeminiKey.slice(0, 14)));
    assert.ok(!masked.includes(dummyGhToken.slice(0, 14)));
    assert.ok(!masked.includes('supersecretpass'));
    assert.ok(masked.includes('[REDACTED_GEMINI_KEY]'));
    assert.ok(masked.includes('[REDACTED_GITHUB_TOKEN]'));
    assert.ok(masked.includes('[REDACTED_PASSWORD]'));
  } finally {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }
});

test('SQLite database persists repos, jobs, findings, slices, and output rules', () => {
  const db = new CodePulseDatabase(':memory:');
  try {
    const repo = db.upsertRepo({
      name: 'demo-app',
      localPath: 'C:/Projects/demo-app',
      defaultBranch: 'main'
    });
    assert.equal(repo.name, 'demo-app');

    const job = db.createJob({
      repoId: repo.id,
      target: 'branch_diff',
      mode: 'debate',
      baseRef: 'main',
      headRef: 'feat/billing'
    });
    assert.equal(job.status, 'queued');

    const updated = db.updateJobProgress(job.id, {
      status: 'running',
      progress: 40,
      currentStep: 'Running AST blast radius'
    });
    assert.equal(updated?.progress, 40);

    db.saveFindings(job.id, repo.id, [
      {
        id: 'f-1',
        severity: 'critical',
        tier: 'Blocker / Critical',
        confidence: 0.96,
        category: 'finance',
        title: 'Float arithmetic on invoice total',
        body: 'Using float multiplication causes rounding drift.',
        file: 'src/billing.ts',
        line_start: 12,
        line_end: 12,
        source: 'hybrid',
        blast_radius: {
          risk_score: 82,
          direct_callers: ['src/checkout.ts#createOrder'],
          affected_tests: ['src/__tests__/billing.test.ts'],
          impacted_files: ['src/checkout.ts']
        },
        recommendation: 'Use integer cents.',
        status: 'open'
      }
    ]);

    const loadedFindings = db.getFindingsByJob(job.id);
    assert.equal(loadedFindings.length, 1);
    assert.equal(loadedFindings[0]?.blast_radius.risk_score, 82);

    db.updateFindingStatus('f-1', 'uncertain');
    assert.equal(db.getFinding('f-1')?.status, 'uncertain');

    db.upsertOutputRule({
      id: 'rule-1',
      repoId: repo.id,
      exportDir: './reports',
      filenameTemplate: '{repo}-{branch}-{date}.md',
      autoSave: true,
      postGithubComments: true,
      commentPolicy: 'update_summary',
      minSeverity: 'medium'
    });
    const rule = db.getOutputRuleForRepo(repo.id);
    assert.equal(rule?.autoSave, true);
  } finally {
    db.close();
  }
});

test('Tree-sitter WASM incremental indexer extracts AST graph and computes blast radius', async () => {
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-ts-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await fs.mkdir(path.join(tmpRepo, 'src', '__tests__'), { recursive: true });
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'billing.ts'),
      `export function calculateCharge(cents: number, taxRateBps: number): number {
  return Math.round((cents * (10000 + taxRateBps)) / 10000);
}
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'checkout.ts'),
      `import { calculateCharge } from './billing.js';
export function processPayment(amountCents: number) {
  return calculateCharge(amountCents, 825);
}
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'src', '__tests__', 'billing.test.ts'),
      `import { calculateCharge } from '../billing.js';
export function runBillingSpec() {
  return calculateCharge(1000, 500);
}
`,
      'utf8'
    );

    const repo = db.upsertRepo({ name: 'billing-svc', localPath: tmpRepo });
    const indexer = new TreeSitterGraphIndexer(db);

    const first = await indexer.indexRepository(repo.id, tmpRepo);
    assert.equal(first.totalFilesScanned, 3);
    assert.equal(first.reindexedFiles, 3);
    assert.ok(first.totalNodes >= 6);
    assert.ok(first.totalEdges >= 3);

    // Second run with no changes must skip all files via SHA cache
    const second = await indexer.indexRepository(repo.id, tmpRepo);
    assert.equal(second.reindexedFiles, 0);
    assert.equal(second.skippedUnchanged, 3);

    const blast = indexer.queryBlastRadius(repo.id, ['src/billing.ts'], ['calculateCharge']);
    assert.ok(blast.riskScore > 20, `Expected elevated riskScore, got ${blast.riskScore}`);
    assert.ok(blast.directCallers.some((c) => c.file === 'src/checkout.ts' && c.name === 'processPayment'));
    assert.ok(blast.affectedTests.includes('src/__tests__/billing.test.ts'));
  } finally {
    db.close();
    await fs.rm(tmpRepo, { recursive: true, force: true });
  }
});

test('Universal diagnostic normalizer parses RDFormat, SARIF, errorformat, and filters to diff hunks', () => {
  const rdjson = JSON.stringify({
    source: { name: 'eslint' },
    diagnostics: [
      {
        message: 'Unexpected eval()',
        severity: 'ERROR',
        code: { value: 'no-eval' },
        location: { path: 'src\\app.ts', range: { start: { line: 10, column: 3 }, end: { line: 10, column: 12 } } },
        suggestions: [{ text: 'Remove eval()' }]
      }
    ]
  });
  const rdDiags = parseRdFormat(rdjson);
  assert.equal(rdDiags.length, 1);
  assert.equal(rdDiags[0]?.file, 'src/app.ts');
  assert.equal(rdDiags[0]?.severity, 'critical');
  assert.equal(rdDiags[0]?.suggestion, 'Remove eval()');

  const sarif = JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'semgrep' } },
        results: [
          {
            ruleId: 'ts.sql.injection',
            level: 'error',
            message: { text: 'SQL injection via template string' },
            locations: [
              { physicalLocation: { artifactLocation: { uri: 'src/db.ts' }, region: { startLine: 25, endLine: 26 } } }
            ]
          }
        ]
      }
    ]
  });
  const sarifDiags = parseSarif(sarif);
  assert.equal(sarifDiags.length, 1);
  assert.equal(sarifDiags[0]?.category, 'security');

  const tscOut = 'src/billing.ts(14,5): error TS2322: Type \'string\' is not assignable to type \'number\'.';
  const tscDiags = parseErrorFormat(tscOut, 'tsc');
  assert.equal(tscDiags.length, 1);
  assert.equal(tscDiags[0]?.ruleId, 'TS2322');
  assert.equal(tscDiags[0]?.lineStart, 14);

  const diffFiles = parseUnifiedDiff(`diff --git a/src/db.ts b/src/db.ts
--- a/src/db.ts
+++ b/src/db.ts
@@ -23,2 +24,3 @@ export async function findUser(id: string) {
   const x = 1;
+  return db.query(\`SELECT * FROM users WHERE id = \${id}\`);
 }`);

  assert.equal(diffFiles.length, 1);
  assert.ok(diffFiles[0]?.addedLineSet.has(25));

  const filtered = filterDiagnosticsToDiff(
    [...sarifDiags, { ...tscDiags[0]!, file: 'src/db.ts', lineStart: 99, lineEnd: 99 }],
    diffFiles,
    'added'
  );
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0]?.lineStart, 25);
});

test('Built-in multi-language SAST detects SQLi, PostgREST injection, XSS, and financial float drift', () => {
  const sample = `
export async function badHandler(req: any, db: any, supabase: any) {
  const rows = await db.query(\`SELECT * FROM invoices WHERE user = \${req.body.user}\`);
  const sb = await supabase.from('items').select('*').or(\`name.eq.\${req.query.q}\`);
  const fee = parseFloat(req.body.amount) * 0.029;
  document.body.innerHTML = req.body.bio;
  return { rows, sb, fee };
}
`;
  const findings = runBuiltinSastOnContent('src/routes/pay.ts', sample);
  const ruleIds = new Set(findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('CP-SQL-001'));
  assert.ok(ruleIds.has('CP-SQL-002'));
  assert.ok(ruleIds.has('CP-FIN-001'));
  assert.ok(ruleIds.has('CP-XSS-001'));
});

test('BYOK AI client retries HTTP 429, masks secrets, and enforces token budgets', async () => {
  let calls = 0;
  let sentBody = '';
  const mockFetch: typeof fetch = async (_url, init) => {
    calls++;
    sentBody = String(init?.body ?? '');
    if (calls === 1) {
      return new Response('rate limited', { status: 429, headers: { 'retry-after': '0' } });
    }
    return new Response(
      JSON.stringify({
        candidates: [{ content: { parts: [{ text: '{"ok":true}' }] } }],
        usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 20, totalTokenCount: 120 }
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const budgeter = new TokenBudgeter(250);
  const client = new ByokAiClient(
    {
      provider: 'gemini',
      apiKey: 'test-key-only',
      model: 'gemini-2.5-pro',
      maxRetries: 2,
      fetchImpl: mockFetch
    },
    budgeter
  );

  const res = await client.complete({
    systemPrompt: 'You are a reviewer.',
    userPrompt: 'Review code with leaked token ghp_1234567890abcdefghij1234567890',
    jsonMode: true
  });

  assert.equal(calls, 2);
  assert.equal(res.text, '{"ok":true}');
  assert.ok(!sentBody.includes('ghp_1234567890'), 'Secret must be masked before leaving host');
  assert.equal(budgeter.getUsedTokens(), 120);

  // Exceeding remaining budget (130 tokens left) throws TokenBudgetExceededError
  await assert.rejects(
    () =>
      client.complete({
        systemPrompt: 'sys',
        userPrompt: 'x'.repeat(1000)
      }),
    TokenBudgetExceededError
  );
});
