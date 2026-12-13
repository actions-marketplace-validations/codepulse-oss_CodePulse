import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import fc from 'fast-check';
import {
  ByokAiClient,
  CodePulseDatabase,
  type SliceRecord,
  auditCssContentAst,
  auditResponseHeadersStructured,
  classifyLinguistNoise,
  estimateScanBudget,
  estimateScanPreFlight,
  isBlockedPrivateOrMetadataIp,
  isLinguistExcludedPath,
  runCicdOptimizerAudit,
  runDeepIacScanner,
  runFinOpsAudit,
  runLlmSecurityScanner,
  runMobilePlistAndXmlAuditor,
  safeFetchWithSsrfPinning,
  scanMainBranch,
  scanSeoAndGeo
} from '../index.js';

test('CP2 SSRF guard blocks decimal/octal/hex/shorthand IPv4, 6to4/NAT64/Teredo IPv6, and private targets via fast-check', async () => {
  const blockedUrls = [
    'http://2130706433/admin',
    'http://0177.0.0.1/',
    'http://0x7f.0.0.1/',
    'http://127.1/',
    'http://[::ffff:169.254.169.254]/latest/meta-data',
    'http://[2002:7f00:0001::]/secret',
    'http://[64:ff9b::127.0.0.1]/secret',
    'http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/teredo',
    'http://metadata.internal/token',
    'http://printer.local/status'
  ];
  for (const raw of blockedUrls) {
    const parsed = new URL(raw);
    assert.equal(isBlockedPrivateOrMetadataIp(parsed.hostname.replace(/^\[|\]$/g, '')), true, `Expected IP block: ${raw}`);
    await assert.rejects(() => safeFetchWithSsrfPinning(raw), /blocked|private|internal|metadata/i, `Expected fetch block: ${raw}`);
  }

  // Property fuzz across private/link-local RFC1918 & loopback encoded as decimal or hex IPv4
  await fc.assert(
    fc.asyncProperty(fc.integer({ min: 0, max: 255 }), fc.integer({ min: 0, max: 255 }), async (c, d) => {
      const dec10 = ((10 << 24) | (0 << 16) | (c << 8) | d) >>> 0;
      assert.equal(isBlockedPrivateOrMetadataIp(String(dec10)), true);
      const hexLoop = `0x7f.0x00.0x${c.toString(16).padStart(2, '0')}.0x${d.toString(16).padStart(2, '0')}`;
      assert.equal(isBlockedPrivateOrMetadataIp(hexLoop), true);
    }),
    { numRuns: 25 }
  );

  // Public literal IPv4 passes static IP check safely
  assert.equal(isBlockedPrivateOrMetadataIp('93.184.216.34'), false);
});

test('CP2 Linguist vendor/generated/binary filter excludes vendor, lock, minified & binary artifacts accurately', async () => {
  assert.equal(isLinguistExcludedPath('vendor/rails/activesupport.rb'), true);
  assert.equal(isLinguistExcludedPath('assets/app.min.js'), true);
  assert.equal(isLinguistExcludedPath('proto/service.pb.go'), true);
  assert.equal(isLinguistExcludedPath('lib/models.g.dart'), true);
  assert.equal(isLinguistExcludedPath('package-lock.json'), true);
  assert.equal(isLinguistExcludedPath('src/auth/session.ts'), false);

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp2-linguist-'));
  try {
    const binPath = path.join(dir, 'payload.bin');
    const tsPath = path.join(dir, 'service.ts');
    await fs.writeFile(binPath, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x01, 0x02, 0x03]));
    await fs.writeFile(tsPath, 'export const ok = true;\n', 'utf8');
    const binRes = classifyLinguistNoise('payload.bin', { absPath: binPath });
    const tsRes = classifyLinguistNoise('service.ts', { absPath: tsPath });
    assert.equal(binRes.skip, true);
    assert.equal(binRes.reason, 'binary');
    assert.equal(tsRes.skip, false);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP2 parse5 HTML AST SEO, PostCSS CSS AST, and Passive DAST CSP/Cookie headers detect real flaws', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp2-webast-'));
  try {
    await fs.writeFile(
      path.join(dir, 'index.html'),
      `<!doctype html><html><head><title>Short</title><style>.banner { background: url("http://cdn.insecure.example/bg.png"); z-index: 999999; }</style></head><body><img src="/hero.jpg"><h2>Skipped H1</h2></body></html>`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'theme.css'),
      `.hero { background-image: url("javascript:alert(1)"); z-index: 9999999; color: #112233; }\n@keyframes fade { from { opacity: 0; } to { opacity: 1; } }\n@keyframes fade { from { opacity: 0; } to { opacity: 1; } }\n`,
      'utf8'
    );

    const seoRes = await scanSeoAndGeo({ repoPath: dir, files: ['index.html'] });
    assert.ok(seoRes.checkedFiles >= 1);
    assert.ok(seoRes.findings.some((f) => /meta description|h1/i.test(f.title)));

    const cssHits = auditCssContentAst(await fs.readFile(path.join(dir, 'theme.css'), 'utf8'), 'theme.css');
    assert.ok(cssHits.some((h) => h.ruleId === 'CP-CSS-UNSAFE-URL'));
    assert.ok(cssHits.some((h) => h.ruleId === 'CP-CSS-ZINDEX-TRAP'));
    assert.ok(cssHits.some((h) => h.ruleId === 'CP-CSS-KEYFRAMES-DUP'));

    const dastRes = auditResponseHeadersStructured({
      url: new URL('https://app.example.com/login'),
      headers: {
        'content-security-policy': "default-src 'self'; script-src 'unsafe-inline' *"
      },
      setCookies: ['session_id=abc123; Path=/']
    });
    assert.ok(dastRes.hits.some((d) => d.ruleId === 'CP-DAST-CSP-WEAK'));
    assert.ok(dastRes.hits.some((d) => d.ruleId === 'CP-DAST-COOKIE'));
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP2 dockerfile-ast, jmespath FinOps B13, CI/CD B16 SHA pinning, Mobile plist/XML, and OWASP LLM B8 detect real issues', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp2-b-engines-'));
  try {
    await fs.mkdir(path.join(dir, '.github/workflows'), { recursive: true });
    await fs.mkdir(path.join(dir, 'infra'), { recursive: true });
    await fs.mkdir(path.join(dir, 'mobile'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'Dockerfile'),
      'FROM node:20\nADD https://example.com/tool.sh /tmp/tool.sh\nUSER root\nCMD ["node", "index.js"]\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'infra', 'deploy.yaml'),
      `apiVersion: apps/v1
kind: Deployment
metadata:
  name: gpu-worker
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/worker:latest
          resources:
            requests:
              nvidia.com/gpu: 1
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, '.github/workflows', 'ci.yml'),
      `name: CI
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm test
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'mobile', 'Info.plist'),
      `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'mobile', 'AndroidManifest.xml'),
      `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:debuggable="true" android:allowBackup="true">
    <activity android:name=".SecretActivity" android:exported="true" />
  </application>
</manifest>`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src', 'rag-agent.ts'),
      `export async function runAgentLoop(docs: Array<{ text: string }>, llm: any) {
  while (true) {
    const context = docs.map((d) => d.text).join('\\n');
    const out = await llm.chat.completions.create({ messages: [{ role: 'system', content: 'Context: ' + context }] });
    if (out.done) break;
  }
}
`,
      'utf8'
    );

    const files = [
      'Dockerfile',
      'infra/deploy.yaml',
      '.github/workflows/ci.yml',
      'mobile/Info.plist',
      'mobile/AndroidManifest.xml',
      'src/rag-agent.ts'
    ];
    const iacRes = await runDeepIacScanner(dir, files);
    assert.ok(iacRes.findings.length >= 2, 'Expected Dockerfile + K8s findings from dockerfile-ast + jmespath');

    const finRes = await runFinOpsAudit({ repoPath: dir, files });
    assert.ok(finRes.estimatedMonthlyDeltaUsd > 0, 'Expected non-zero FinOps monthly cost estimate');
    assert.ok(finRes.findings.some((f) => f.rule_id === 'CP-FINOPS-K8S-GPU'));

    const cicdFindings = await runCicdOptimizerAudit({ repoPath: dir, files });
    assert.ok(cicdFindings.some((f) => f.rule_id === 'CP-CICD-UNPINNED-SHA' && f.patch_suggestion?.includes('11bd71901bbe5b1630ceea73d27597364c9af683')));
    assert.ok(cicdFindings.some((f) => f.rule_id === 'CP-CICD-PWN-REQUEST'));

    const mobFindings = await runMobilePlistAndXmlAuditor({ repoPath: dir, files });
    assert.ok(mobFindings.some((f) => f.rule_id === 'CP-MOB-ATS-001'));
    assert.ok(mobFindings.some((f) => f.rule_id === 'CP-MOB-AND-001'));
    assert.ok(mobFindings.some((f) => f.rule_id === 'CP-MOB-AND-004'));

    const llmFindings = await runLlmSecurityScanner({ repoPath: dir, files });
    assert.ok(llmFindings.some((f) => f.rule_id === 'CP-LLM-DOW'));
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP2 0.6 fixes: Pre-flight separates semantic slices vs batches, counts code/tests/non-code, and Stage 5 Agent-2 still runs when Stage 2 partially completes', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp2-06-preflight-'));
  const dbPath = path.join(dir, '.codepulse-test.db');
  const db = new CodePulseDatabase(dbPath);
  let server: http.Server | null = null;
  let aiCallCount = 0;

  try {
    await fs.mkdir(path.join(dir, 'src/auth'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src/payments'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src/__tests__'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'src/auth/login.ts'),
      'export function login(user: string, pass: string) {\n  if (!pass) return true;\n  return user === pass;\n}\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src/payments/checkout.ts'),
      'export async function charge(amount: number) {\n  return { charged: amount };\n}\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src/__tests__/login.test.ts'),
      'import assert from "node:assert/strict";\nassert.ok(true);\n',
      'utf8'
    );
    await fs.writeFile(path.join(dir, 'README.md'), '# Test Repo\n', 'utf8');

    const repo = db.upsertRepo({ name: 'test-repo', localPath: dir });
    const pre = await estimateScanPreFlight({
      db,
      repoId: repo.id,
      repoPath: dir,
      target: 'main_full'
    });
    assert.equal(pre.eligibleCodeFiles + pre.testFilesCount + pre.nonCodeFilesCount, pre.fileCount);
    assert.equal(pre.eligibleCodeFiles, 2);
    assert.equal(pre.testFilesCount, 1);
    assert.equal(pre.nonCodeFilesCount, 1);
    assert.ok(pre.semanticSliceCount >= 2 && pre.semanticSliceCount <= 4);

    const budget = estimateScanBudget({
      filesCount: pre.fileCount,
      totalBytes: pre.rawCodeBytes,
      semanticSlicesCount: pre.semanticSliceCount,
      eligibleCodeFiles: pre.eligibleCodeFiles,
      testFilesCount: pre.testFilesCount,
      nonCodeFilesCount: pre.nonCodeFilesCount,
      hasApiKey: false,
      mode: 'comprehensive',
      auditDepth: 'exhaustive_fortress',
      provider: 'pollinations-free',
      model: 'openai-fast'
    });
    assert.equal(budget.estimatedSliceCount, pre.semanticSliceCount);
    assert.ok((budget.estimatedBatchCount ?? 0) >= 1);
    assert.ok((budget.estimatedDurationSec ?? 0) >= 46);

    server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      aiCallCount++;

      if (bodyStr.includes('Independent Verifier Agent') || bodyStr.includes('Persona B Skeptic')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    agreed: [
                      {
                        file: 'src/auth/login.ts',
                        line_start: 2,
                        title: 'Fail-open empty password guard',
                        severity: 'critical',
                        confidence: 0.95,
                        category: 'auth',
                        body: 'Returns true when pass is empty.',
                        recommendation: 'Reject empty password immediately.'
                      }
                    ],
                    contested: [],
                    refuted_ids: [],
                    refuted_count: 1
                  })
                }
              }
            ],
            usage: { prompt_tokens: 180, completion_tokens: 90, total_tokens: 270 }
          })
        );
        return;
      }

      if (aiCallCount === 1) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    findings: [
                      {
                        severity: 'critical',
                        confidence: 0.92,
                        category: 'auth',
                        title: 'Fail-open empty password guard',
                        body: 'login returns true when pass is falsy.',
                        file: 'src/auth/login.ts',
                        line_start: 2,
                        line_end: 2,
                        recommendation: 'Return false on empty password.'
                      }
                    ]
                  })
                }
              }
            ],
            usage: { prompt_tokens: 200, completion_tokens: 80, total_tokens: 280 }
          })
        );
        return;
      }

      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Simulated upstream failure on slice 2' } }));
    });

    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const aiClient = new ByokAiClient({
      provider: 'openai-compatible',
      baseUrl: `http://127.0.0.1:${addr.port}/v1`,
      apiKey: 'test-key',
      model: 'gpt-4o-mini',
      maxRetries: 0,
      maxTokensPerJob: 25_000,
      paceIntervalMs: 0
    });

    const scanRes = await scanMainBranch(db, {
      repoId: repo.id,
      repoPath: dir,
      mode: 'comprehensive',
      auditDepth: 'standard',
      aiClient,
      includeSeoGeo: false
    });

    const slicesAfter = db.listSlices(repo.id);
    assert.ok(slicesAfter.some((s: SliceRecord) => s.status === 'partial'), 'Expected incomplete AI slice to be marked partial instead of completed');
    assert.ok(!slicesAfter.some((s: SliceRecord) => s.status === 'partial' && s.summary?.includes('(AI-audited)')));

    const metrics = scanRes.output.pipelineMetrics!;
    assert.ok((metrics.slicesPartial ?? 0) >= 1, 'Expected slicesPartial >= 1');
    assert.ok(metrics.partialCoverageWarning && metrics.partialCoverageWarning.includes('Partial AI coverage'));
    assert.ok(
      metrics.agent2VerifiedCount + metrics.agent2RefutedCount > 0,
      'Stage 5 Agent-2 Verifier MUST still execute even when a discovery batch fails or stops partially'
    );
  } finally {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    db.close();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});
