import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  analyzeDeadCodeAndUnusedDeps,
  auditCssContentAst,
  buildRopaDataFlowMap,
  buildValidatedReviewOutput,
  computeExecutiveHealthScore,
  deduplicateCanonicalFindings,
  detectProjectFramework,
  discoverEligibleProjectFilesWithStats,
  isIgnoredAssetFile,
  isLikelyMinifiedContent,
  renderReviewMarkdown,
  runArchitectureAndI18nAudit,
  runCssAuditor,
  runExtendedDetectors,
  scanSeoAndGeo,
  type ReviewFinding
} from '../index.js';

function makeFinding(overrides: Partial<ReviewFinding> = {}): ReviewFinding {
  return {
    id: overrides.id ?? 'f-1',
    severity: overrides.severity ?? 'high',
    tier: overrides.tier ?? 'Important / Major',
    confidence: overrides.confidence ?? 0.9,
    category: overrides.category ?? 'reliability',
    title: overrides.title ?? 'Empty catch block',
    body: overrides.body ?? 'Empty catch swallows error.',
    file: overrides.file ?? 'src/widget.ts',
    line_start: overrides.line_start ?? 10,
    line_end: overrides.line_end ?? 10,
    source: overrides.source ?? 'sast',
    rule_id: overrides.rule_id,
    cwe: overrides.cwe,
    blast_radius: overrides.blast_radius ?? {
      risk_score: 40,
      direct_callers: [],
      affected_tests: [],
      impacted_files: []
    },
    recommendation: overrides.recommendation ?? 'Handle error explicitly.',
    status: overrides.status ?? 'open',
    ...overrides
  };
}

test('v3.4.2 build artifacts, _astro/, hashed chunks, and minified vendor bundles are skipped by default', async () => {
  assert.equal(isIgnoredAssetFile('_astro/ScrollTrigger.AbC12345.js'), true);
  assert.equal(isIgnoredAssetFile('SplitText.d4e5f6g7.js'), true);
  assert.equal(isIgnoredAssetFile('ClientRouter.X9y8Z7w6.js'), true);
  assert.equal(isIgnoredAssetFile('index.CQpRpYNk.js'), true);
  assert.equal(isIgnoredAssetFile('src/services/auth.service.ts'), false);
  assert.equal(isIgnoredAssetFile('src/app.js'), false);

  const minified = '/*! GSAP 3.12.5 */\n' + 'var a=1;'.repeat(120);
  assert.equal(isLikelyMinifiedContent(minified, 'assets/gsap.js'), true);
  assert.equal(isLikelyMinifiedContent('export function greet(name: string) {\n  return `hi ${name}`;\n}\n', 'src/greet.ts'), false);

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-filter-'));
  try {
    await fs.mkdir(path.join(dir, '_astro'), { recursive: true });
    await fs.mkdir(path.join(dir, 'dist'), { recursive: true });
    await fs.mkdir(path.join(dir, 'api'), { recursive: true });
    await fs.writeFile(path.join(dir, 'index.html'), '<!doctype html><html><head><title>Starshift Tech</title></head><body><h1>Starshift</h1></body></html>', 'utf8');
    await fs.writeFile(path.join(dir, '_astro', 'index.CQpRpYNk.js'), minified, 'utf8');
    await fs.writeFile(path.join(dir, '_astro', 'ScrollTrigger.AbC12345.js'), minified, 'utf8');
    await fs.writeFile(path.join(dir, 'dist', 'bundle.js'), minified, 'utf8');
    await fs.writeFile(path.join(dir, 'api', 'subscribe.js'), 'export default async function handler(req, res) { return res.status(200).json({ ok: true }); }\n', 'utf8');

    const defaultRes = await discoverEligibleProjectFilesWithStats(dir);
    assert.ok(defaultRes.files.includes('index.html'));
    assert.ok(defaultRes.files.includes('api/subscribe.js'));
    assert.equal(defaultRes.files.some((f) => f.includes('_astro/')), false);
    assert.equal(defaultRes.files.some((f) => f.includes('dist/')), false);
    assert.ok(defaultRes.skippedBuildArtifactsCount >= 3);

    const optInRes = await discoverEligibleProjectFilesWithStats(dir, undefined, { includeBuildArtifacts: true });
    assert.ok(optInRes.files.some((f) => f.includes('_astro/index.CQpRpYNk.js')));

    // Extended detectors & CSS auditor must ignore minified files even if passed explicitly
    const minCss = '/*! tailwindcss v3.4.0 */' + '.a{color:#111;background:#222;--x:1}'.repeat(40);
    await fs.writeFile(path.join(dir, 'styles.css'), minCss, 'utf8');
    const cssRes = await runCssAuditor({ repoPath: dir, files: ['styles.css'] });
    assert.equal(cssRes.length, 0);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('v3.4.2 canonical deduplication merges overlapping AST + SAST rules and calibrates severity', async () => {
  const astCatch = makeFinding({
    id: 'ast-1',
    rule_id: 'CP-AST-EMPTY-CATCH',
    cwe: 'CWE-390',
    source: 'ast',
    severity: 'medium',
    title: 'Empty `catch` block silently swallows runtime exceptions.',
    file: 'src/ui/tooltip.ts',
    line_start: 42,
    line_end: 42
  });
  const sastCatch = makeFinding({
    id: 'sast-1',
    rule_id: 'CP-REL-001',
    source: 'sast',
    severity: 'medium',
    title: 'Empty `catch {}` block silently swallows errors without handling or logging.',
    file: 'src/ui/tooltip.ts',
    line_start: 42,
    line_end: 42
  });
  const { findings, deduplicatedCount } = deduplicateCanonicalFindings([astCatch, sastCatch]);
  assert.equal(findings.length, 1);
  assert.equal(deduplicatedCount, 1);
  assert.ok(findings[0]!.corroborated_by?.includes('codepulse-ast'));
  assert.ok(findings[0]!.corroborated_by?.includes('codepulse-sast'));

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-sev-'));
  try {
    await fs.mkdir(path.join(dir, 'src', 'ui'), { recursive: true });
    await fs.mkdir(path.join(dir, 'api'), { recursive: true });
    await fs.writeFile(path.join(dir, 'src', 'ui', 'widget.ts'), 'export function read() { try { return 1; } catch {} }\n', 'utf8');
    await fs.writeFile(path.join(dir, 'api', 'charge.ts'), 'export default async function handler(req, res) { try { return res.end("ok"); } catch {} }\n', 'utf8');
    const diags = await runExtendedDetectors({ repoPath: dir, files: ['src/ui/widget.ts', 'api/charge.ts'] });
    const uiCatch = diags.find((d) => d.file === 'src/ui/widget.ts' && d.ruleId === 'CP-REL-001');
    const apiCatch = diags.find((d) => d.file === 'api/charge.ts' && d.ruleId === 'CP-REL-001');
    const apiRl = diags.find((d) => d.file === 'api/charge.ts' && d.ruleId === 'CP-SEC-RATELIMIT-001');
    assert.equal(uiCatch?.severity, 'medium');
    assert.equal(apiCatch?.severity, 'high');
    assert.ok(apiRl, 'Expected missing rate-limit advisory on api/charge.ts');
    assert.equal(apiRl?.severity, 'medium');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('v3.4.2 degraded/partial AI verification never falsely hard-blocks Merge Gate on unverified heuristics', () => {
  const unverifiedHeuristic = makeFinding({
    id: 'h-1',
    rule_id: 'CP-CUSTOM-HEURISTIC',
    source: 'ast',
    severity: 'high',
    category: 'architecture',
    verificationStatus: 'unverified'
  });
  const degradedOutput = buildValidatedReviewOutput(
    '7-Stage audit [DEGRADED] (0 AI-verified, 0 high-signal static, 1 unverified heuristic).',
    [unverifiedHeuristic],
    [],
    {
      pipelineMetrics: {
        stagesCompleted: 7,
        stagesTotal: 7,
        scanStatus: 'degraded',
        filesAuditedByAi: 0,
        totalEligibleFiles: 12,
        actualTokensUsed: 0,
        agent2VerifiedCount: 0,
        agent2RefutedCount: 0,
        verifierFailedBatches: 1,
        verifierError: 'circuit breaker open'
      }
    }
  );
  assert.equal(degradedOutput.merge_gate.passed, true);
  assert.equal(degradedOutput.merge_gate.degraded, true);
  assert.equal(degradedOutput.merge_gate.unverified_high_count, 1);

  // Genuine static-verified PII leak STILL blocks Merge Gate even when AI is degraded
  const realPiiLeak = makeFinding({
    id: 'pii-1',
    rule_id: 'CP-PII-EMAIL',
    cwe: 'CWE-359',
    severity: 'high',
    category: 'security',
    verificationStatus: 'static_verified'
  });
  const blockedOutput = buildValidatedReviewOutput(
    '7-Stage audit [DEGRADED].',
    [unverifiedHeuristic, realPiiLeak],
    [],
    {
      pipelineMetrics: {
        stagesCompleted: 7,
        stagesTotal: 7,
        scanStatus: 'degraded',
        filesAuditedByAi: 0,
        totalEligibleFiles: 12,
        actualTokensUsed: 0,
        agent2VerifiedCount: 0,
        agent2RefutedCount: 0
      }
    }
  );
  assert.equal(blockedOutput.merge_gate.passed, false);
  assert.equal(blockedOutput.merge_gate.high_count, 1);
});

test('v3.4.2 RoPA PII engine catches email in url_query template strings, password in response, and analytics leaks', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-pii-'));
  try {
    await fs.mkdir(path.join(dir, 'api'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'api', 'magic-link.ts'),
      [
        'export default async function handler(req, res) {',
        '  const { email, password } = req.body;',
        '  const link = `https://starshift.tech/verify?email=${email}`;',
        '  gtag("event", "signup", { email });',
        '  return res.json({ ok: true, link, password });',
        '}'
      ].join('\n'),
      'utf8'
    );
    const ropa = await buildRopaDataFlowMap({ repoPath: dir, files: ['api/magic-link.ts'] });
    assert.ok(ropa.edges.some((e) => e.piiClass === 'EMAIL' && e.sinkType === 'url_query'));
    assert.ok(ropa.edges.some((e) => e.piiClass === 'EMAIL' && e.sinkType === 'analytics'));
    assert.ok(ropa.edges.some((e) => e.piiClass === 'PASSWORD' && e.sinkType === 'response_leak'));
    const urlLeak = ropa.findings.find((f) => f.rule_id === 'CP-PII-EMAIL' && f.title.includes('url_query'));
    assert.equal(urlLeak?.severity, 'high');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('v3.4.2 static HTML <script src> and vercel.json prevent dead-code false positives', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-html-'));
  try {
    await fs.mkdir(path.join(dir, 'js'), { recursive: true });
    await fs.mkdir(path.join(dir, 'api'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'index.html'),
      '<!doctype html><html><head><link rel="modulepreload" href="/js/HeroVortex.js"></head><body><script type="module" src="./js/HeroVortex.js"></script></body></html>',
      'utf8'
    );
    await fs.writeFile(path.join(dir, 'js', 'HeroVortex.js'), 'export function start() { return true; }\n', 'utf8');
    await fs.writeFile(path.join(dir, 'js', 'actuallyDead.js'), 'export function unused() { return 0; }\n', 'utf8');
    await fs.writeFile(path.join(dir, 'api', 'contact.js'), 'export default function handler() {}\n', 'utf8');
    await fs.writeFile(
      path.join(dir, 'vercel.json'),
      JSON.stringify({ outputDirectory: '.', rewrites: [{ source: '/c', destination: '/api/contact.js' }] }),
      'utf8'
    );
    const dead = await analyzeDeadCodeAndUnusedDeps(
      dir,
      [
        { id: 'n1', repoId: 'r', file: 'js/HeroVortex.js', kind: 'function', name: 'start', qualifiedName: 'start', lineStart: 1, lineEnd: 1, language: 'js' },
        { id: 'n2', repoId: 'r', file: 'js/actuallyDead.js', kind: 'function', name: 'unused', qualifiedName: 'unused', lineStart: 1, lineEnd: 1, language: 'js' },
        { id: 'n3', repoId: 'r', file: 'api/contact.js', kind: 'function', name: 'handler', qualifiedName: 'handler', lineStart: 1, lineEnd: 1, language: 'js' }
      ],
      []
    );
    assert.equal(dead.orphanedFiles.includes('js/HeroVortex.js'), false, 'Script loaded by index.html must be reachable');
    assert.equal(dead.orphanedFiles.includes('api/contact.js'), false, 'Route in vercel.json must be reachable');
    assert.equal(dead.orphanedFiles.includes('js/actuallyDead.js'), true);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('v3.4.2 framework-aware SEO/GEO eliminates CodePulse brand leaks, Next.js paths on Astro/Vercel, and consolidates redirect stubs', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'starshift-tech-'));
  try {
    await fs.mkdir(path.join(dir, '_astro'), { recursive: true });
    await fs.writeFile(path.join(dir, 'vercel.json'), JSON.stringify({ outputDirectory: '.' }), 'utf8');
    await fs.writeFile(path.join(dir, 'favicon.svg'), '<svg></svg>', 'utf8');
    await fs.writeFile(path.join(dir, 'manifest.webmanifest'), '{}', 'utf8');
    await fs.writeFile(path.join(dir, 'og-image.png'), 'png', 'utf8');
    await fs.writeFile(path.join(dir, 'index.html'), '<!doctype html><html><head></head><body><main><h1>Starshift Platform</h1><p>Cloud infrastructure and developer engineering studio.</p></main></body></html>', 'utf8');
    await fs.writeFile(path.join(dir, 'old-page.html'), '<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/new-page"></head><body></body></html>', 'utf8');

    const fw = await detectProjectFramework(dir, ['index.html', 'old-page.html', 'vercel.json']);
    assert.equal(fw.id, 'astro-static-output');
    assert.equal(fw.publicDir, '.');
    assert.equal(fw.llmsPath, 'llms.txt');
    assert.ok(fw.redirectHint.includes('vercel.json'));

    const res = await scanSeoAndGeo({ repoPath: dir, files: ['index.html', 'old-page.html'] });
    const serialized = JSON.stringify(res.findings);
    assert.equal(serialized.includes('CodePulse'), false, 'SEO patch suggestions must never leak CodePulse brand name');
    assert.equal(serialized.includes('public/llms-full.txt'), false, 'Static-root Astro/Vercel site must not suggest public/llms-full.txt');
    assert.equal(serialized.includes('next.config'), false, 'Static-root Astro/Vercel site must not suggest next.config');

    const stubFindings = res.findings.filter((f) => f.file === 'old-page.html');
    assert.equal(stubFindings.length, 1, 'Redirect stub HTML should emit exactly 1 consolidated CP-SEO-018 finding');
    assert.equal(stubFindings[0]!.rule_id, 'CP-SEO-018');
    assert.ok(stubFindings[0]!.recommendation.includes('vercel.json'));
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('v3.4.2 markdown report renders dynamic X/7 stages, deduplicated Mermaid map, and Executive Health Score', () => {
  const f1 = makeFinding({
    id: 'm1',
    file: 'js/HeroVortex.js',
    title: 'First issue',
    blast_radius: { risk_score: 50, direct_callers: [], affected_tests: [], impacted_files: ['js/index.js'] }
  });
  const f2 = makeFinding({
    id: 'm2',
    file: 'js/HeroVortex.js',
    title: 'Second issue',
    line_start: 20,
    line_end: 20,
    blast_radius: { risk_score: 50, direct_callers: [], affected_tests: [], impacted_files: ['js/index.js'] }
  });
  const f3 = makeFinding({
    id: 'm3',
    file: 'js/index.js',
    title: 'Third issue',
    blast_radius: { risk_score: 40, direct_callers: [], affected_tests: [], impacted_files: ['js/HeroVortex.js'] }
  });
  const score = computeExecutiveHealthScore([f1, f2, f3], 82, 74);
  const output = buildValidatedReviewOutput('Audit summary', [f1, f2, f3], [], {
    seoScore: 82,
    geoScore: 74,
    pipelineMetrics: {
      stagesCompleted: 7,
      stagesTotal: 7,
      scanStatus: 'complete',
      frameworkDetected: 'Astro Static Output (Vercel)',
      filesSkippedBuildVendor: 14,
      deduplicatedCount: 5,
      filesAuditedByAi: 4,
      totalEligibleFiles: 4,
      actualTokensUsed: 1200,
      agent2VerifiedCount: 2,
      agent2RefutedCount: 0,
      executiveHealthScore: score
    }
  });
  const md = renderReviewMarkdown(output, { repoName: 'starshift-tech', mode: 'deep', target: 'main_full' });
  assert.ok(md.includes('7-Stage Pipeline:** `7/7 stages`'));
  assert.equal(md.includes('/4 stages'), false);
  assert.ok(md.includes('## Executive Health Score'));
  assert.ok(md.includes('**Skipped (build/vendor):** `14`'));
  assert.ok(md.includes('**Deduplicated:** `5`'));

  // Mermaid map must emit each unique file node ONCE
  const heroDecls = md.match(/N\d+\["js\/HeroVortex\.js"\]/g) ?? [];
  const indexDecls = md.match(/N\d+\["js\/index\.js"\]/g) ?? [];
  assert.equal(heroDecls.length, 1);
  assert.equal(indexDecls.length, 1);
});

test('v3.4.2 CSS blur/RTL checks and God-module severity calibration', async () => {
  const rtlCss = [
    '[dir="rtl"] .card {',
    '  backdrop-filter: blur(32px);',
    '  margin-left: 12px;',
    '  margin-right: 12px;',
    '  padding-left: 16px;',
    '  padding-right: 16px;',
    '}'
  ].join('\n');
  const hits = auditCssContentAst(rtlCss, 'src/styles/app.css');
  assert.ok(hits.some((h) => h.ruleId === 'CP-CSS-BLUR-PERF'));
  assert.ok(hits.some((h) => h.ruleId === 'CP-CSS-RTL-LOGICAL'));

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-arch-'));
  try {
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });
    const bigLines = Array.from({ length: 1300 }, (_, i) => `export const v${i} = ${i};`).join('\n');
    await fs.writeFile(path.join(dir, 'src', 'big.ts'), bigLines, 'utf8');
    const archRes = await runArchitectureAndI18nAudit({
      repoPath: dir,
      files: ['src/big.ts'],
      nodes: [
        { id: '1', repoId: 'r', file: 'src/big.ts', kind: 'function', name: 'a', qualifiedName: 'a', lineStart: 1, lineEnd: 10, language: 'ts' },
        { id: '2', repoId: 'r', file: 'src/big.ts', kind: 'function', name: 'b', qualifiedName: 'b', lineStart: 11, lineEnd: 20, language: 'ts' }
      ],
      edges: []
    });
    const split = archRes.findings.find((f) => f.rule_id === 'CP-ARCH-SPLIT');
    assert.ok(split, 'Expected CP-ARCH-SPLIT advisory on 1300-line module');
    assert.equal(split?.severity, 'medium', 'God-module split hint must be medium, not high Merge Gate blocker');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
