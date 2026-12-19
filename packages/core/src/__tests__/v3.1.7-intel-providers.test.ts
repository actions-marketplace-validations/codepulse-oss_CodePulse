import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  ByokAiClient,
  CURATED_AI_MODELS,
  CodePulseDatabase,
  DEFAULT_MODELS_BY_PROVIDER,
  auditLiveDomainIntel,
  auditSupplyChainTrust,
  enrichCvesWithExploitRisk,
  fetchOfficialCveRecord,
  isKeylessProvider,
  normalizePollinationsModel,
  resolveAiConfigFromEnv
} from '../index.js';

test('v3.1.7 SQLite api_cache, storage health, optimizeDatabase, and pruneOldJobs', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v317-db-'));
  const dbPath = path.join(tmpDir, 'cp.db');
  const db = new CodePulseDatabase(dbPath);
  try {
    db.setApiCache('epss:CVE-2025-0001', { score: 0.91 }, 60_000);
    assert.deepEqual(db.getApiCache<{ score: number }>('epss:CVE-2025-0001'), { score: 0.91 });
    db.setApiCache('expired:key', { stale: true }, -100);
    assert.equal(db.getApiCache('expired:key'), null);

    const repo = db.upsertRepo({ name: 'demo', localPath: tmpDir });
    for (let i = 0; i < 6; i++) {
      const job = db.createJob({ repoId: repo.id, target: 'local_uncommitted', mode: 'fast' });
      db.updateJobProgress(job.id, { status: 'completed', progress: 100 });
    }
    assert.equal(db.listJobs(50).length, 6);
    const removed = db.pruneOldJobs(2);
    assert.equal(removed, 4);
    assert.equal(db.listJobs(50).length, 2);

    db.optimizeDatabase();
    const health = db.getStorageHealth();
    assert.ok(health.dbSizeBytes > 0);
    assert.equal(health.jobsCount, 2);
  } finally {
    db.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('v3.1.7 15 AI providers, Pollinations.ai keyless PrivacyFirewall & Air-Gap guard', async () => {
  const providers = Object.keys(DEFAULT_MODELS_BY_PROVIDER);
  assert.equal(providers.length, 15);
  assert.ok(providers.includes('pollinations-free'));
  assert.ok(providers.includes('groq'));
  assert.ok(providers.includes('cerebras'));
  assert.ok(providers.includes('deepseek'));
  assert.ok(providers.includes('github-models'));
  assert.ok(CURATED_AI_MODELS['pollinations-free']?.includes('openai-fast'));
  assert.equal(isKeylessProvider('pollinations-free'), true);
  assert.equal(isKeylessProvider('gemini'), false);

  let capturedBody = '';
  let capturedAuth = '';
  const mockFetch: typeof fetch = async (_url, init) => {
    capturedBody = String(init?.body || '');
    const h = (init?.headers || {}) as Record<string, string>;
    capturedAuth = h.Authorization || '';
    return new Response(
      JSON.stringify({
        choices: [{ message: { content: 'OK' } }],
        usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 }
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  // Even if privacyFirewall is passed false, pollinations-free forces PrivacyFirewall + path anonymization!
  const polClient = new ByokAiClient({
    provider: 'pollinations-free',
    model: 'openai-fast',
    privacyFirewall: false,
    fetchImpl: mockFetch
  });
  assert.equal(polClient.isConfigured(), true);
  const res = await polClient.complete({
    systemPrompt: 'Audit',
    userPrompt: 'Review C:\\Users\\secretuser\\app.ts with key ghp_1234567890abcdef1234567890abcdef1234'
  });
  assert.equal(res.text, 'OK');
  assert.equal(capturedAuth, '');
  assert.ok(!capturedBody.includes('ghp_1234567890'));
  assert.ok(!capturedBody.includes('secretuser'));

  // Air-Gap Mode blocks remote HTTPS cloud endpoints while permitting 127.0.0.1
  const blockedClient = new ByokAiClient(
    resolveAiConfigFromEnv({ provider: 'openai', apiKey: 'sk-test-12345678901234567890', airGapMode: true, fetchImpl: mockFetch })
  );
  await assert.rejects(
    () => blockedClient.complete({ systemPrompt: 'Sys', userPrompt: 'Hi' }),
    /Air-Gap/i
  );

  const localClient = new ByokAiClient({
    provider: 'ollama',
    model: 'qwen2.5-coder:14b',
    baseUrl: 'http://127.0.0.1:11434/v1',
    airGapMode: true,
    fetchImpl: mockFetch
  });
  const localRes = await localClient.complete({ systemPrompt: 'Sys', userPrompt: 'Ping' });
  assert.equal(localRes.text, 'OK');

  // v3.4.5 regression: broken anonymous alias `gpt-oss` normalizes to `openai-fast` with cache-busting seed & no Bearer local
  assert.equal(normalizePollinationsModel('gpt-oss', false), 'openai-fast');
  assert.equal(normalizePollinationsModel('gpt-oss', true), 'gpt-oss');
  assert.equal(CURATED_AI_MODELS['pollinations-free']?.includes('gpt-oss'), false);

  const seenUrls: string[] = [];
  const seenBodies: Array<Record<string, unknown>> = [];
  const seenHeaders: Array<Record<string, string>> = [];
  let failOnce400 = true;
  const pollTestFetch: typeof fetch = async (url, init) => {
    seenUrls.push(String(url));
    seenBodies.push(JSON.parse(String(init?.body || '{}')) as Record<string, unknown>);
    seenHeaders.push((init?.headers || {}) as Record<string, string>);
    if (failOnce400) {
      failOnce400 = false;
      return new Response(
        JSON.stringify({ error: { message: 'Invalid model or alias: "openai/gpt-6-luna:classic".', code: 'BAD_REQUEST' } }),
        { status: 400, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ choices: [{ message: { content: 'FIXED_OK' } }] }), { status: 200 });
  };
  const legacyClient = new ByokAiClient({
    provider: 'pollinations-free',
    model: 'gpt-oss',
    fetchImpl: pollTestFetch
  });
  const legacyRes = await legacyClient.complete({ systemPrompt: 'Audit', userPrompt: 'ping' });
  assert.equal(legacyRes.text, 'FIXED_OK');
  assert.equal(seenUrls[0], 'https://text.pollinations.ai/openai');
  assert.equal(seenBodies[0]?.model, 'openai-fast');
  assert.equal(typeof seenBodies[0]?.seed, 'number');
  assert.equal(seenHeaders[0]?.Authorization, undefined);
  assert.equal(seenHeaders[0]?.['Cache-Control'], 'no-cache');
  assert.equal(seenUrls.length, 2, 'Should retry once immediately on stale HTTP 400 alias error');

  // Keyed Pollinations routes to gen.pollinations.ai/v1/chat/completions
  seenUrls.length = 0;
  const keyedClient = new ByokAiClient({
    provider: 'pollinations-free',
    apiKey: 'plln_live_test_key',
    model: 'openai-fast',
    fetchImpl: pollTestFetch
  });
  await keyedClient.complete({ systemPrompt: 'Audit', userPrompt: 'ping' });
  assert.equal(seenUrls[0], 'https://gen.pollinations.ai/v1/chat/completions');
});

test('v3.1.7 7 Zero-Key Public APIs: EPSS + CISA KEV + CVE.org + deps.dev + OpenSSF + DoH + RDAP + W3C', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v317-intel-'));
  const db = new CodePulseDatabase(path.join(tmpDir, 'intel.db'));

  const mockFetch: typeof fetch = async (input) => {
    const u = String(input);
    if (u.includes('api.first.org/data/v1/epss')) {
      return new Response(
        JSON.stringify({ data: [{ cve: 'CVE-2024-3094', epss: '0.9412', percentile: '0.998' }] }),
        { status: 200 }
      );
    }
    if (u.includes('known_exploited_vulnerabilities.json')) {
      return new Response(
        JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2024-3094', dueDate: '2024-04-01', knownRansomwareCampaignUse: 'Known' }] }),
        { status: 200 }
      );
    }
    if (u.includes('cveawg.mitre.org/api/cve/CVE-2024-3094')) {
      return new Response(
        JSON.stringify({
          cveMetadata: { cveId: 'CVE-2024-3094', state: 'PUBLISHED' },
          containers: {
            cna: {
              descriptions: [{ lang: 'en', value: 'XZ Utils backdoor test record.' }],
              problemTypes: [{ descriptions: [{ cweId: 'CWE-506' }] }],
              metrics: [{ cvssV3_1: { baseScore: 10.0, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' } }],
              references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' }]
            }
          }
        }),
        { status: 200 }
      );
    }
    if (u.includes('securityscorecards.dev')) {
      return new Response(
        JSON.stringify({ score: 8.4, date: '2026-12-01', checks: [{ name: 'Maintained', score: 10 }, { name: 'Signed-Releases', score: 8 }] }),
        { status: 200 }
      );
    }
    if (u.includes('api.deps.dev')) {
      return new Response(
        JSON.stringify({
          versions: [{ versionKey: { version: '4.17.21' }, isDefault: true, licenses: ['MIT'], relatedProjects: [{ projectKey: { id: 'github.com/lodash/lodash' } }] }]
        }),
        { status: 200 }
      );
    }
    if (u.includes('dns.google/resolve')) {
      if (u.includes('type=TXT') && u.includes('_dmarc')) {
        return new Response(JSON.stringify({ Answer: [{ data: '"v=DMARC1; p=reject;"' }] }), { status: 200 });
      }
      if (u.includes('type=TXT')) {
        return new Response(JSON.stringify({ Answer: [{ data: '"v=spf1 -all"' }] }), { status: 200 });
      }
      if (u.includes('type=CAA')) {
        return new Response(JSON.stringify({ Answer: [{ data: '0 issue "letsencrypt.org"' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ Answer: [{ data: '2606:4700::1' }] }), { status: 200 });
    }
    if (u.includes('rdap.org/domain/')) {
      const soonIso = new Date(Date.now() + 12 * 86_400_000).toISOString();
      return new Response(
        JSON.stringify({
          events: [
            { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
            { eventAction: 'expiration', eventDate: soonIso }
          ],
          entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare Registrar']]] }]
        }),
        { status: 200 }
      );
    }
    if (u.includes('validator.w3.org/nu/')) {
      return new Response(JSON.stringify({ messages: [{ type: 'error', message: 'Stray end tag', lastLine: 42 }] }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };

  try {
    const epssMap = await enrichCvesWithExploitRisk({ cves: ['CVE-2024-3094'], db, fetchImpl: mockFetch });
    const intel = epssMap.get('CVE-2024-3094');
    assert.ok(intel);
    assert.equal(intel.cisaKev, true);
    assert.ok(intel.epssScore > 0.9);

    const official = await fetchOfficialCveRecord('CVE-2024-3094', { db, fetchImpl: mockFetch });
    assert.equal(official?.cvssScore, 10.0);
    assert.equal(official?.cwes[0], 'CWE-506');

    const trust = await auditSupplyChainTrust({
      components: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', license: 'MIT', sourceFile: 'package-lock.json' }],
      repoSlug: 'lodash/lodash',
      db,
      fetchImpl: mockFetch
    });
    assert.equal(trust.repoScorecard?.score, 8.4);
    assert.equal(trust.packageInsights[0]?.scorecardScore, 8.4);

    const dom = await auditLiveDomainIntel({ url: 'https://example.org', runW3cValidator: true, db, fetchImpl: mockFetch });
    assert.equal(dom.dns?.hasSpf, true);
    assert.equal(dom.dns?.hasDmarc, true);
    assert.equal(dom.dns?.hasCaa, true);
    assert.equal(dom.rdap?.expiringSoon, true);
    assert.equal(dom.w3c?.errorCount, 1);

    // Localhost & Air-Gap guard checks
    const localSkip = await auditLiveDomainIntel({ url: 'http://localhost:3000', db, fetchImpl: mockFetch });
    assert.ok(localSkip.skippedReason);
    const airGapSkip = await auditLiveDomainIntel({ url: 'https://example.org', airGapMode: true, db, fetchImpl: mockFetch });
    assert.ok(airGapSkip.skippedReason?.includes('Air-Gap'));
  } finally {
    db.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
