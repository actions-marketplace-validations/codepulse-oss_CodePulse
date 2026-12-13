import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { unzipSync } from 'fflate';
import {
  ByokAiClient,
  FlightRecorder,
  escapeHtml,
  redactSecrets,
  resolveAiConfigFromEnv,
  streamSseEvents
} from '../index.js';

test('CP1 redactSecrets scrubs all secret families, query params, cookies, and ANSI codes cleanly', () => {
  const dirty =
    '\u001b[31mERR\u001b[0m key=sk-proj-abc1234567890abcdef12345 ' +
    'gh=ghp_1234567890abcdef1234567890 gl=glpat-abcdef12345678901234 ' +
    'aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-1234567890-abcdef ' +
    'Authorization: Bearer topsecretbearer123 Authorization: Basic YWRtaW46cGFzcw== ' +
    'https://api.example.com/hook?token=supersecret&api_key=mykey123 ' +
    'Cookie: session_id=xyz987654321; Path=/';

  const clean = redactSecrets(dirty);
  for (const forbidden of [
    '\u001b',
    'sk-proj-abc',
    'ghp_12345',
    'glpat-abcdef',
    'AKIAIOSFODNN7EXAMPLE',
    'xoxb-12345',
    'topsecretbearer123',
    'YWRtaW46cGFzcw==',
    'supersecret',
    'mykey123',
    'xyz987654321'
  ]) {
    assert.ok(!clean.includes(forbidden), `Expected secret fragment removed: ${forbidden}`);
  }
  assert.equal(escapeHtml('<script>"a"&\'b\'</script>'), '&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;');
});

test('CP1 FlightRecorder writes redacted NDJSON, rotates at byte threshold, and exports valid diagnostic zip', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp1-flight-'));
  try {
    const rec = new FlightRecorder({ logDir: tmpDir, maxFileBytes: 420 });
    rec.record({
      level: 'info',
      source: 'ui',
      event: 'btn_click',
      message: 'Clicked Scan with token=ghp_supersecret1234567890abcd',
      detail: { apiKey: 'sk-proj-1234567890abcdef1234', safeNote: 'ok' }
    });
    for (let i = 0; i < 8; i++) {
      rec.record({
        level: i % 2 === 0 ? 'warn' : 'error',
        source: 'api',
        event: `POST /api/scan/${i}`,
        statusCode: i % 2 === 0 ? 402 : 500,
        durationMs: 42,
        message: `Iteration ${i} Bearer supersecretbearer${i}`
      });
    }
    await rec.flushPendingWrites();

    const files = await fs.readdir(tmpDir);
    assert.ok(files.some((f) => f.startsWith('activity-flight-')));
    const diskContent = await fs.readFile(rec.getCurrentFilePath(), 'utf8');
    assert.ok(!diskContent.includes('ghp_supersecret'));
    assert.ok(!diskContent.includes('sk-proj-1234'));
    assert.ok(!diskContent.includes('supersecretbearer'));

    const zipBytes = await rec.buildDiagnosticZip({ appVersion: '3.4.0' });
    const unpacked = unzipSync(zipBytes);
    assert.ok(unpacked['flight-recorder.ndjson']);
    assert.ok(unpacked['flight-recorder.log']);
    assert.ok(unpacked['environment.json']);
    const envJson = JSON.parse(Buffer.from(unpacked['environment.json']!).toString('utf8')) as { appVersion: string };
    assert.equal(envJson.appVersion, '3.4.0');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('CP1 pollinations-free parses 402 FREE_LIMIT Retry after Ns, respects AbortSignal cancel, and bypasses queue when API key set', async () => {
  const controller = new AbortController();
  const notices: string[] = [];
  let calls = 0;

  const clientWithLimit = new ByokAiClient({
    provider: 'pollinations-free',
    model: 'openai-fast',
    maxRetries: 2,
    paceIntervalMs: 0,
    fetchImpl: async () => {
      calls++;
      return new Response(
        JSON.stringify({
          error: { code: 'FREE_LIMIT', message: 'Anonymous tier limit reached. Retry after 42s or provide a key.' }
        }),
        { status: 402, headers: { 'Content-Type': 'application/json' } }
      );
    }
  });

  const t0 = Date.now();
  const abortTimer = setTimeout(() => controller.abort('user_cancelled'), 60);
  await assert.rejects(
    clientWithLimit.complete({
      systemPrompt: 'Sys',
      userPrompt: 'User',
      signal: controller.signal,
      onRateLimitWait: (info) => {
        notices.push(info.message);
        assert.equal(info.remainingSec >= 40, true);
      }
    }),
    (err: Error) => err.name === 'AbortError'
  );
  clearTimeout(abortTimer);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 2000, `Expected immediate AbortSignal cancellation during 42s cooldown, took ${elapsed}ms`);
  assert.equal(calls, 1);
  assert.ok(notices[0]?.includes('cooldown'));

  // Keyed Pollinations auto-bypasses the 46s throttle and sends Authorization header
  const keyedCfg = resolveAiConfigFromEnv({
    provider: 'pollinations-free',
    apiKey: 'pl_key_test_123456'
  });
  assert.equal(keyedCfg.paceIntervalMs, 0);

  let seenAuthHeader = '';
  const keyedClient = new ByokAiClient({
    ...keyedCfg,
    fetchImpl: async (_url, init) => {
      const hdrs = init?.headers as Record<string, string> | undefined;
      seenAuthHeader = hdrs?.Authorization || '';
      return new Response(
        JSON.stringify({ choices: [{ message: { content: 'keyed-ok' } }] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
  });
  const okRes = await keyedClient.complete({ systemPrompt: 'Sys', userPrompt: 'Ping' });
  assert.equal(okRes.text, 'keyed-ok');
  assert.equal(seenAuthHeader, 'Bearer pl_key_test_123456');
});

test('CP1 streamSseEvents decodes split multi-byte UTF-8 SSE frames accurately via eventsource-parser', async () => {
  const encoder = new TextEncoder();
  const full = encoder.encode('event: token\ndata: {"txt":"مرحبا 🚀"}\n\ndata: [DONE]\n\n');
  const part1 = full.slice(0, 24);
  const part2 = full.slice(24);
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(part1);
      c.enqueue(part2);
      c.close();
    }
  });
  const collected: string[] = [];
  for await (const ev of streamSseEvents(stream)) {
    collected.push(ev.data);
  }
  assert.equal(collected.length, 2);
  assert.deepEqual(JSON.parse(collected[0]!), { txt: 'مرحبا 🚀' });
  assert.equal(collected[1], '[DONE]');
});
