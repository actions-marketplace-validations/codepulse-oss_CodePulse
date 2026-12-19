import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { unzipSync } from 'fflate';
import { FlightRecorder, resetFlightRecorderForTest } from '../index.js';

test('FlightRecorder hydrates recent disk logs, preserves valid clientTs, detects anomalies & exports anomalies.json', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-flight-anom-'));
  try {
    const rec1 = resetFlightRecorderForTest({ logDir: tmpDir, hydrate: false });
    const earlierIso = new Date(Date.now() - 4000).toISOString();
    const e1 = rec1.record({ ts: earlierIso, source: 'ui', event: 'ui_click', message: 'Clicked scan button' });
    assert.equal(e1.ts, earlierIso, 'Valid recent clientTs must be preserved');
    rec1.record({ source: 'system', event: 'info', message: 'line 2' });
    await rec1.flushPendingWrites();

    // Append corrupt trailing line to ensure resilient hydration
    await fs.appendFile(rec1.getCurrentFilePath(), '{corrupt-partial-json', 'utf8');

    const rec2 = new FlightRecorder({ logDir: tmpDir, hydrate: true });
    assert.ok(rec2.getEntries({ limit: 50 }).length >= 2, 'Hydrated entries must survive restart');
    assert.equal(rec2.getHealthSnapshot().hydratedFromDisk >= 2, true);

    // Trigger all anomaly detectors
    rec2.record({ level: 'error', source: 'ui', event: 'window.onerror', message: 'TypeError: boom' });
    rec2.record({ level: 'warn', source: 'api', event: 'GET /api/slow', message: 'Slow endpoint', durationMs: 3200 });
    rec2.record({ level: 'error', source: 'api', event: 'POST /api/fail', message: 'Server error', statusCode: 500 });
    rec2.record({ level: 'info', source: 'api', event: 'GET /api/graph/r1', message: 'hit 1' });
    rec2.record({ level: 'info', source: 'api', event: 'GET /api/graph/r1', message: 'hit 2' });
    rec2.record({ level: 'info', source: 'api', event: 'GET /api/graph/r1', message: 'hit 3' });
    rec2.record({ level: 'warn', source: 'scan', event: 'scan.partial_coverage', message: '0/50 files audited' });
    rec2.record({ level: 'warn', source: 'ai', event: 'rate_limit', message: 'FREE_LIMIT hit', statusCode: 402 });

    const cats = new Set(rec2.getAnomalies().map((a) => a.category));
    assert.ok(cats.has('crash'));
    assert.ok(cats.has('slow_route'));
    assert.ok(cats.has('http_failure'));
    assert.ok(cats.has('duplicate_request'));
    assert.ok(cats.has('engine_degradation'));
    assert.ok(cats.has('ai_rate_limit'));

    // Stalled job watchdog ignores rate-limit wait, fires after >75s silence
    rec2.record({ level: 'info', source: 'scan', event: 'progress', message: '[job:j-stalled] Running stage 2' });
    const stalled = rec2.checkStalledJobs(['j-stalled'], Date.now() + 90_000);
    assert.equal(stalled.length, 1);
    assert.equal(stalled[0]?.category, 'stalled_scan');

    const zipBytes = await rec2.buildDiagnosticZip({ appVersion: '3.4.2' });
    const unpacked = unzipSync(zipBytes);
    assert.ok(unpacked['anomalies.json'], 'Diagnostic zip must include anomalies.json');
    assert.ok(unpacked['health-snapshot.json'], 'Diagnostic zip must include health-snapshot.json');
    const anomJson = JSON.parse(Buffer.from(unpacked['anomalies.json']).toString('utf8')) as unknown[];
    assert.ok(anomJson.length >= 6);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
