import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runCommand } from '@codepulse-oss/core';
import { createCodePulseServer } from '../index.js';

test('v3.2.0 routes: safe interactive terminal, credits registry, test-suite mode, selective retest, runtime loop, passive DAST & #authModal errorCode separation', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-v320-web-'));
  const repoDir = path.join(tmpDir, 'sample-app');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await runCommand('git', ['init'], { cwd: repoDir });
  await runCommand('git', ['config', 'user.email', 'dev@codepulse.dev'], { cwd: repoDir });
  await runCommand('git', ['config', 'user.name', 'Dev'], { cwd: repoDir });
  await fs.writeFile(
    path.join(repoDir, 'src', 'pay.ts'),
    `export function charge(n: number) { return n * 100; }\n`,
    'utf8'
  );
  await fs.writeFile(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'sample-app', version: '1.0.0', scripts: { test: 'node --version' } }),
    'utf8'
  );
  await runCommand('git', ['add', '.'], { cwd: repoDir });
  await runCommand('git', ['commit', '-m', 'init'], { cwd: repoDir });

  // Local test target HTTP server for Passive DAST
  const targetSrv = http.createServer((_req, res) => {
    res.setHeader('Set-Cookie', 'sid=xyz; Path=/');
    res.setHeader('Content-Type', 'text/html');
    res.end('<html><head><title>App</title><script src="https://cdn.example.com/jquery-3.4.1.min.js"></script></head><body><h1>Hello</h1></body></html>');
  });
  await new Promise<void>((r) => targetSrv.listen(0, '127.0.0.1', () => r()));
  const targetPort = (targetSrv.address() as { port: number }).port;

  // 1. Verify CODEPULSE_AUTH_REQUIRED errorCode on protected instance
  const authSrv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    authToken: 'secret-tok',
    skipRemoteSync: true,
    pollIntervalSeconds: 0
  });
  try {
    const res401 = await fetch(`${authSrv.url}/api/repos`);
    assert.equal(res401.status, 401);
    const body401 = (await res401.json()) as { errorCode?: string };
    assert.equal(body401.errorCode, 'CODEPULSE_AUTH_REQUIRED');
  } finally {
    await authSrv.close();
  }

  // 2. Main unauthenticated local instance checks
  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    skipRemoteSync: true,
    pollIntervalSeconds: 0
  });

  try {
    const repoRes = await srv.app.inject({
      method: 'POST',
      url: '/api/repos',
      payload: { name: 'sample-app', localPath: repoDir }
    });
    const repoId = (repoRes.json() as { repo: { id: string } }).repo.id;

    // GitHub 401 uses GITHUB_AUTH_REQUIRED (never CODEPULSE_AUTH_REQUIRED)
    const prevGhToken = process.env.GITHUB_TOKEN;
    const prevGhAppId = process.env.GITHUB_APP_ID;
    const prevGhAppKey = process.env.GITHUB_APP_PRIVATE_KEY;
    const prevDisableGhCli = process.env.CODEPULSE_DISABLE_GH_CLI;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_APP_ID;
    delete process.env.GITHUB_APP_PRIVATE_KEY;
    process.env.CODEPULSE_DISABLE_GH_CLI = '1';
    try {
      const gh401 = await srv.app.inject({ method: 'GET', url: '/api/github/repos' });
      assert.equal(gh401.statusCode, 401);
      assert.equal((gh401.json() as { errorCode?: string }).errorCode, 'GITHUB_AUTH_REQUIRED');
    } finally {
      if (prevGhToken === undefined) delete process.env.GITHUB_TOKEN; else process.env.GITHUB_TOKEN = prevGhToken;
      if (prevGhAppId === undefined) delete process.env.GITHUB_APP_ID; else process.env.GITHUB_APP_ID = prevGhAppId;
      if (prevGhAppKey === undefined) delete process.env.GITHUB_APP_PRIVATE_KEY; else process.env.GITHUB_APP_PRIVATE_KEY = prevGhAppKey;
      if (prevDisableGhCli === undefined) delete process.env.CODEPULSE_DISABLE_GH_CLI; else process.env.CODEPULSE_DISABLE_GH_CLI = prevDisableGhCli;
    }

    // Interactive Terminal allowlist + execution + injection block
    const presetsRes = await srv.app.inject({ method: 'GET', url: '/api/terminal/presets' });
    assert.equal(presetsRes.statusCode, 200);
    assert.ok((presetsRes.json() as { allowlist: string[] }).allowlist.includes('git'));

    const okTerm = await srv.app.inject({
      method: 'POST',
      url: '/api/terminal/run',
      payload: { repoId, command: 'git status -s' }
    });
    assert.equal(okTerm.statusCode, 200);
    assert.equal((okTerm.json() as { ok: boolean }).ok, true);

    const blockedMetachar = await srv.app.inject({
      method: 'POST',
      url: '/api/terminal/run',
      payload: { repoId, command: 'git status; rm -rf /' }
    });
    assert.equal(blockedMetachar.statusCode, 400);

    const blockedBin = await srv.app.inject({
      method: 'POST',
      url: '/api/terminal/run',
      payload: { repoId, command: 'powershell -Command whoami' }
    });
    assert.equal(blockedBin.statusCode, 400);

    const blockedEval = await srv.app.inject({
      method: 'POST',
      url: '/api/terminal/run',
      payload: { repoId, command: 'node -e "process.exit(1)"' }
    });
    assert.equal(blockedEval.statusCode, 400);

    // Credits registry deduplicated & chronological Oldest -> Newest
    const creditsRes = await srv.app.inject({ method: 'GET', url: '/api/credits' });
    assert.equal(creditsRes.statusCode, 200);
    const credits = creditsRes.json() as { sortOrder: string; contributors: Array<{ canonicalHandle: string }> };
    assert.equal(credits.sortOrder, 'oldest_to_newest');
    assert.ok(credits.contributors.length >= 1);

    // First-class Test Suite mode scan + PR Guarantee Receipt
    const tsJobRes = await srv.app.inject({
      method: 'POST',
      url: '/api/jobs',
      payload: { repoId, target: 'directory', mode: 'test-suite', executeTests: false }
    });
    const tsJobId = (tsJobRes.json() as { job: { id: string } }).job.id;
    const finished = await srv.queue.waitForJob(tsJobId, 30_000);
    assert.equal(finished.status, 'completed');

    const receiptRes = await srv.app.inject({ method: 'GET', url: `/api/jobs/${tsJobId}/pr-receipt` });
    assert.equal(receiptRes.statusCode, 200);
    const receipt = receiptRes.json() as { receiptId: string; markdown: string };
    assert.ok(receipt.markdown.includes('CodePulse PR Guarantee Receipt'));

    // Diff-Aware Selective Retest
    const retestRes = await srv.app.inject({
      method: 'POST',
      url: '/api/testing/selective-retest',
      payload: { repoId, changedFiles: ['src/pay.ts'], execute: false }
    });
    assert.equal(retestRes.statusCode, 200);

    // Passive DAST inside Live SEO/GEO/Vitals + Ephemeral Runtime Verification Loop
    const liveRes = await srv.app.inject({
      method: 'POST',
      url: '/api/seo-geo/live',
      payload: { url: `http://127.0.0.1:${targetPort}/`, passiveDast: true, saveRun: false }
    });
    assert.equal(liveRes.statusCode, 200);
    const liveJson = liveRes.json() as { passiveDast?: { checked: boolean; vulnerableClientLibs: unknown[] } };
    assert.equal(liveJson.passiveDast?.checked, true);
    assert.ok((liveJson.passiveDast?.vulnerableClientLibs.length ?? 0) >= 1);

    const runtimeRes = await srv.app.inject({
      method: 'POST',
      url: '/api/runtime/verify',
      payload: { repoId, targetUrl: `http://127.0.0.1:${targetPort}/`, passiveDast: true }
    });
    assert.equal(runtimeRes.statusCode, 200);
    assert.equal((runtimeRes.json() as { passed: boolean }).passed, true);
  } finally {
    await srv.close();
    targetSrv.close();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
