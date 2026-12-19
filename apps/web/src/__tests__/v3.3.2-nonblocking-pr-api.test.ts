import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';
import { createCodePulseServer } from '../server.js';

test('v3.3.2 non-blocking POST /api/jobs, Origin CSRF shield, unredacted Monaco diff & safe SEO write-assets gate', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v332-web-'));
  const repoDir = path.join(tmpDir, 'repo');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await fs.writeFile(
    path.join(repoDir, 'src', 'secret.ts'),
    'export const key = "AIzaSyD-fake-google-api-key-12345678901234";\nexport const clean = true;\n',
    'utf8'
  );
  execFileSync('git', ['init'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.email', 'test@codepulse.dev'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.name', 'CodePulse Test'], { cwd: repoDir });
  execFileSync('git', ['add', '.'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: repoDir });

  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    envPath: path.join(tmpDir, '.env'),
    skipRemoteSync: true,
    pollIntervalSeconds: 0
  });
  // Keep unit test 100% offline/deterministic so external pollinations.ai latency cannot flake 15s job wait
  srv.db.setSetting('network.airGapMode', true);

  try {
    // 1. Cross-origin CSRF attempt rejected on loopback server
    const evilOriginRes = await fetch(`${srv.url}/api/repos`, {
      method: 'POST',
      headers: { Origin: 'https://evil-attacker.example', 'Content-Type': 'application/json' },
      body: JSON.stringify({ localPath: repoDir })
    });
    assert.equal(evilOriginRes.status, 403);

    // 2. Register repo & trigger non-blocking scan job
    const repoRes = await srv.app.inject({
      method: 'POST',
      url: '/api/repos',
      payload: { name: 'repo', localPath: repoDir }
    });
    assert.equal(repoRes.statusCode, 200);
    const repoId = (repoRes.json() as { repo: { id: string } }).repo.id;

    const jobRes = await srv.app.inject({
      method: 'POST',
      url: '/api/jobs',
      payload: { repoId, target: 'directory', mode: 'fast' }
    });
    assert.ok(jobRes.statusCode >= 200 && jobRes.statusCode < 300);
    const queuedJobId = (jobRes.json() as { job?: { id: string } }).job?.id;
    assert.ok(queuedJobId);
    await srv.queue.waitForJob(queuedJobId, 45_000);

    // 3. Seed finding & verify /api/findings/:id/diff returns unredacted source + line window
    const finding = {
      id: 'f-monaco-1',
      severity: 'high' as const,
      confidence: 0.95,
      category: 'security' as const,
      title: 'Hardcoded key',
      body: 'Key in source',
      file: 'src/secret.ts',
      line_start: 1,
      line_end: 1,
      source: 'sast' as const,
      blast_radius: { risk_score: 70, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Move to env',
      patch_suggestion: '-export const key = "AIzaSyD-fake-google-api-key-12345678901234";\n+export const key = process.env.API_KEY || "";',
      status: 'open' as const
    };
    const job = srv.db.createJob({ repoId, target: 'directory', mode: 'fast' });
    srv.db.saveFindings(job.id, repoId, [finding]);

    const diffRes = await srv.app.inject({
      method: 'GET',
      url: `/api/findings/${encodeURIComponent(finding.id)}/diff`
    });
    assert.equal(diffRes.statusCode, 200);
    const diffJson = diffRes.json() as {
      snippetStartLine: number;
      snippetEndLine: number;
      monacoOriginalSnippet: string;
      monacoModifiedSnippet: string;
    };
    assert.equal(diffJson.snippetStartLine, 1);
    assert.ok(diffJson.snippetEndLine >= 2);
    assert.ok(diffJson.monacoOriginalSnippet.includes('AIzaSyD-'));
    assert.ok(!diffJson.monacoOriginalSnippet.includes('[REDACTED'));
    assert.ok(diffJson.monacoModifiedSnippet.includes('export const clean = true'));

    // 4. Safe SEO write-assets requires humanConfirmed: true and blocks path traversal
    const unconfirmed = await srv.app.inject({
      method: 'POST',
      url: '/api/seo-geo/write-assets',
      payload: { repoId, files: [{ path: 'robots.txt', content: 'User-agent: *\nAllow: /\n' }] }
    });
    assert.equal(unconfirmed.statusCode, 400);

    const traversal = await srv.app.inject({
      method: 'POST',
      url: '/api/seo-geo/write-assets',
      payload: { repoId, humanConfirmed: true, files: [{ path: '../../evil.txt', content: 'bad' }] }
    });
    assert.equal(traversal.statusCode, 403);

    // 5. DELETE /api/repos/:id cancels active jobs and never deletes user-owned external folder
    const job2 = await srv.app.inject({
      method: 'POST',
      url: '/api/jobs',
      payload: { repoId, target: 'directory', mode: 'fast' }
    });
    assert.equal(job2.statusCode, 200);
    const delUserRes = await srv.app.inject({
      method: 'DELETE',
      url: `/api/repos/${encodeURIComponent(repoId)}`
    });
    assert.equal(delUserRes.statusCode, 200);
    const delUserJson = delUserRes.json() as { ok: boolean; deleted: boolean; removedCacheDir: boolean };
    assert.equal(delUserJson.deleted, true);
    assert.equal(delUserJson.removedCacheDir, false);
    const userFolderStillExists = await fs.stat(repoDir).then((s) => s.isDirectory()).catch(() => false);
    assert.equal(userFolderStillExists, true);

    // 6. Managed cache clone inside CODEPULSE_REPOS_CACHE IS removed on DELETE /api/repos/:id
    const cacheRoot = path.join(tmpDir, 'managed-cache');
    process.env.CODEPULSE_REPOS_CACHE = cacheRoot;
    const srvCache = await createCodePulseServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: path.join(tmpDir, 'cp-cache.db'),
      envPath: path.join(tmpDir, '.env'),
      skipRemoteSync: true,
      pollIntervalSeconds: 0
    });
    try {
      const managedClone = path.join(cacheRoot, 'acme', 'demo');
      await fs.mkdir(managedClone, { recursive: true });
      await fs.writeFile(path.join(managedClone, 'index.ts'), 'export const x = 1;\n', 'utf8');
      const regManaged = srvCache.db.upsertRepo({
        name: 'acme/demo',
        localPath: managedClone,
        sourceType: 'github',
        githubOwner: 'acme',
        githubRepo: 'demo'
      });
      const delManagedRes = await srvCache.app.inject({
        method: 'DELETE',
        url: `/api/repos/${encodeURIComponent(regManaged.id)}`
      });
      assert.equal(delManagedRes.statusCode, 200);
      assert.equal((delManagedRes.json() as { removedCacheDir: boolean }).removedCacheDir, true);
      const cloneStillExists = await fs.stat(managedClone).then(() => true).catch(() => false);
      assert.equal(cloneStillExists, false);
    } finally {
      delete process.env.CODEPULSE_REPOS_CACHE;
      await srvCache.close();
    }
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});


test('v3.3.2 Wave-4: /api/storage/health counts managed reposCacheRoot MB, clear-cache/factory-reset wipe cleanly & api() surfaces HTTP errors', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v332-w4-web-'));
  const prevCache = process.env.CODEPULSE_REPOS_CACHE;
  const managedCache = path.join(tmpDir, 'managed-repos');
  process.env.CODEPULSE_REPOS_CACHE = managedCache;

  const cloneDir = path.join(managedCache, 'octo', 'widget');
  await fs.mkdir(path.join(cloneDir, '.git'), { recursive: true });
  await fs.writeFile(path.join(cloneDir, 'payload.bin'), Buffer.alloc(128 * 1024, 65));

  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    envPath: path.join(tmpDir, '.env'),
    skipRemoteSync: true,
    pollIntervalSeconds: 0
  });
  // Keep unit test 100% offline/deterministic so external pollinations.ai latency cannot flake 15s job wait
  srv.db.setSetting('network.airGapMode', true);

  try {
    // Seed remote repo pointing to managed cloneDir
    const repo = srv.db.upsertRepo({
      name: 'octo/widget',
      localPath: cloneDir,
      githubOwner: 'octo',
      githubRepo: 'widget',
      sourceType: 'github'
    });

    // 1. Storage health computes real recursive MB sizes & clone count from managed reposCacheRoot
    const healthRes = await srv.app.inject({ method: 'GET', url: '/api/storage/health' });
    assert.equal(healthRes.statusCode, 200);
    const health = healthRes.json() as { tempClonesCount: number; tempClonesMb: number };
    assert.equal(health.tempClonesCount, 1);
    assert.ok(health.tempClonesMb >= 0.1, `Expected >= 0.1 MB, got ${health.tempClonesMb}`);

    // 2. Host & Origin CSRF protection applied consistently to /vacuum and /prune too
    const vacuumBlocked = await srv.app.inject({
      method: 'POST',
      url: '/api/storage/vacuum',
      headers: { origin: 'https://evil.example', host: '127.0.0.1:4310' },
      payload: {}
    });
    assert.equal(vacuumBlocked.statusCode, 403);

    const pruneBlocked = await srv.app.inject({
      method: 'POST',
      url: '/api/storage/prune',
      headers: { origin: 'null', host: '127.0.0.1:4310' },
      payload: {}
    });
    assert.equal(pruneBlocked.statusCode, 403);

    // 3. clear-cache deletes idle managed clones and clears stale repo localPath
    const clearRes = await srv.app.inject({ method: 'POST', url: '/api/storage/clear-cache', payload: {} });
    assert.equal(clearRes.statusCode, 200);
    assert.equal((clearRes.json() as { removedTempDirs: number }).removedTempDirs, 1);
    await assert.rejects(fs.access(cloneDir));
    assert.equal(srv.db.getRepo(repo.id)?.localPath, null);

    // 4. factory-reset cleans managed cache & DB safely
    const cloneDir2 = path.join(managedCache, 'octo', 'widget-two');
    await fs.mkdir(path.join(cloneDir2, '.git'), { recursive: true });
    await fs.writeFile(path.join(cloneDir2, 'data.txt'), 'hello', 'utf8');
    const resetRes = await srv.app.inject({
      method: 'POST',
      url: '/api/storage/factory-reset',
      payload: { confirmReset: 'RESET_ALL_DATA' }
    });
    assert.equal(resetRes.statusCode, 200);
    await assert.rejects(fs.access(cloneDir2));

    // 5. Frontend api() normalizes HTTP 500 non-JSON responses into { error } instead of silent {}
    const thisDir = path.dirname(fileURLToPath(import.meta.url));
    const apiTsPath = path.resolve(thisDir, '../../src/ui/api.ts');
    const origFetch = globalThis.fetch;
    const origStorage = (globalThis as { localStorage?: unknown }).localStorage;
    const origI18n = (globalThis as { CODEPULSE_I18N?: unknown }).CODEPULSE_I18N;
    try {
      (globalThis as { CODEPULSE_I18N?: unknown }).CODEPULSE_I18N = { DEFAULT_LOCALE: 'en' };
      (globalThis as { localStorage?: unknown }).localStorage = {
        getItem: () => null,
        setItem: () => undefined,
        removeItem: () => undefined
      };
      const builtApi = await esbuild.build({
        entryPoints: [apiTsPath],
        bundle: true,
        write: false,
        platform: 'browser',
        format: 'esm'
      });
      const apiModUrl = `data:text/javascript;base64,${Buffer.from(builtApi.outputFiles[0]?.text ?? '').toString('base64')}`;
      const { api } = (await import(apiModUrl)) as { api: (u: string, o?: RequestInit) => Promise<Record<string, unknown>> };
      globalThis.fetch = (async () =>
        new Response('Internal Error Text', { status: 500, statusText: 'Internal Server Error' })) as typeof fetch;
      const errOut = await api('/api/storage/vacuum', { method: 'POST', body: '{}' });
      assert.ok(typeof errOut.error === 'string' && errOut.error.length > 0);
      assert.equal(errOut.httpStatus, 500);
    } finally {
      globalThis.fetch = origFetch;
      if (origStorage === undefined) delete (globalThis as { localStorage?: unknown }).localStorage;
      else (globalThis as { localStorage?: unknown }).localStorage = origStorage;
      if (origI18n === undefined) delete (globalThis as { CODEPULSE_I18N?: unknown }).CODEPULSE_I18N;
      else (globalThis as { CODEPULSE_I18N?: unknown }).CODEPULSE_I18N = origI18n;
    }
  } finally {
    await srv.close();
    if (prevCache === undefined) delete process.env.CODEPULSE_REPOS_CACHE;
    else process.env.CODEPULSE_REPOS_CACHE = prevCache;
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  }
});
