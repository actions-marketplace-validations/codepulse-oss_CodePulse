import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { CODEPULSE_MCP_TOOL_COUNT } from '@codepulse-oss/mcp';
import { createCodePulseServer } from '../index.js';

test('v1.0 APIs: timing-safe auth (/api, /mcp, /ws), pre-flight estimate, retry, ignore/memory, pulse, context-pack, and MCP health', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-v1-web-'));
  const repoDir = path.join(tmpDir, 'sample-repo');
  const dbPath = path.join(tmpDir, 'v1.db');
  const token = 'super-secret-codepulse-v1-token';

  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await fs.writeFile(
    path.join(repoDir, 'src', 'db.ts'),
    `export function queryUser(db: any, id: string) {\n  return db.query(\`SELECT * FROM users WHERE id = \${id}\`);\n}\n`,
    'utf8'
  );

  const server = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath,
    authToken: token,
    pollIntervalSeconds: 0,
    skipRemoteSync: true
  });

  try {
    // 1. Health is public and reports authRequired: true
    const healthRes = await fetch(`${server.url}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { authRequired?: boolean; version?: string };
    assert.equal(healthJson.authRequired, true);
    const pkgJson = JSON.parse(await fs.readFile(path.resolve(import.meta.dirname, '../../package.json'), 'utf8')) as { version: string };
    assert.equal(healthJson.version, pkgJson.version);

    // 2. Protected /api/* and /mcp reject missing token with 401
    const unauthApi = await fetch(`${server.url}/api/repos`);
    assert.equal(unauthApi.status, 401);
    const unauthMcp = await fetch(`${server.url}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
    });
    assert.equal(unauthMcp.status, 401);

    // 3. Authenticated /mcp initialize + tools/list works cleanly
    const authHeaders = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`
    };
    const mcpRes = await fetch(`${server.url}/mcp`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
    });
    assert.equal(mcpRes.status, 200);
    const mcpJson = (await mcpRes.json()) as { result?: { tools?: Array<{ name: string }> } };
    assert.ok((mcpJson.result?.tools ?? []).length >= 10);

    // 4. Register repo, estimate tokens, run scan, wait, retry, check pulse, context pack, ignore/memory
    const repoRes = await fetch(`${server.url}/api/repos`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'sample-repo', localPath: repoDir })
    });
    const { repo } = (await repoRes.json()) as { repo: { id: string } };

    const estRes = await fetch(`${server.url}/api/jobs/estimate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ repoId: repo.id, target: 'directory' })
    });
    assert.equal(estRes.status, 200);
    const estJson = (await estRes.json()) as { estimate: { fileCount: number; rawTokens: number } };
    assert.ok(estJson.estimate.fileCount >= 1);

    const jobRes = await fetch(`${server.url}/api/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ repoId: repo.id, target: 'directory', mode: 'fast' })
    });
    const { job } = (await jobRes.json()) as { job: { id: string } };

    const done = await server.queue.waitForJob(job.id, 30_000);
    assert.equal(done.status, 'completed');
    assert.ok((done.resultJson?.findings.length ?? 0) >= 1);

    const firstFinding = done.resultJson!.findings[0]!;
    const ctxRes = await fetch(`${server.url}/api/findings/${firstFinding.id}/context`, {
      headers: { authorization: `Bearer ${token}` }
    });
    assert.equal(ctxRes.status, 200);
    const ctxJson = (await ctxRes.json()) as { lines: Array<{ line: number; text: string }> };
    assert.ok(ctxJson.lines.length >= 1);

    const ignoreRes = await fetch(`${server.url}/api/findings/${firstFinding.id}/ignore`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ reason: 'False positive verified in test' })
    });
    assert.equal(ignoreRes.status, 200);
    const { rule } = (await ignoreRes.json()) as { rule: { id: string } };

    const memRes = await fetch(`${server.url}/api/memory/${repo.id}`, {
      headers: { authorization: `Bearer ${token}` }
    });
    const memJson = (await memRes.json()) as { memory: { rules: Array<{ id: string }> } };
    assert.equal(memJson.memory.rules.length, 1);

    const delMem = await fetch(`${server.url}/api/memory/${repo.id}/${rule.id}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` }
    });
    assert.equal(delMem.status, 200);

    const pulseRes = await fetch(`${server.url}/api/pulse/${repo.id}`, {
      headers: { authorization: `Bearer ${token}` }
    });
    const pulseJson = (await pulseRes.json()) as { currentScore: number; history: unknown[] };
    assert.ok(pulseJson.history.length >= 1);
    assert.ok(pulseJson.currentScore >= 0 && pulseJson.currentScore <= 100);

    const packRes = await fetch(`${server.url}/api/context-pack/${repo.id}?format=markdown`, {
      headers: { authorization: `Bearer ${token}` }
    });
    const packJson = (await packRes.json()) as { pack: { content: string } };
    assert.ok(packJson.pack.content.includes('sample-repo'));

    const mcpHealthRes = await fetch(`${server.url}/api/mcp/health`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` }
    });
    const mcpHealth = (await mcpHealthRes.json()) as { ok: boolean; endpoint: string; toolsCount: number };
    assert.equal(mcpHealth.ok, true);
    assert.equal(mcpHealth.endpoint, '/mcp');
    assert.equal(mcpHealth.toolsCount, CODEPULSE_MCP_TOOL_COUNT);

    const retryRes = await fetch(`${server.url}/api/jobs/${job.id}/retry`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` }
    });
    assert.equal(retryRes.status, 200);
    const retryJson = (await retryRes.json()) as { job: { id: string } };
    assert.notEqual(retryJson.job.id, job.id);
    await server.queue.waitForJob(retryJson.job.id, 30_000);
  } finally {
    await server.close();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5 });
  }
});
