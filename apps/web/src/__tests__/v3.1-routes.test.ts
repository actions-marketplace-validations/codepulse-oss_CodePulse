import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { CODEPULSE_MCP_TOOL_COUNT } from '@codepulse-oss/mcp';
import { createCodePulseServer } from '../server.js';

test('v3.1 API routes: PageRank, Architecture Guard, Hierarchy, SBOM, Snapshot Undo & Live A11y/SEO Audit', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-web-v31-'));
  const repoDir = path.join(tmpDir, 'demo');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await fs.writeFile(
    path.join(repoDir, 'package-lock.json'),
    JSON.stringify({ name: 'demo', lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.21', license: 'MIT' } } }),
    'utf8'
  );
  await fs.writeFile(
    path.join(repoDir, 'src', 'a.ts'),
    `import { fnB } from './b.js';\nexport function fnA() { return fnB(); }\n`,
    'utf8'
  );
  await fs.writeFile(
    path.join(repoDir, 'src', 'b.ts'),
    `import { fnA } from './a.js';\nexport function fnB() { return typeof fnA === 'function' ? 1 : 0; }\n`,
    'utf8'
  );

  // Spin up local tiny fixture server to test live URL validation & runtime Playwright audit
  const liveSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body><img src="/x.png"><button></button></body></html>');
  });
  await new Promise<void>((resolve) => liveSrv.listen(0, '127.0.0.1', () => resolve()));
  const liveAddr = liveSrv.address();
  const livePort = typeof liveAddr === 'object' && liveAddr ? liveAddr.port : 0;

  const srv = await createCodePulseServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: path.join(tmpDir, 'cp.db'),
    envPath: path.join(tmpDir, '.env'),
    pollIntervalSeconds: 0,
    skipRemoteSync: true
  });

  try {
    const repoRes = await srv.app.inject({
      method: 'POST',
      url: '/api/repos',
      payload: { name: 'demo', localPath: repoDir }
    });
    const repoId = (repoRes.json() as { repo: { id: string } }).repo.id;

    const prRes = await srv.app.inject({ method: 'GET', url: `/api/graph/${repoId}/pagerank` });
    assert.equal(prRes.statusCode, 200);
    assert.ok((prRes.json() as { ranked: unknown[] }).ranked.length >= 2);

    const archRes = await srv.app.inject({ method: 'GET', url: `/api/graph/${repoId}/architecture` });
    assert.equal(archRes.statusCode, 200);
    assert.ok((archRes.json() as { cycles: unknown[] }).cycles.length >= 1);

    const hierRes = await srv.app.inject({ method: 'GET', url: `/api/graph/${repoId}/hierarchy?symbol=fnB` });
    assert.equal(hierRes.statusCode, 200);
    assert.ok((hierRes.json() as { definitions: unknown[] }).definitions.length >= 1);

    const sbomRes = await srv.app.inject({ method: 'GET', url: `/api/sbom/${repoId}?format=cyclonedx` });
    assert.equal(sbomRes.statusCode, 200);
    assert.equal((sbomRes.json() as { componentCount: number }).componentCount, 1);

    const snapRes = await srv.app.inject({
      method: 'POST',
      url: '/api/autofix/snapshot',
      payload: { repoId, file: 'src/a.ts' }
    });
    assert.equal(snapRes.statusCode, 200);
    const snapId = (snapRes.json() as { snapshotId: string }).snapshotId;
    await fs.writeFile(path.join(repoDir, 'src', 'a.ts'), '// mutated', 'utf8');

    const undoRes = await srv.app.inject({
      method: 'POST',
      url: '/api/autofix/undo',
      payload: { repoId, snapshotId: snapId }
    });
    assert.equal(undoRes.statusCode, 200);
    const restoredText = await fs.readFile(path.join(repoDir, 'src', 'a.ts'), 'utf8');
    assert.ok(restoredText.includes('fnB'));

    const mcpHealthRes = await srv.app.inject({ method: 'POST', url: '/api/mcp/health', payload: {} });
    assert.equal(mcpHealthRes.statusCode, 200);
    const mcpHealth = mcpHealthRes.json() as { toolsCount: number };
    assert.equal(mcpHealth.toolsCount, CODEPULSE_MCP_TOOL_COUNT);

    const liveAudit = await srv.app.inject({
      method: 'POST',
      url: '/api/seo-geo/live',
      payload: { url: `http://127.0.0.1:${livePort}/` }
    });
    assert.equal(liveAudit.statusCode, 200);
    const liveBody = liveAudit.json() as { reachable: boolean; findings: Array<{ rule_id?: string }> };
    if (liveBody.reachable) {
      assert.ok(liveBody.findings.some((f) => f.rule_id === 'CP-A11Y-IMG-ALT'));
      assert.ok(liveBody.findings.some((f) => f.rule_id === 'CP-A11Y-BUTTON-NAME'));
    }
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => liveSrv.close(() => resolve()));
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
