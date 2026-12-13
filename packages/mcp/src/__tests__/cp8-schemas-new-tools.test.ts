import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  CodePulseDatabase,
  getFlightRecorder,
  resetFlightRecorderForTest,
  runCommand
} from '@codepulse-oss/core';
import { unzipSync } from 'fflate';
import { JobQueueManager } from '../queue.js';
import { createCodePulseMcpServer } from '../server.js';
import {
  CODEPULSE_MCP_TOOL_COUNT,
  generateCodePulseConfigJsonSchema,
  getAllMcpToolJsonSchemas
} from '../schemas/tool-schemas.js';

test('CP8 MCP: Draft-07 schemas for all 57 tools + .codepulse.schema.json + 5 new tools work end-to-end', async () => {
  const schemas = getAllMcpToolJsonSchemas();
  const names = Object.keys(schemas);
  assert.equal(names.length, 57);
  assert.equal(names.length, CODEPULSE_MCP_TOOL_COUNT);

  for (const name of names) {
    const s = schemas[name]!;
    assert.equal(s.$schema, 'http://json-schema.org/draft-07/schema#', `Missing Draft-07 $schema for ${name}`);
    assert.equal(s.type, 'object', `Expected object schema for ${name}`);
    assert.ok('properties' in s, `Expected properties map in JSON Schema for ${name}`);
  }

  const repoSchemaOnDisk = JSON.parse(
    await fs.readFile(path.resolve(import.meta.dirname, '../../../../.codepulse.schema.json'), 'utf8')
  ) as Record<string, unknown>;
  assert.deepEqual(repoSchemaOnDisk, generateCodePulseConfigJsonSchema());

  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'cp8-mcp-tools-'));
  const diagLogDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp8-fr-'));
  resetFlightRecorderForTest({ logDir: diagLogDir });
  const db = new CodePulseDatabase(':memory:');
  const queue = new JobQueueManager(db, 2);

  try {
    await runCommand('git', ['init'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.email', 'cp8@codepulse.dev'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.name', 'CP8 Tester'], { cwd: tmpRepo });

    await fs.mkdir(path.join(tmpRepo, 'src'), { recursive: true });
    await fs.mkdir(path.join(tmpRepo, 'migrations'), { recursive: true });
    await fs.writeFile(
      path.join(tmpRepo, 'AGENTS.md'),
      '# Agent Rules\n- Never use `eval()` in TypeScript modules.\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'bad.ts'),
      'export function calc(x: string) { return eval(x); }\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'migrations', '001_users.sql'),
      'CREATE TABLE public.users (id int primary key, email text);\nALTER TABLE public.users DROP COLUMN email;\n',
      'utf8'
    );
    await runCommand('git', ['add', '.'], { cwd: tmpRepo });
    await runCommand('git', ['commit', '-m', 'init cp8 fixture'], { cwd: tmpRepo });

    // Record secret into flight recorder and ensure diagnostics bundle redacts it
    const fakeToken = ['sk_live_', 'cp8diagnosticsleak1234567890'].join('');
    getFlightRecorder().record({
      level: 'warn',
      source: 'api',
      event: 'cp8.test',
      message: `Checking bearer=${fakeToken}`
    });

    const server = createCodePulseMcpServer({ db, queue, defaultRepoPath: tmpRepo });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'cp8-test-client', version: '1.0.0' }, { capabilities: {} });
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    const readJson = (res: unknown) => {
      const r = res as { isError?: boolean; content?: Array<{ type: string; text?: string }> };
      return {
        isError: Boolean(r.isError),
        rawText: r.content?.find((c) => c.type === 'text')?.text ?? '{}',
        data: JSON.parse(r.content?.find((c) => c.type === 'text')?.text ?? '{}') as Record<string, unknown>
      };
    };

    // 1. codepulse_check_constitution
    const constRes = readJson(
      await client.callTool({
        name: 'codepulse_check_constitution',
        arguments: { repoPath: tmpRepo, files: ['src/bad.ts'], syncFirst: true }
      })
    );
    assert.equal(constRes.isError, false);
    assert.ok((constRes.data.evaluatedRules as number) >= 1);

    // 2. codepulse_correlate_incident
    const trace = `TypeError: boom\n    at calc (${path.join(tmpRepo, 'src', 'bad.ts')}:1:42)`;
    const corrRes = readJson(
      await client.callTool({
        name: 'codepulse_correlate_incident',
        arguments: { repoPath: tmpRepo, traceOrPayload: trace }
      })
    );
    assert.equal(corrRes.isError, false);
    assert.ok(Array.isArray(corrRes.data.frames) && corrRes.data.frames.length >= 1);

    // 3. codepulse_replay_migration
    const migRes = readJson(
      await client.callTool({
        name: 'codepulse_replay_migration',
        arguments: { repoPath: tmpRepo, files: ['migrations/001_users.sql'], enablePglite: false }
      })
    );
    assert.equal(migRes.isError, false);
    assert.ok((migRes.data.migrationsReplayed as number) >= 1);

    // 4. codepulse_cross_layer_audit
    const crossRes = readJson(
      await client.callTool({
        name: 'codepulse_cross_layer_audit',
        arguments: { repoPath: tmpRepo }
      })
    );
    assert.equal(crossRes.isError, false);
    assert.ok(Array.isArray(crossRes.data.findings));

    // 5. codepulse_export_diagnostics (must redact fakeToken in JSON and inside ZIP!)
    const diagDir = path.join(tmpRepo, '.codepulse', 'diag-out');
    const diagRes = readJson(
      await client.callTool({
        name: 'codepulse_export_diagnostics',
        arguments: { exportDir: diagDir, writeZip: true, limit: 20 }
      })
    );
    assert.equal(diagRes.isError, false);
    assert.equal(diagRes.rawText.includes(fakeToken), false);
    const zipPath = diagRes.data.zipPath as string;
    assert.ok(zipPath && zipPath.endsWith('.zip'));
    const unzipped = unzipSync(new Uint8Array(await fs.readFile(zipPath)));
    for (const contentBytes of Object.values(unzipped)) {
      const txt = Buffer.from(contentBytes).toString('utf8');
      assert.equal(txt.includes(fakeToken), false, 'Raw secret must never enter diagnostic ZIP');
    }

    await client.close();
    await server.close();
  } finally {
    await queue.shutdown();
    db.close();
    resetFlightRecorderForTest();
    await fs.rm(tmpRepo, { recursive: true, force: true });
    await fs.rm(diagLogDir, { recursive: true, force: true });
  }
});
