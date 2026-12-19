import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { CodePulseDatabase } from '@codepulse-oss/core';
import { JobQueueManager } from '../queue.js';
import { CODEPULSE_MCP_TOOL_COUNT, createCodePulseMcpServer } from '../server.js';

test('MCP Server exposes all 17 tools, 3 resources & 3 prompts and executes PageRank, hotspots, cycles, layers & SBOM', async () => {
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-mcp-v31-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await fs.mkdir(path.join(tmpRepo, 'src', 'a'), { recursive: true });
    await fs.mkdir(path.join(tmpRepo, 'src', 'b'), { recursive: true });
    await fs.writeFile(
      path.join(tmpRepo, 'package-lock.json'),
      JSON.stringify({ name: 'mcp-v31', lockfileVersion: 3, packages: { 'node_modules/chalk': { version: '5.3.0', license: 'MIT' } } }),
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, '.codepulse.yml'),
      `architecture:\n  forbidCircular: true\n  rules:\n    - name: no-a-to-b\n      from: "^src/a/"\n      to: "^src/b/"\n`,
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'a', 'entry.ts'),
      `import { coreWork } from '../b/core.js';\nexport function runEntry(x: number) { if (x > 0 && x < 10) { for (let i = 0; i < x; i++) { if (i % 2 === 0) return coreWork(); } } return 0; }\n`,
      'utf8'
    );
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'b', 'core.ts'),
      `import { runEntry } from '../a/entry.js';\nexport function coreWork() { return typeof runEntry === 'function' ? 1 : 0; }\n`,
      'utf8'
    );
    const repoRec = db.upsertRepo({ name: 'mcp-v31', localPath: tmpRepo });

    const queue = new JobQueueManager(db, 2);
    const server = createCodePulseMcpServer({ db, queue, defaultRepoPath: tmpRepo });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'mcp-v31-test', version: '1.0.0' }, { capabilities: {} });

    await server.connect(serverTransport);
    await client.connect(clientTransport);

    const toolsList = await client.listTools();
    assert.equal(toolsList.tools.length, CODEPULSE_MCP_TOOL_COUNT);
    assert.equal(CODEPULSE_MCP_TOOL_COUNT, 63);
    assert.ok(toolsList.tools.some((t) => t.name === 'find_hotspots'));
    assert.ok(toolsList.tools.some((t) => t.name === 'verify_runtime_and_tests'));
    assert.ok(toolsList.tools.some((t) => t.name === 'compare_models_scan'));
    assert.ok(toolsList.tools.some((t) => t.name === 'run_terminal_command'));

    const readJson = (res: unknown) => {
      const r = res as { content?: Array<{ type: string; text?: string }> };
      return JSON.parse(r.content?.find((c) => c.type === 'text')?.text ?? '{}');
    };

    const cycles = readJson(await client.callTool({ name: 'find_circular_deps', arguments: { repoPath: tmpRepo } }));
    assert.ok(cycles.cycleCount >= 1);

    const layers = readJson(await client.callTool({ name: 'detect_layer_violations', arguments: { repoPath: tmpRepo } }));
    assert.ok(layers.violationCount >= 1);

    const hierarchy = readJson(await client.callTool({ name: 'get_symbol_call_hierarchy', arguments: { repoPath: tmpRepo, symbol: 'coreWork' } }));
    assert.ok(hierarchy.definitions.length >= 1);

    const sbom = readJson(await client.callTool({ name: 'generate_sbom', arguments: { repoPath: tmpRepo, format: 'cyclonedx' } }));
    assert.equal(sbom.componentCount, 1);

    const prMap = readJson(await client.callTool({ name: 'get_repo_pagerank_map', arguments: { repoPath: tmpRepo } }));
    assert.ok(prMap.mapText.includes('PageRank'));

    const hotspots = readJson(await client.callTool({ name: 'find_hotspots', arguments: { repoPath: tmpRepo, limit: 10 } }));
    assert.ok(Array.isArray(hotspots.astHotspots));
    assert.ok(Array.isArray(hotspots.churnHotspots));
    assert.ok(hotspots.astHotspots.length >= 1);

    // MCP Resources (findings, pagerank, sbom)
    const resourcesRes = await client.listResources();
    assert.ok(resourcesRes.resources.length >= 3);
    const readResText = (r: Awaited<ReturnType<typeof client.readResource>>) => {
      const c = r.contents[0];
      return c && 'text' in c ? String(c.text) : '';
    };
    const sbomRes = await client.readResource({ uri: `codepulse://repo/${repoRec.id}/sbom` });
    assert.ok(readResText(sbomRes).includes('CycloneDX'));
    const prRes = await client.readResource({ uri: `codepulse://repo/${repoRec.id}/pagerank` });
    assert.ok(readResText(prRes).includes('PageRank'));
    const findingsRes = await client.readResource({ uri: `codepulse://repo/${repoRec.id}/findings` });
    assert.ok(readResText(findingsRes).includes(repoRec.id));

    // MCP Prompts (review-pr, security-audit, explain-blast-radius)
    const promptsRes = await client.listPrompts();
    assert.equal(promptsRes.prompts.length, 3);
    const p1 = await client.getPrompt({ name: 'review-pr', arguments: { baseRef: 'main', mode: 'debate' } });
    assert.ok(String(p1.messages[0]?.content?.type === 'text' ? p1.messages[0].content.text : '').includes('revalidate_findings'));
    const p2 = await client.getPrompt({ name: 'explain-blast-radius', arguments: { targetFile: 'src/a/entry.ts', symbol: 'runEntry' } });
    assert.ok(String(p2.messages[0]?.content?.type === 'text' ? p2.messages[0].content.text : '').includes('src/a/entry.ts'));

    await client.close();
    await server.close();
  } finally {
    db.close();
    await fs.rm(tmpRepo, { recursive: true, force: true });
  }
});
