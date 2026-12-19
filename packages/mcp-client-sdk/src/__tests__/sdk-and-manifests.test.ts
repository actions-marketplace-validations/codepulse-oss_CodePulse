import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CodePulseHttpClient } from '../index.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');

test('MIT mcp-client-sdk client dispatches scan and revalidation calls cleanly', async () => {
  const calls: string[] = [];
  const client = new CodePulseHttpClient({
    baseUrl: 'http://localhost:4310',
    authToken: 'tok-1',
    fetchImpl: async (url) => {
      calls.push(String(url));
      return new Response(JSON.stringify({ job: { id: 'j1', status: 'queued' }, verifiedFixedIds: ['f1'] }), {
        status: 200
      });
    }
  });

  const started = await client.startScan({ repoPath: '.' });
  assert.equal(started.job.id, 'j1');
  await client.revalidate('r1', 'j1');
  assert.equal(calls.length, 2);
});

test('Licensing, action.yml, server.json, registry manifests, and packaging files are valid', async () => {
  const license = await fs.readFile(path.join(ROOT_DIR, 'LICENSE'), 'utf8');
  assert.ok(license.includes('GNU AFFERO GENERAL PUBLIC LICENSE'));
  assert.ok(license.includes('Version 3, 19 November 2007'));

  const mitTemplateLicense = await fs.readFile(path.join(ROOT_DIR, 'templates', 'LICENSE'), 'utf8');
  assert.ok(mitTemplateLicense.includes('MIT License'));

  const rootPkg = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'package.json'), 'utf8')) as { license: string };
  assert.equal(rootPkg.license, 'AGPL-3.0-only');

  const sdkPkg = JSON.parse(
    await fs.readFile(path.join(ROOT_DIR, 'packages', 'mcp-client-sdk', 'package.json'), 'utf8')
  ) as { license: string };
  assert.equal(sdkPkg.license, 'MIT');

  const serverJson = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'server.json'), 'utf8')) as {
    name: string;
    packages: Array<{ identifier: string; transport: { type: string } }>;
  };
  assert.equal(serverJson.name, 'io.github.codepulse-oss/codepulse');
  assert.equal(serverJson.packages[0]?.identifier, '@codepulse-oss/cli');
  assert.equal(serverJson.packages[0]?.transport.type, 'stdio');

  const actionYml = await fs.readFile(path.join(ROOT_DIR, 'action.yml'), 'utf8');
  assert.ok(actionYml.includes('using: "composite"'));
  assert.ok(actionYml.includes('merge_gate_passed:'));

  const claudeMkt = JSON.parse(
    await fs.readFile(path.join(ROOT_DIR, '.claude-plugin', 'marketplace.json'), 'utf8')
  ) as { plugins: Array<{ name: string; license: string }> };
  assert.equal(claudeMkt.plugins[0]?.name, 'codepulse');
  assert.equal(claudeMkt.plugins[0]?.license, 'AGPL-3.0-only');

  const agyPlugin = JSON.parse(
    await fs.readFile(path.join(ROOT_DIR, '.antigravity-plugin', 'plugin.json'), 'utf8')
  ) as { id: string; mcpServers: Record<string, unknown> };
  assert.equal(agyPlugin.id, 'codepulse');
  assert.ok(agyPlugin.mcpServers.codepulse);

  const scoop = JSON.parse(
    await fs.readFile(path.join(ROOT_DIR, 'packaging', 'scoop', 'codepulse.json'), 'utf8')
  ) as { license: string; bin: string; homepage: string };
  assert.equal(scoop.license, 'AGPL-3.0-only');
  assert.equal(scoop.bin, 'codepulse-desktop.exe');
  assert.equal(scoop.homepage, 'https://github.com/codepulse-oss/CodePulse');
});

test('Zero stale legacy org repository links remain anywhere in tracked files', async () => {
  const { execSync } = await import('node:child_process');
  const tracked = execSync('git ls-files', { cwd: ROOT_DIR, encoding: 'utf8' }).trim().split(/\r?\n/);
  const stale: string[] = [];
  const legacyOwner = ['ymorning', 'star'].join('');
  const staleRe = new RegExp(
    `${legacyOwner}\\/CodePulse|${legacyOwner}\\.github\\.io\\/CodePulse|ghcr\\.io\\/${legacyOwner}\\/codepulse|--owner ${legacyOwner}\\b|io\\.github\\.${legacyOwner}\\/codepulse`,
    'i'
  );
  for (const rel of tracked) {
    if (rel === 'packages/mcp-client-sdk/src/__tests__/sdk-and-manifests.test.ts') continue;
    const abs = path.join(ROOT_DIR, rel);
    const stat = await fs.stat(abs).catch(() => null);
    if (!stat?.isFile()) continue;
    const raw = await fs.readFile(abs, 'utf8');
    if (staleRe.test(raw)) {
      stale.push(rel);
    }
  }
  assert.deepEqual(stale, [], `Found stale legacy repo/org references in: ${stale.join(', ')}`);
});

test('All 9 localized READMEs stay concise (450-1050 lines), include 3 flowchart LR diagrams, zero competitor tables, valid badges, valid YAML & exact 36-grammar sync', async () => {
  const { createRequire } = await import('node:module');
  const req = createRequire(path.join(ROOT_DIR, 'packages', 'core', 'package.json'));
  const yaml = req('yaml') as { parse: (src: string) => unknown };

  const wasmFiles = (await fs.readdir(path.join(ROOT_DIR, 'node_modules', 'tree-sitter-wasms', 'out')))
    .filter((f) => f.endsWith('.wasm'))
    .map((f) => f.replace(/^tree-sitter-|\.wasm$/g, ''))
    .sort();
  assert.equal(wasmFiles.length, 36);

  const readmeFiles = ['README.md', 'README.ar.md', 'README.es.md', 'README.fr.md', 'README.de.md', 'README.zh.md', 'README.ja.md', 'README.pt.md', 'README.ko.md'];
  for (const filename of readmeFiles) {
    const raw = await fs.readFile(path.join(ROOT_DIR, filename), 'utf8');
    const lines = raw.split(/\r?\n/);
    assert.ok(lines.length >= 450 && lines.length <= 1050, `${filename} line count ${lines.length} outside [450, 1050]`);

    const headings = lines.filter((l) => /^#{2,3}\s+/.test(l));
    assert.equal(new Set(headings).size, headings.length, `${filename} has duplicate headings`);

    const mermaidGraphs = [...raw.matchAll(/```mermaid\r?\n([\s\S]*?)```/g)].map((m) => m[1] ?? '');
    assert.ok(mermaidGraphs.length >= 3, `${filename} expected >=3 Mermaid diagrams, got ${mermaidGraphs.length}`);
    for (const g of mermaidGraphs) {
      assert.ok(/^flowchart LR\b/m.test(g), `${filename} diagram must be horizontal flowchart LR`);
      assert.ok(!/flowchart TD\b/i.test(g), `${filename} must not contain vertical flowchart TD`);
    }

    assert.ok(raw.includes('docs/badges/release.json') && !raw.includes('release.yml/badge.svg?event=push'), `${filename} missing green release workflow endpoint badge URL`);
    assert.ok(raw.includes('63%20Tools'), `${filename} missing 63 MCP Tools badge`);
    assert.ok(raw.includes('npx-%40codepulse--oss%2Fcli-0284c7'), `${filename} missing cobalt 0284c7 npx badge`);
    assert.ok(raw.includes('docs/demo.gif') && raw.includes('docs/sample-report/index.html'), `${filename} missing hero walkthrough/sample report`);
    assert.ok(!/\bvoidex\b/i.test(raw), `${filename} contains forbidden stale branding`);
    assert.ok(!/700k/i.test(raw), `${filename} contains forbidden 700k-LOC cap phrasing`);

    for (const competitor of ['CodeRabbit', 'SonarQube', 'Snyk', 'GitHub Copilot Code Review']) {
      assert.equal(raw.includes(competitor), false, `${filename} must not contain competitor comparison column: ${competitor}`);
    }

    for (const ver of ['v3.2.0', 'v3.2.1', 'v3.2.2', 'v3.2.3', 'v3.2.4', 'v3.2.5', 'v3.2.6', 'v3.3.0', 'v3.3.1', 'v3.3.2', 'v3.4.0', 'v3.4.1', 'v3.4.2', 'v3.4.3']) {
      assert.ok(raw.includes(ver), `${filename} missing release history milestone: ${ver}`);
    }

    for (const g of wasmFiles) {
      assert.ok(raw.includes(`\`${g}\``), `${filename} missing WASM grammar: ${g}`);
    }

    // Strict sequential ## 1. .. ## 15. heading check & zero merged/unclosed fences
    const numberedHeadings = lines
      .map((l) => l.match(/^##\s+(\d+)\.\s+(.*)$/))
      .filter((m): m is RegExpMatchArray => Boolean(m));
    assert.deepEqual(
      numberedHeadings.map((m) => Number(m[1])),
      [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      `${filename} must have exact sequential sections 1..15`
    );

    const headingSlugs = new Set(
      lines
        .filter((l) => /^##\s+/.test(l))
        .map((l) =>
          l
            .replace(/^##\s+/, '')
            .replace(/[`*_~]/g, '')
            .toLowerCase()
            .replace(/[^\p{L}\p{N}\s_-]/gu, '')
            .trim()
            .replace(/\s/g, '-')
        )
    );
    const tocLinks = [...raw.matchAll(/^- \[[^\]]+\]\(#([^)]+)\)/gm)].map((m) => m[1] ?? '');
    assert.equal(tocLinks.length, 15, `${filename} TOC must contain 15 links`);
    for (const anchor of tocLinks) {
      assert.ok(headingSlugs.has(anchor), `${filename} TOC anchor #${anchor} does not match any section heading slug`);
    }

    let inFence = false;
    for (let li = 0; li < lines.length; li++) {
      const trimmed = (lines[li] ?? '').trim();
      if (trimmed.startsWith('```')) {
        if (!inFence) {
          inFence = true;
        } else {
          assert.equal(trimmed, '```', `${filename}:${li + 1} has nested/merged opening fence "${trimmed}" before closing previous fence`);
          inFence = false;
        }
      }
    }
    assert.equal(inFence, false, `${filename} has an unclosed fenced code block`);

    for (const yb of raw.matchAll(/```ya?ml\r?\n([\s\S]*?)```/g)) {
      assert.doesNotThrow(() => yaml.parse(yb[1] ?? ''), `${filename} contains invalid YAML snippet`);
    }
  }
});
