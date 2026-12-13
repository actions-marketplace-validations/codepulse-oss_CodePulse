import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { runCommand } from '@codepulse-oss/core';
import { normalizeCliAuditDepth } from '../args.js';

const CLI_ENTRY = path.resolve(import.meta.dirname, '..', 'index.js');

function encodeLspMessage(payload: Record<string, unknown>): Buffer {
  const json = JSON.stringify(payload);
  const bytes = Buffer.byteLength(json, 'utf8');
  return Buffer.from(`Content-Length: ${bytes}\r\n\r\n${json}`, 'utf8');
}

class LspFrameReader {
  private buf = Buffer.alloc(0);
  private messages: Array<Record<string, unknown>> = [];
  private waiters: Array<() => void> = [];

  push(chunk: Buffer) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      const sep = this.buf.indexOf('\r\n\r\n');
      if (sep < 0) break;
      const header = this.buf.subarray(0, sep).toString('ascii');
      const m = header.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        this.buf = this.buf.subarray(sep + 4);
        continue;
      }
      const len = Number(m[1]);
      if (this.buf.length < sep + 4 + len) break;
      const body = this.buf.subarray(sep + 4, sep + 4 + len).toString('utf8');
      this.buf = this.buf.subarray(sep + 4 + len);
      try {
        this.messages.push(JSON.parse(body) as Record<string, unknown>);
        const w = this.waiters.splice(0, this.waiters.length);
        for (const fn of w) fn();
      } catch {
        // Ignore malformed frame
      }
    }
  }

  async waitFor(predicate: (msg: Record<string, unknown>) => boolean, timeoutMs = 15000): Promise<Record<string, unknown>> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const idx = this.messages.findIndex(predicate);
      if (idx >= 0) {
        return this.messages.splice(idx, 1)[0]!;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out waiting for LSP message; seen methods=${this.messages.map((m) => m.method ?? m.id).join(',')}`);
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, Math.min(remaining, 150));
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }
}

test('CP8 CLI: lazy --help < 800ms, depth aliases, showcase redaction & stdio LSP server diagnostics + CodeAction + CodeLens', async () => {
  assert.equal(normalizeCliAuditDepth('quick'), 'quick');
  assert.equal(normalizeCliAuditDepth('standard'), 'standard');
  assert.equal(normalizeCliAuditDepth('deep'), 'deep');
  assert.equal(normalizeCliAuditDepth('exhaustive_fortress'), 'deep');

  // 1. Lazy router --help speed & documented subcommands
  // Warm OS/FS once or spawn directly without wrapper overhead
  const t0 = performance.now();
  const helpRun = await runCommand(process.execPath, [CLI_ENTRY, '--help']);
  const helpElapsed = performance.now() - t0;
  assert.equal(helpRun.exitCode, 0);
  assert.ok(helpElapsed < 800, `Expected CLI --help < 800ms, got ${helpElapsed.toFixed(1)}ms`);
  for (const cmd of ['scan', 'review', 'correlate', 'lsp', 'doctor', 'replay', 'license', 'airgap-bundle', 'showcase', 'audit', 'mcp']) {
    assert.ok(helpRun.stdout.includes(cmd), `CLI --help should document "${cmd}"`);
  }
  assert.ok(helpRun.stdout.includes('--depth quick|standard|deep'));
  assert.equal(helpRun.stdout.includes('exhaustive_fortress'), false);

  // 2. Showcase redaction test
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'cp8-cli-lsp-'));
  try {
    await runCommand('git', ['init'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.email', 'cli@codepulse.dev'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.name', 'CLI Test'], { cwd: tmpRepo });
    const fakeSecret = ['ghp_', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'].join('');
    await fs.mkdir(path.join(tmpRepo, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(tmpRepo, 'src', 'vuln.ts'),
      `export const token = "${fakeSecret}";\nexport async function getData(db: any, id: string) {\n  await fetch("http://insecure.example.com/api");\n  return db.query(\`SELECT * FROM items WHERE id = \${id}\`);\n}\n`,
      'utf8'
    );
    await runCommand('git', ['add', '.'], { cwd: tmpRepo });
    await runCommand('git', ['commit', '-m', 'init'], { cwd: tmpRepo });

    const outMd = path.join(tmpRepo, 'showcase.md');
    const showcaseRun = await runCommand(process.execPath, [CLI_ENTRY, 'showcase', '--repo', tmpRepo, '--out', outMd]);
    assert.equal(showcaseRun.exitCode, 0);
    const mdText = await fs.readFile(outMd, 'utf8');
    assert.ok(mdText.includes('CodePulse Responsible-Disclosure Showcase'));
    assert.equal(mdText.includes(fakeSecret), false, 'showcase must redact secrets strictly');

    // 3. Stdio LSP JSON-RPC probe
    const lspChild = spawn(process.execPath, [CLI_ENTRY, 'lsp', '--stdio', '--repo', tmpRepo], {
      cwd: tmpRepo,
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const reader = new LspFrameReader();
    lspChild.stdout.on('data', (chunk: Buffer) => reader.push(chunk));

    try {
      const rootUri = pathToFileURL(tmpRepo).href;
      lspChild.stdin.write(
        encodeLspMessage({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            processId: process.pid,
            rootUri,
            capabilities: {}
          }
        })
      );
      const initRes = await reader.waitFor((m) => m.id === 1);
      const caps = (initRes.result as { capabilities?: Record<string, unknown> })?.capabilities ?? {};
      assert.ok(caps.codeActionProvider);
      assert.ok(caps.codeLensProvider);
      assert.ok(caps.executeCommandProvider);

      lspChild.stdin.write(encodeLspMessage({ jsonrpc: '2.0', method: 'initialized', params: {} }));
      const vulnUri = pathToFileURL(path.join(tmpRepo, 'src', 'vuln.ts')).href;
      const vulnText = await fs.readFile(path.join(tmpRepo, 'src', 'vuln.ts'), 'utf8');
      lspChild.stdin.write(
        encodeLspMessage({
          jsonrpc: '2.0',
          method: 'textDocument/didOpen',
          params: {
            textDocument: {
              uri: vulnUri,
              languageId: 'typescript',
              version: 1,
              text: vulnText
            }
          }
        })
      );

      const pubDiag = await reader.waitFor(
        (m) => m.method === 'textDocument/publishDiagnostics' && ((m.params as { uri?: string })?.uri === vulnUri)
      );
      const diags = ((pubDiag.params as { diagnostics?: Array<{ source?: string; range: unknown }> })?.diagnostics) ?? [];
      assert.ok(diags.length >= 1, 'Expected CodePulse LSP diagnostics on vulnerable file');
      assert.equal(diags[0]?.source, 'CodePulse');

      lspChild.stdin.write(
        encodeLspMessage({
          jsonrpc: '2.0',
          id: 2,
          method: 'textDocument/codeAction',
          params: {
            textDocument: { uri: vulnUri },
            range: { start: { line: 0, character: 0 }, end: { line: 4, character: 0 } },
            context: { diagnostics: diags }
          }
        })
      );
      const actionRes = await reader.waitFor((m) => m.id === 2);
      const actions = (actionRes.result as Array<{ title: string }>) ?? [];
      assert.ok(actions.length >= 1, 'Expected CodeAction Quick Fixes');

      lspChild.stdin.write(
        encodeLspMessage({
          jsonrpc: '2.0',
          id: 3,
          method: 'textDocument/codeLens',
          params: { textDocument: { uri: vulnUri } }
        })
      );
      const lensRes = await reader.waitFor((m) => m.id === 3);
      const lenses = (lensRes.result as Array<{ command?: { title?: string } }>) ?? [];
      assert.ok(lenses.some((l) => l.command?.title?.includes('CodePulse')), 'Expected CodeLens for exported function');

      lspChild.stdin.write(encodeLspMessage({ jsonrpc: '2.0', id: 4, method: 'shutdown', params: null }));
      await reader.waitFor((m) => m.id === 4);
      lspChild.stdin.write(encodeLspMessage({ jsonrpc: '2.0', method: 'exit', params: null }));
    } finally {
      lspChild.kill('SIGTERM');
    }
  } finally {
    await fs.rm(tmpRepo, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
  }
});
