import fs from 'node:fs/promises';
import path from 'node:path';
import type { NormalizedDiagnostic } from '../types/review.js';
import { commandExists, runCommand } from '../utils/process.js';
import {
  extractSfcScriptPreservingLines,
  isIgnoredAssetFile,
  isLikelyMinifiedContent,
  toPosixPath,
  yieldEventLoop
} from '../utils/platform.js';
import { runBuiltinSastOnContent } from './builtin-rules.js';
import { runAstQueryRules } from './ast-queries.js';
import { loadAstGrepRules, runAstGrepRulesOnFile } from './ast-grep-runner.js';
import { runOxlintOnFiles } from './oxlint-runner.js';
import { scanSecretsWithRegistry } from './secret-registry.js';
import { parseErrorFormat, parseSarif } from './normalizer.js';
import { loadRulePacks, runRulePacksOnContent } from './rule-packs.js';

export interface SastRunOptions {
  repoPath: string;
  files: string[];
  enableExternalTools?: boolean;
  semgrepBin?: string;
  gitleaksBin?: string;
  signal?: AbortSignal;
}

export interface SastRunResult {
  diagnostics: NormalizedDiagnostic[];
  toolsExecuted: string[];
  warnings: string[];
  oxlintSummary?: string;
}

export interface SecurityEngineStatus {
  name: string;
  bin: string;
  installed: boolean;
  version?: string;
  blocked?: boolean;
  safetyNote: string;
}

/**
 * Supply-chain pinning guard (`CVE-2026-33634`):
 * Rejects known compromised `trivy v0.69.4` binaries.
 */
export function isCompromisedTrivyVersion(versionOutput: string): boolean {
  return /\b0\.69\.4\b/.test(versionOutput);
}

const OPTIONAL_ENGINES: Array<{
  name: string;
  envVar: string;
  defaultBin: string;
  versionArgs: string[];
  license: string;
}> = [
  { name: 'opengrep', envVar: 'CODEPULSE_OPENGREP_BIN', defaultBin: 'opengrep', versionArgs: ['--version'], license: 'LGPL-2.1' },
  { name: 'semgrep', envVar: 'CODEPULSE_SEMGREP_BIN', defaultBin: 'semgrep', versionArgs: ['--version'], license: 'LGPL-2.1' },
  { name: 'gitleaks', envVar: 'CODEPULSE_GITLEAKS_BIN', defaultBin: 'gitleaks', versionArgs: ['version'], license: 'MIT' },
  { name: 'trufflehog', envVar: 'CODEPULSE_TRUFFLEHOG_BIN', defaultBin: 'trufflehog', versionArgs: ['--version'], license: 'AGPL-3.0' },
  { name: 'trivy', envVar: 'CODEPULSE_TRIVY_BIN', defaultBin: 'trivy', versionArgs: ['--version'], license: 'Apache-2.0' },
  { name: 'osv-scanner', envVar: 'CODEPULSE_OSV_SCANNER_BIN', defaultBin: 'osv-scanner', versionArgs: ['--version'], license: 'Apache-2.0' },
  { name: 'checkov', envVar: 'CODEPULSE_CHECKOV_BIN', defaultBin: 'checkov', versionArgs: ['--version'], license: 'Apache-2.0' },
  { name: 'nuclei', envVar: 'CODEPULSE_NUCLEI_BIN', defaultBin: 'nuclei', versionArgs: ['-version'], license: 'MIT' },
  { name: 'katana', envVar: 'CODEPULSE_KATANA_BIN', defaultBin: 'katana', versionArgs: ['-version'], license: 'MIT' },
  { name: 'joern', envVar: 'CODEPULSE_JOERN_BIN', defaultBin: 'joern', versionArgs: ['--version'], license: 'Apache-2.0' }
];

/**
 * Inspect user-installed optional security engines, versions, and supply-chain safety status.
 */
export async function inspectInstalledSecurityEngines(): Promise<SecurityEngineStatus[]> {
  const results: SecurityEngineStatus[] = [];
  for (const eng of OPTIONAL_ENGINES) {
    const bin = process.env[eng.envVar] ?? eng.defaultBin;
    const exists = await commandExists(bin);
    if (!exists) {
      results.push({ name: eng.name, bin, installed: false, safetyNote: `Not installed (optional ${eng.license} bridge).` });
      continue;
    }
    let version = '';
    try {
      const vRes = await runCommand(bin, eng.versionArgs, { timeoutMs: 5_000 });
      version = `${vRes.stdout || vRes.stderr}`.trim().split(/\r?\n/)[0]?.slice(0, 80) ?? '';
    } catch {
      version = 'unknown';
    }
    if (eng.name === 'trivy' && isCompromisedTrivyVersion(version)) {
      results.push({
        name: eng.name,
        bin,
        installed: true,
        version,
        blocked: true,
        safetyNote: 'BLOCKED: compromised trivy v0.69.4 detected (CVE-2026-33634). Upgrade trivy immediately.'
      });
      continue;
    }
    results.push({
      name: eng.name,
      bin,
      installed: true,
      version,
      blocked: false,
      safetyNote: `OK (${eng.license} optional bridge)`
    });
  }
  return results;
}

async function runOptionalExternalSarifScanners(
  repoPath: string,
  diagnostics: NormalizedDiagnostic[],
  toolsExecuted: string[],
  warnings: string[]
): Promise<void> {
  const sarifEngines: Array<{ name: string; bin: string; args: string[]; format: 'sarif' | 'json-lines' }> = [
    { name: 'trivy', bin: process.env.CODEPULSE_TRIVY_BIN ?? 'trivy', args: ['fs', '--format', 'sarif', '--quiet', '.'], format: 'sarif' },
    { name: 'checkov', bin: process.env.CODEPULSE_CHECKOV_BIN ?? 'checkov', args: ['-d', '.', '-o', 'sarif', '--quiet'], format: 'sarif' },
    { name: 'opengrep', bin: process.env.CODEPULSE_OPENGREP_BIN ?? 'opengrep', args: ['scan', '--taint-intrafile', '--sarif', '--quiet', '.'], format: 'sarif' },
    { name: 'osv-scanner', bin: process.env.CODEPULSE_OSV_SCANNER_BIN ?? 'osv-scanner', args: ['--format', 'sarif', '-r', '.'], format: 'sarif' },
    { name: 'trufflehog', bin: process.env.CODEPULSE_TRUFFLEHOG_BIN ?? 'trufflehog', args: ['filesystem', '.', '--json', '--no-update'], format: 'json-lines' }
  ];

  for (const scanner of sarifEngines) {
    if (!(await commandExists(scanner.bin))) continue;
    try {
      if (scanner.name === 'trivy') {
        const vRes = await runCommand(scanner.bin, ['--version'], { cwd: repoPath, timeoutMs: 5_000 });
        if (isCompromisedTrivyVersion(`${vRes.stdout || vRes.stderr}`)) {
          warnings.push('trivy BLOCKED: compromised v0.69.4 detected (CVE-2026-33634). Upgrade immediately.');
          continue;
        }
      }
      const res = await runCommand(scanner.bin, scanner.args, { cwd: repoPath, timeoutMs: 60_000 });
      if (scanner.format === 'sarif' && res.stdout.trim().startsWith('{')) {
        diagnostics.push(...parseSarif(res.stdout));
        toolsExecuted.push(scanner.name);
      } else if (scanner.format === 'json-lines' && res.stdout.trim()) {
        let added = 0;
        for (const line of res.stdout.split(/\r?\n/)) {
          const t = line.trim();
          if (!t.startsWith('{')) continue;
          try {
            const obj = JSON.parse(t) as {
              DetectorName?: string;
              Verified?: boolean;
              SourceMetadata?: { Data?: { Filesystem?: { file?: string; line?: number } } };
            };
            const relFile = obj.SourceMetadata?.Data?.Filesystem?.file;
            if (!relFile) continue;
            diagnostics.push({
              ruleId: `CP-TRUFFLEHOG-${(obj.DetectorName || 'SECRET').toUpperCase().replace(/[^A-Z0-9]+/g, '-')}`,
              tool: 'trufflehog',
              severity: obj.Verified ? 'critical' : 'high',
              category: 'security',
              file: toPosixPath(relFile),
              lineStart: obj.SourceMetadata?.Data?.Filesystem?.line || 1,
              lineEnd: obj.SourceMetadata?.Data?.Filesystem?.line || 1,
              cwe: 'CWE-798',
              message: `TruffleHog detected ${obj.Verified ? 'VERIFIED LIVE' : 'potential'} ${obj.DetectorName || 'secret'} credential.`
            });
            added++;
          } catch {
            // Skip malformed JSON line
          }
        }
        if (added > 0) toolsExecuted.push(scanner.name);
      }
    } catch (err) {
      warnings.push(`${scanner.name} skipped: ${(err as Error).message}`);
    }
  }
}

/**
 * Run built-in deterministic SAST + optional external tools (Semgrep, Gitleaks, tsc)
 * returning normalized, secret-masked diagnostics.
 */
export async function runSastSuite(options: SastRunOptions): Promise<SastRunResult> {
  const {
    repoPath,
    files,
    enableExternalTools = true,
    semgrepBin = process.env.CODEPULSE_SEMGREP_BIN ?? 'semgrep',
    gitleaksBin = process.env.CODEPULSE_GITLEAKS_BIN ?? 'gitleaks'
  } = options;

  const diagnostics: NormalizedDiagnostic[] = [];
  const toolsExecuted: string[] = ['codepulse-sast', 'codepulse-ast', 'codepulse-secret-registry'];
  const warnings: string[] = [];

  // 1. Always run structural Tree-sitter AST queries, @ast-grep/napi, built-in SAST, 155+ secrets & pluggable rule packs
  const rulePacks = await loadRulePacks(repoPath);
  if (rulePacks.length > 0) {
    toolsExecuted.push(...rulePacks.map((p) => `pack:${p.name}`));
  }
  const astGrepRules = await loadAstGrepRules(repoPath);
  let astGrepRan = false;

  for (let i = 0; i < files.length; i++) {
    if (options.signal?.aborted) {
      throw new DOMException('SAST scan aborted', 'AbortError');
    }
    const relFile = files[i]!;
    if (isIgnoredAssetFile(relFile)) continue;
    const absFile = path.join(repoPath, relFile);
    try {
      const stat = await fs.stat(absFile);
      if (!stat.isFile() || stat.size > 1_000_000) continue;
      const content = await fs.readFile(absFile, 'utf8');
      const posix = toPosixPath(relFile);
      if (isLikelyMinifiedContent(content, posix)) continue;
      const sfc = extractSfcScriptPreservingLines(posix, content);

      if (sfc?.hasScript) {
        const virtualPath = `${posix}${sfc.virtualExt}`;
        const remap = (items: NormalizedDiagnostic[]) =>
          items.map((d) => ({ ...d, file: posix }));
        diagnostics.push(...remap(await runAstQueryRules(virtualPath, sfc.projectedContent)));
        const sgDiags = remap(await runAstGrepRulesOnFile(virtualPath, sfc.projectedContent, astGrepRules));
        if (sgDiags.length > 0 || astGrepRules.length > 0) astGrepRan = true;
        diagnostics.push(...sgDiags);
        diagnostics.push(...remap(runBuiltinSastOnContent(virtualPath, sfc.projectedContent)));
      } else {
        const astDiags = await runAstQueryRules(posix, content);
        diagnostics.push(...astDiags);
        const sgDiags = await runAstGrepRulesOnFile(posix, content, astGrepRules);
        if (sgDiags.length > 0 || astGrepRules.length > 0) astGrepRan = true;
        diagnostics.push(...sgDiags);
        diagnostics.push(...runBuiltinSastOnContent(posix, content));
      }
      diagnostics.push(...scanSecretsWithRegistry(posix, content));
      diagnostics.push(...runRulePacksOnContent(posix, content, rulePacks));
    } catch {
      // File may have been deleted
    }
    if ((i + 1) % 6 === 0) {
      await yieldEventLoop();
    }
  }
  if (astGrepRan) toolsExecuted.push('ast-grep');

  // 1b. Zero-token Rust-powered oxlint turbo static pass on JS/TS targets
  const oxlintRes = await runOxlintOnFiles({ repoPath, files });
  let oxlintSummary: string | undefined;
  if (oxlintRes.executed) {
    toolsExecuted.push('oxlint');
    diagnostics.push(...oxlintRes.diagnostics);
    oxlintSummary = `oxlint scanned ${oxlintRes.scannedFiles} file(s) in ${oxlintRes.durationMs}ms`;
  } else if (oxlintRes.warning && process.env.CODEPULSE_VERBOSE_SAST === '1') {
    warnings.push(oxlintRes.warning);
  }

  if (!enableExternalTools || files.length === 0) {
    await runOptionalExternalSarifScanners(repoPath, diagnostics, toolsExecuted, warnings);
    return { diagnostics, toolsExecuted, warnings, ...(oxlintSummary ? { oxlintSummary } : {}) };
  }

  // 2. Optional Semgrep (SARIF in bounded 80-file waves so zero files are silently skipped)
  if (await commandExists(semgrepBin)) {
    try {
      let ranSemgrep = false;
      for (let i = 0; i < files.length; i += 80) {
        const wave = files.slice(i, i + 80);
        const res = await runCommand(
          semgrepBin,
          ['scan', '--sarif', '--quiet', '--config', 'auto', ...wave],
          { cwd: repoPath, timeoutMs: 90_000 }
        );
        if (res.stdout.trim().startsWith('{')) {
          diagnostics.push(...parseSarif(res.stdout));
          ranSemgrep = true;
        }
      }
      if (ranSemgrep) toolsExecuted.push('semgrep');
    } catch (err) {
      warnings.push(`semgrep skipped: ${(err as Error).message}`);
    }
  }

  // 3. Optional Gitleaks (SARIF)
  if (await commandExists(gitleaksBin)) {
    try {
      const res = await runCommand(
        gitleaksBin,
        ['detect', '--no-git', '--report-format', 'sarif', '--report-path', '-'],
        { cwd: repoPath, timeoutMs: 45_000 }
      );
      if (res.stdout.trim().startsWith('{')) {
        diagnostics.push(...parseSarif(res.stdout));
        toolsExecuted.push('gitleaks');
      }
    } catch (err) {
      warnings.push(`gitleaks skipped: ${(err as Error).message}`);
    }
  }

  // 4. Optional TypeScript typecheck (`tsc --noEmit`) if tsconfig.json exists
  try {
    await fs.access(path.join(repoPath, 'tsconfig.json'));
    const hasTsc = await commandExists('tsc');
    if (hasTsc) {
      const res = await runCommand('tsc', ['--noEmit', '--pretty', 'false'], {
        cwd: repoPath,
        timeoutMs: 60_000
      });
      if (res.exitCode !== 0 && res.stdout.trim()) {
        diagnostics.push(...parseErrorFormat(res.stdout, 'tsc'));
      }
      toolsExecuted.push('tsc');
    }
  } catch {
    // No tsconfig.json
  }

  // 5. Optional external SARIF scanners (strictly user-installed locally, CVE-2026-33634 guarded)
  await runOptionalExternalSarifScanners(repoPath, diagnostics, toolsExecuted, warnings);

  return { diagnostics, toolsExecuted, warnings, ...(oxlintSummary ? { oxlintSummary } : {}) };
}
