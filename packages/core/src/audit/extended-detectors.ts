import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { FindingCategory, FindingSeverity, NormalizedDiagnostic } from '../types/review.js';
import { isLikelyMinifiedContent, maskSecrets, readTextLinesStreaming, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

const require = createRequire(import.meta.url);

interface RedosVerdict {
  vulnerable: boolean;
  complexity?: string;
  witness?: string;
}

const redosCache = new Map<string, RedosVerdict>();

/**
 * Verify a regular expression mathematically using `recheck` strictly in pure-JS backend
 * (zero worker threads / zero Java binary spawned, safe inside tinypool workers).
 */
export async function verifyRegexRedos(source: string, flags = '', timeoutMs = 1500): Promise<RedosVerdict> {
  const key = `${flags}::${source}`;
  if (redosCache.has(key)) return redosCache.get(key)!;
  if (!/[+*]|{\d+,/.test(source) || source.length > 400) {
    const safe = { vulnerable: false };
    redosCache.set(key, safe);
    return safe;
  }

  // Never allow recheck to spawn nested worker threads inside tinypool or load Java
  process.env.RECHECK_BACKEND = 'pure';
  try {
    const recheckMod = require('recheck') as typeof import('recheck');
    const res = await recheckMod.check(source, flags, {
      timeout: timeoutMs,
      checker: 'auto',
      accelerationMode: 'auto'
    });
    if (res.status === 'vulnerable') {
      const out: RedosVerdict = {
        vulnerable: true,
        complexity: res.complexity?.summary || res.complexity?.type || 'super-linear backtracking',
        witness: res.attack?.pattern || ''
      };
      if (redosCache.size > 500) redosCache.clear();
      redosCache.set(key, out);
      return out;
    }
  } catch {
    // Fall back safely on malformed regex syntax
  }
  const safe = { vulnerable: false };
  if (redosCache.size > 500) redosCache.clear();
  redosCache.set(key, safe);
  return safe;
}

function hasNestedQuantifierRisk(src: string): boolean {
  if (src.length < 4 || src.length > 260) return false;
  if (!src.includes('+') && !src.includes('*') && !src.includes('{')) return false;
  let depth = 0;
  const groupHasQuant = new Map<number, boolean>();
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '(') {
      depth++;
      groupHasQuant.set(depth, false);
    } else if (ch === ')' && depth > 0) {
      const innerQuant = Boolean(groupHasQuant.get(depth));
      depth--;
      const next = src[i + 1];
      if (innerQuant && (next === '+' || next === '*' || next === '?' || next === '{')) {
        return true;
      }
      if (innerQuant && depth > 0) groupHasQuant.set(depth, true);
    } else if ((ch === '+' || ch === '*') && depth > 0) {
      groupHasQuant.set(depth, true);
    } else if (ch === '.' && (src[i + 1] === '*' || src[i + 1] === '+')) {
      return true;
    }
  }
  return false;
}

function extractNewRegExpLiterals(content: string): Array<{ display: string; source: string; flags: string; index: number }> {
  const results: Array<{ display: string; source: string; flags: string; index: number }> = [];
  let cursor = 0;
  while (cursor < content.length) {
    const idx = content.indexOf('new RegExp', cursor);
    if (idx === -1) break;
    cursor = idx + 10;
    const prev = idx > 0 ? content[idx - 1]! : ' ';
    if (/[A-Za-z0-9_$]/.test(prev)) continue;
    let p = cursor;
    while (p < content.length && (content[p] === ' ' || content[p] === '\t' || content[p] === '\r' || content[p] === '\n')) p++;
    if (content[p] !== '(') continue;
    p++;
    while (p < content.length && (content[p] === ' ' || content[p] === '\t' || content[p] === '\r' || content[p] === '\n')) p++;
    const quote = content[p];
    if (quote !== "'" && quote !== '"') continue;
    p++;
    const strStart = p;
    let closed = false;
    while (p < content.length && p - strStart <= 240) {
      const ch = content[p]!;
      if (ch === '\\') {
        p += 2;
        continue;
      }
      if (ch === '\n' || ch === '\r') break;
      if (ch === quote) {
        closed = true;
        break;
      }
      p++;
    }
    if (!closed || p <= strStart) continue;
    const source = content.slice(strStart, p);
    p++;
    let flags = '';
    while (p < content.length && (content[p] === ' ' || content[p] === '\t')) p++;
    if (content[p] === ',') {
      p++;
      while (p < content.length && (content[p] === ' ' || content[p] === '\t')) p++;
      const fq = content[p];
      if (fq === "'" || fq === '"') {
        p++;
        const fStart = p;
        while (p < content.length && p - fStart <= 8 && /[gimsuy]/.test(content[p]!)) p++;
        if (content[p] === fq) {
          flags = content.slice(fStart, p);
        }
      }
    }
    results.push({ display: content.slice(idx, Math.min(content.length, p + 1)), source, flags, index: idx });
  }
  return results;
}

export async function scanContentForRedosDiagnostics(
  relFile: string,
  content: string
): Promise<NormalizedDiagnostic[]> {
  if (/extended-detectors\.ts$/.test(relFile) || TEST_PATH_RE.test(relFile)) return [];
  const regexLitRe = /(?:^|[\s=(:,!])(\/(?![/*])((?:[^/\n\\]|\\.)+)\/([gimsuy]*))/gm;
  const candidateRegexes: Array<{ display: string; source: string; flags: string; index: number }> = [];
  for (const m of content.matchAll(regexLitRe)) {
    const display = m[1] ?? '';
    const src = m[2] ?? '';
    const flags = m[3] ?? '';
    if (/https?:\/\/|^\/*\*$/.test(display)) continue;
    if (hasNestedQuantifierRisk(src)) {
      candidateRegexes.push({ display, source: src, flags, index: m.index ?? 0 });
    }
  }
  for (const item of extractNewRegExpLiterals(content)) {
    if (hasNestedQuantifierRisk(item.source)) {
      candidateRegexes.push(item);
    }
  }
  const out: NormalizedDiagnostic[] = [];
  for (const cand of candidateRegexes.slice(0, 6)) {
    const verdict = await verifyRegexRedos(cand.source, cand.flags, 450);
    if (verdict.vulnerable) {
      const comp = String(verdict.complexity || '');
      const isExponential = /exponential/i.test(comp);
      const is2ndPoly = /2nd\s*degree\s*polynomial/i.test(comp);
      const isSimpleLineOrPathMatcher =
        /^\^[^$]*\\s\+[^$]*\$$/.test(cand.source) ||
        /\.(?:tsx|jsx|ts|js|ya\?ml|md|exe)\$/i.test(cand.source) ||
        /\/\/\.\*\$$/.test(cand.source);
      // Skip low-signal 2nd-degree polynomial reports on short line-anchored or file-path matchers
      if (is2ndPoly && isSimpleLineOrPathMatcher) continue;
      const severity: FindingSeverity = isExponential ? 'high' : is2ndPoly ? 'low' : 'medium';
      const witnessText = verdict.witness ? ` Attack witness: ${verdict.witness.slice(0, 90)}.` : '';
      out.push(
        makeDiag(
          'CP-SEC-REDOS-001',
          severity,
          'security',
          relFile,
          lineNumberAt(content, cand.index),
          `Mathematically confirmed ReDoS (${verdict.complexity || 'catastrophic backtracking'}).${witnessText}`,
          'Rewrite as a non-ambiguous linear regex or limit input length cleanly before matching.',
          `${cand.display}${verdict.witness ? `  /* witness: ${verdict.witness.slice(0, 60)} */` : ''}`
        )
      );
      break;
    }
  }
  return out;
}

export interface ExtendedDetectorOptions {
  repoPath: string;
  files: string[];
  unlimited?: boolean;
  signal?: AbortSignal;
}

const TEST_PATH_RE = /(?:^|\/)(?:__tests__|tests?|spec|benchmarks)\/|(?:\.test\.|\.spec\.|_test\.)/i;
const CLI_OR_SCRIPT_RE = /(?:^|\/)(?:cli|scripts|bin)\//i;

function makeDiag(
  ruleId: string,
  severity: FindingSeverity,
  category: FindingCategory,
  file: string,
  lineStart: number,
  message: string,
  suggestion: string,
  snippet?: string
): NormalizedDiagnostic {
  return {
    ruleId,
    tool: 'codepulse-extended',
    severity,
    category,
    file: toPosixPath(file),
    lineStart: Math.max(1, lineStart),
    lineEnd: Math.max(1, lineStart),
    message,
    suggestion,
    ...(snippet ? { snippet: maskSecrets(snippet.trim().slice(0, 180)) } : {})
  };
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

async function resolveRelativeImportExists(fromAbsFile: string, spec: string): Promise<boolean> {
  const cleanSpec = spec.split('?')[0]?.split('#')[0] ?? spec;
  const dir = path.dirname(fromAbsFile);
  const direct = path.resolve(dir, cleanSpec);
  const candidates = [direct];

  // Handle TypeScript ESM `.js` -> `.ts`/`.tsx`/`.mts` and `.jsx` -> `.tsx` imports cleanly
  if (cleanSpec.endsWith('.js')) {
    const stem = cleanSpec.slice(0, -3);
    candidates.push(
      path.resolve(dir, `${stem}.ts`),
      path.resolve(dir, `${stem}.tsx`),
      path.resolve(dir, `${stem}.mts`)
    );
  } else if (cleanSpec.endsWith('.jsx')) {
    const stem = cleanSpec.slice(0, -4);
    candidates.push(path.resolve(dir, `${stem}.tsx`), path.resolve(dir, `${stem}.ts`));
  } else if (cleanSpec.endsWith('.mjs')) {
    const stem = cleanSpec.slice(0, -4);
    candidates.push(path.resolve(dir, `${stem}.mts`), path.resolve(dir, `${stem}.ts`));
  } else if (!path.extname(cleanSpec)) {
    for (const ext of ['.ts', '.tsx', '.d.ts', '.js', '.jsx', '.mjs', '.cjs', '.json', '.css', '.scss']) {
      candidates.push(`${direct}${ext}`, path.join(direct, `index${ext}`));
    }
  }

  for (const cand of candidates) {
    try {
      await fs.access(cand);
      return true;
    } catch {
      // keep trying
    }
  }
  return false;
}

async function loadEnvExampleKeys(repoPath: string): Promise<Set<string> | null> {
  for (const name of ['.env.example', '.env.sample', '.env.template']) {
    try {
      const raw = await fs.readFile(path.join(repoPath, name), 'utf8');
      const keys = new Set<string>();
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq > 0) keys.add(trimmed.slice(0, eq).trim());
      }
      return keys;
    } catch {
      // try next template
    }
  }
  return null;
}

const STANDARD_RUNTIME_ENV_KEYS = new Set([
  'NODE_ENV', 'PORT', 'HOST', 'HOME', 'PATH', 'CI', 'PWD', 'TMPDIR', 'TEMP', 'TMP',
  'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'DEBUG', 'GITHUB_ACTIONS', 'GITHUB_TOKEN',
  'GITHUB_REPOSITORY', 'GITHUB_SHA', 'GITHUB_REF', 'TZ', 'LANG', 'XDG_CONFIG_HOME',
  'XDG_DATA_HOME', 'NPM_TOKEN', 'GH_TOKEN'
]);

const STANDARD_ENV_PREFIXES = [
  'CODEPULSE_', 'GITHUB_', 'GITLAB_', 'BITBUCKET_', 'CF_', 'WRANGLER_',
  'ELECTRON_', 'POSTHOG_', 'OLLAMA_', 'VITE_', 'NEXT_RUNTIME'
];

/**
 * Run all 7 extended deterministic & semantic CodePulse detectors:
 * 1. `a11y` (accessibility)
 * 2. `dead-code` (broken relative imports, debugger, unreachable statements, noisy console.log)
 * 3. `performance` (N+1 awaits in loops, unbounded SELECT *, missing useEffect cleanup, un-timed fetch)
 * 4. `env-config` (client NEXT_PUBLIC_/VITE_ secret leaks, permissive CORS+credentials, undocumented env keys)
 * 5. `reliability` (empty catch blocks, fail-open guards, non-timing-safe secret equality)
 * 6. `i18n` (hardcoded directional CSS in RTL styles, missing locale keys across dictionaries)
 * 7. `iac-docker` (Docker root USER, `:latest` tags, curl|bash, workflow `write-all` / unsafe interpolation)
 */
export async function runExtendedDetectors(options: ExtendedDetectorOptions): Promise<NormalizedDiagnostic[]> {
  const { repoPath, files, signal } = options;
  const diagnostics: NormalizedDiagnostic[] = [];
  const safeRoot = resolveSafeDirectory(repoPath);
  const envExampleKeys = await loadEnvExampleKeys(safeRoot);
  const undocumentedSeen = new Set<string>();

  for (let idx = 0; idx < files.length; idx++) {
    if (signal?.aborted) {
      throw new DOMException('Extended detectors aborted', 'AbortError');
    }
    if (idx > 0 && idx % 10 === 0) {
      await new Promise<void>((r) => setImmediate(r));
    }

    const relFile = toPosixPath(files[idx]!);
    let absFile: string;
    try {
      absFile = safeResolveInside(safeRoot, relFile);
    } catch {
      continue;
    }
    const baseName = path.basename(relFile);
    const ext = path.extname(relFile).toLowerCase();
    const isTest = TEST_PATH_RE.test(relFile);
    const isCode = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.vue', '.svelte'].includes(ext);
    const isUiMarkup = ['.tsx', '.jsx', '.html', '.htm', '.vue', '.svelte'].includes(ext);

    let content: string;
    let lines: string[];
    try {
      const stat = await fs.stat(absFile);
      if (!stat.isFile()) continue;
      if (!options.unlimited && stat.size > 4_000_000) continue;
      const streamedLines = await readTextLinesStreaming(absFile, stat.size);
      if (!streamedLines) continue;
      lines = streamedLines;
      content = lines.join('\n');
    } catch {
      continue;
    }

    if (isCode && isLikelyMinifiedContent(content, relFile)) {
      continue;
    }

    // Tracked secret / environment / private key files committed in repo tree (CP-SEC-TRACKED-ENV-001)
    if (
      !isTest &&
      /(?:^|\/)(?:\.env(?:\.(?!example$|sample$|template$)[a-z0-9_-]+)?|id_rsa|id_ed25519|[^/]+\.(?:pem|p12|pfx|key))$/i.test(relFile) &&
      !/node_modules|fixtures?|certs\/public/i.test(relFile)
    ) {
      diagnostics.push(
        makeDiag(
          'CP-SEC-TRACKED-ENV-001',
          'critical',
          'env-config',
          relFile,
          1,
          `Tracked sensitive environment or private key artifact \`${relFile}\` found in repository tree.`,
          'Remove secret/key files from Git history/tree, ignore via `.gitignore`, and rotate exposed credentials.'
        )
      );
      continue;
    }

    // package.json lifecycle script supply-chain audit (CP-SUPPLY-HOOK-001)
    if (baseName === 'package.json' && !isTest) {
      try {
        const pkg = JSON.parse(content) as { scripts?: Record<string, string> };
        const scripts = pkg.scripts ?? {};
        for (const hookName of ['preinstall', 'install', 'postinstall', 'prepare', 'preuninstall']) {
          const cmd = scripts[hookName];
          const isHarmlessBanner =
            typeof cmd === 'string' &&
            /^node\s+-e\s+["']console\.log\([^)]*\)["']\s*$/i.test(cmd.trim()) &&
            !/(?:fetch|http|require|import|child_process|eval|exec|fs\.|process\.env)/i.test(cmd);
          if (
            typeof cmd === 'string' &&
            !isHarmlessBanner &&
            /(?:curl\s+|wget\s+|powershell|iwr\b|bash\s+-c|sh\s+-c|node\s+-e|eval\s*\(|atob\(|fromCharCode)/i.test(cmd)
          ) {
            const hookLineIdx = Math.max(0, lines.findIndex((l) => l.includes(`"${hookName}"`)));
            diagnostics.push(
              makeDiag(
                'CP-SUPPLY-HOOK-001',
                'high',
                'security',
                relFile,
                hookLineIdx + 1,
                `Package lifecycle hook \`${hookName}\` executes shell/network download or inline script evaluation.`,
                'Replace remote shell lifecycle hooks with static build steps or pinned, checksummed binaries.',
                cmd
              )
            );
          }
        }
      } catch {
        // Ignore malformed package.json
      }
      continue;
    }

    // --- 7. IaC, Docker & GitHub Actions ---
    if (/^Dockerfile(?:\..+)?$/i.test(baseName)) {
      const fromMatches = content.matchAll(/^FROM\s+([^\s]+)\s*$/gim);
      for (const m of fromMatches) {
        if (/:latest\b/i.test(m[1] ?? '')) {
          diagnostics.push(
            makeDiag(
              'CP-IAC-002',
              'medium',
              'iac-docker',
              relFile,
              lineNumberAt(content, m.index ?? 0),
              `Unpinned Docker base image \`${m[1]}\` uses \`:latest\` tag.`,
              'Pin base image to an explicit version tag or immutable SHA256 digest.'
            )
          );
        }
      }
      if (!/^\s*USER\s+(?!root\b)[A-Za-z0-9._-]+/im.test(content)) {
        diagnostics.push(
          makeDiag(
            'CP-IAC-001',
            'high',
            'iac-docker',
            relFile,
            lines.length,
            'Dockerfile does not switch to a non-root USER (container executes as root).',
            'Create an unprivileged user (e.g. `USER node` or `adduser -S app`) before CMD/ENTRYPOINT.'
          )
        );
      }
      const pipeExec = /(?:curl|wget)[^\n|]+\|\s*(?:sh|bash)\b/i.exec(content);
      if (pipeExec) {
        diagnostics.push(
          makeDiag(
            'CP-IAC-003',
            'critical',
            'iac-docker',
            relFile,
            lineNumberAt(content, pipeExec.index),
            'Remote script piped directly to shell (`curl/wget | sh`) without checksum verification.',
            'Download artifact, verify its SHA-256 digest or GPG signature, then execute.',
            pipeExec[0]
          )
        );
      }
      continue;
    }

    if (relFile.startsWith('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
      const writeAll = /^\s*permissions:\s*write-all\b/im.exec(content);
      if (writeAll) {
        diagnostics.push(
          makeDiag(
            'CP-IAC-004',
            'critical',
            'iac-docker',
            relFile,
            lineNumberAt(content, writeAll.index),
            'GitHub Actions workflow grants overly broad `permissions: write-all`.',
            'Scope workflow token permissions to least privilege (e.g. `contents: read`).',
            writeAll[0]
          )
        );
      }
      const unsafeExpr = /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|comment\.body|pull_request\.title|pull_request\.body|head_commit\.message|pull_request\.head\.ref)\s*\}\}/.exec(content);
      if (unsafeExpr) {
        diagnostics.push(
          makeDiag(
            'CP-IAC-005',
            'critical',
            'iac-docker',
            relFile,
            lineNumberAt(content, unsafeExpr.index),
            'Untrusted GitHub event expression interpolated directly inside workflow script context (script injection risk).',
            'Pass untrusted event fields via environment variables (`env:`) instead of inline `${{ ... }}`.',
            unsafeExpr[0]
          )
        );
      }
      const curlPipe = /(?:curl|wget)[^\n|]+\|\s*(?:sh|bash)\b/i.exec(content);
      if (curlPipe) {
        diagnostics.push(
          makeDiag(
            'CP-IAC-003',
            'critical',
            'iac-docker',
            relFile,
            lineNumberAt(content, curlPipe.index),
            'Workflow pipes remote download directly into shell (`curl/wget | bash`).',
            'Use verified releases, checksums, or pinned official actions instead.',
            curlPipe[0]
          )
        );
      }
      continue;
    }

    // --- 6. i18n & RTL Hygiene (CSS stylesheets & locale keysets) ---
    if (ext === '.css' && /\[dir\s*=\s*["']rtl["']\]/i.test(content)) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? '';
        if (/\b(?:margin-left|margin-right|padding-left|padding-right|border-left|border-right)\s*:/.test(line)) {
          diagnostics.push(
            makeDiag(
              'CP-I18N-001',
              'medium',
              'i18n',
              relFile,
              i + 1,
              'Physical horizontal spacing property used inside RTL-enabled stylesheet.',
              'Prefer logical CSS properties (`margin-inline-start`, `padding-inline-end`, `border-inline-start`) so LTR and RTL mirror cleanly.',
              line
            )
          );
          break; // Report once per stylesheet to prevent noise
        }
      }
    }

    if ((baseName === 'i18n.js' || baseName === 'i18n.ts') && !isTest) {
      const enBlock = /\ben\s*:\s*\{([\s\S]*?)\n\s{4}\}/.exec(content);
      if (enBlock?.[1]) {
        const enKeys = Array.from(enBlock[1].matchAll(/^\s*([a-zA-Z0-9_]+)\s*:/gm)).map((m) => m[1]!);
        for (const locMatch of content.matchAll(/\n\s{4}(es|ar|fr)\s*:\s*\{([\s\S]*?)\n\s{4}\}/g)) {
          const loc = locMatch[1]!;
          const locKeys = new Set(Array.from(locMatch[2]!.matchAll(/^\s*([a-zA-Z0-9_]+)\s*:/gm)).map((m) => m[1]!));
          const missing = enKeys.filter((k) => !locKeys.has(k));
          if (missing.length > 0) {
            diagnostics.push(
              makeDiag(
                'CP-I18N-002',
                'medium',
                'i18n',
                relFile,
                lineNumberAt(content, locMatch.index ?? 0),
                `Locale \`${loc}\` is missing ${missing.length} translation key(s) present in \`en\`: ${missing.slice(0, 5).join(', ')}.`,
                `Add missing keys (${missing.slice(0, 5).join(', ')}) to \`${loc}\` for full UI localization parity.`
              )
            );
          }
        }
      }
    }

    // --- 1. Accessibility (a11y) ---
    if (isUiMarkup && !isTest) {
      if (ext === '.html' || ext === '.htm') {
        const htmlTag = /<html\b([^>]*)>/i.exec(content);
        if (htmlTag && !/\blang\s*=/i.test(htmlTag[1] ?? '')) {
          diagnostics.push(
            makeDiag(
              'CP-A11Y-004',
              'low',
              'accessibility',
              relFile,
              lineNumberAt(content, htmlTag.index),
              'Root `<html>` element is missing a `lang` attribute.',
              'Add `lang="en"` (or active locale) on `<html>` so screen readers select the correct voice profile.'
            )
          );
        }
      }

      for (const imgMatch of content.matchAll(/<img\b([^>]*)>/gi)) {
        const attrs = imgMatch[1] ?? '';
        if (!/\balt\s*=/i.test(attrs) && !/\baria-hidden\s*=\s*["']true["']/i.test(attrs)) {
          diagnostics.push(
            makeDiag(
              'CP-A11Y-001',
              'medium',
              'accessibility',
              relFile,
              lineNumberAt(content, imgMatch.index ?? 0),
              '<img> element is missing an `alt` attribute for screen-reader accessibility.',
              'Provide descriptive `alt="..."` text, or `alt=""` if the image is purely decorative.',
              imgMatch[0]
            )
          );
          break;
        }
      }

      for (const divClick of content.matchAll(/<(div|span)\b([^>]*onClick\s*=[^>]*)>/g)) {
        const attrs = divClick[2] ?? '';
        if (!/\brole\s*=/i.test(attrs) || (!/\bonKeyDown\b/i.test(attrs) && !/\bonKeyUp\b/i.test(attrs))) {
          diagnostics.push(
            makeDiag(
              'CP-A11Y-002',
              'medium',
              'accessibility',
              relFile,
              lineNumberAt(content, divClick.index ?? 0),
              `Clickable <${divClick[1]}> lacks semantic button/role and keyboard handler.`,
              'Use a native `<button>` element, or add `role="button"`, `tabIndex={0}`, and `onKeyDown`.',
              divClick[0]
            )
          );
          break;
        }
      }

      for (const inputMatch of content.matchAll(/<input\b([^>]*)>/gi)) {
        const attrs = inputMatch[1] ?? '';
        if (/type\s*=\s*["'](?:hidden|submit|button|reset|checkbox|radio)["']/i.test(attrs)) continue;
        if (!/\baria-label(?:ledby)?\s*=|\bid\s*=|\btitle\s*=/i.test(attrs)) {
          diagnostics.push(
            makeDiag(
              'CP-A11Y-003',
              'medium',
              'accessibility',
              relFile,
              lineNumberAt(content, inputMatch.index ?? 0),
              'Form <input> lacks an explicit label association (`id` + `<label>`) or `aria-label`.',
              'Add an accessible `<label htmlFor="...">` or `aria-label` attribute.',
              inputMatch[0]
            )
          );
          break;
        }
      }
    }

    if (!isCode || isTest) continue;

    // --- 2. Dead Code & Broken Relative Imports ---
    const relImportRe = /(?:import\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*)['"](\.\.?\/[^'"]+)['"]/g;
    for (const imp of content.matchAll(relImportRe)) {
      const spec = imp[1]!;
      const exists = await resolveRelativeImportExists(absFile, spec);
      if (!exists) {
        diagnostics.push(
          makeDiag(
            'CP-DEAD-001',
            'high',
            'dead-code',
            relFile,
            lineNumberAt(content, imp.index ?? 0),
            `Broken relative import \`${spec}\` — target module not found on disk.`,
            'Fix the relative module path or remove the unused import.',
            imp[0]
          )
        );
      }
    }

    // --- 3. Performance, N+1, Loops, Effect Cleanup, Unbounded Query ---
    for (const mapAwait of content.matchAll(/\.map\s*\(\s*async\b[\s\S]{0,280}?\bawait\s+(?:fetch|axios|\w+\.(?:query|execute|findMany|findOne|get))\s*\(/g)) {
      diagnostics.push(
        makeDiag(
          'CP-PERF-001',
          'high',
          'performance',
          relFile,
          lineNumberAt(content, mapAwait.index ?? 0),
          'Async DB/HTTP call executed per item inside `.map(async ...)` (unbounded N+1 / concurrency spike).',
          'Batch queries via `WHERE id IN (...)` / bulk endpoint, or bound concurrency cleanly.',
          mapAwait[0].split('\n')[0]
        )
      );
      break;
    }

      // React useEffect cleanup check
      if ((ext === '.tsx' || ext === '.jsx') && /useEffect\s*\(/.test(content)) {
      for (const eff of content.matchAll(/useEffect\s*\(\s*\(\)\s*=>\s*\{([\s\S]{0,700}?)\}\s*,/g)) {
        const body = eff[1] ?? '';
        const registers = /\baddEventListener\s*\(|\bsetInterval\s*\(/.test(body);
        const cleansUp = /\bremoveEventListener\b|\bclearInterval\b|\breturn\s*\(\s*\)\s*=>/.test(body);
        if (registers && !cleansUp) {
          diagnostics.push(
            makeDiag(
              'CP-PERF-003',
              'medium',
              'performance',
              relFile,
              lineNumberAt(content, eff.index ?? 0),
              'React `useEffect` registers `addEventListener` / `setInterval` without a cleanup callback (memory leak risk).',
              'Return `() => { window.removeEventListener(...); }` or `() => clearInterval(id)` from `useEffect`.'
            )
          );
          break;
        }
      }
    }

    // --- 4. Environment & Config Security ---
    for (const pubSecret of content.matchAll(/\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|API_KEY|ACCESS_TOKEN))\b/g)) {
      diagnostics.push(
        makeDiag(
          'CP-ENV-001',
          'critical',
          'env-config',
          relFile,
          lineNumberAt(content, pubSecret.index ?? 0),
          `Client-exposed environment variable \`${pubSecret[1]}\` references a private secret/credential.`,
          'Remove public framework prefixes so secrets stay strictly server-side.'
        )
      );
    }

    if (
      !/(?:^|\/)(?:sast\/(?:ast-queries|builtin-rules|rule-packs)|audit\/(?:extended-detectors|llm-security-scanner|universal-domain-scanners))\.ts$/i.test(relFile) &&
      /(?:origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"])[\s\S]{0,160}?(?:credentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:=]\s*['"]?true)/i.test(content)
    ) {
      diagnostics.push(
        makeDiag(
          'CP-ENV-002',
          'high',
          'env-config',
          relFile,
          1,
          'Overly permissive CORS (`origin: *`) paired with `credentials: true`.',
          'Restrict CORS `origin` to an explicit allowlist of trusted origins when `credentials: true`.'
        )
      );
    }

    if (envExampleKeys) {
      for (const envUse of content.matchAll(/\bprocess\.env\.([A-Z][A-Z0-9_]{2,})\b/g)) {
        const key = envUse[1]!;
        if (
          STANDARD_RUNTIME_ENV_KEYS.has(key) ||
          STANDARD_ENV_PREFIXES.some((p) => key.startsWith(p)) ||
          envExampleKeys.has(key) ||
          undocumentedSeen.has(key)
        ) {
          continue;
        }
        undocumentedSeen.add(key);
        diagnostics.push(
          makeDiag(
            'CP-ENV-003',
            'low',
            'env-config',
            relFile,
            lineNumberAt(content, envUse.index ?? 0),
            `Environment variable \`${key}\` is referenced in code but missing from \`.env.example\`.`,
            `Document \`${key}=\` cleanly in \`.env.example\` for reproducible deployments.`
          )
        );
      }
    }

    // --- 5. Reliability & Error Handling ---
    const isCriticalReliabilityPath =
      /(?:^|\/)(?:auth|pay|payment|billing|stripe|wallet|ledger|checkout|refund|db|database|sql|migrations?|security|crypto|webhook|api)\b/i.test(
        relFile
      );
    for (const emptyCatch of content.matchAll(/\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g)) {
      diagnostics.push(
        makeDiag(
          'CP-REL-001',
          isCriticalReliabilityPath ? 'high' : 'medium',
          'reliability',
          relFile,
          lineNumberAt(content, emptyCatch.index ?? 0),
          'Empty `catch {}` block silently swallows errors without handling or logging.',
          'Handle the failure explicitly, rethrow with context, or add intentional error telemetry.',
          emptyCatch[0]
        )
      );
      break;
    }

    // Line-by-line high-signal checks (debugger, unreachable, for-await N+1, SELECT *, fetch timeout, non-constant secret eq)
    let inBlockComment = false;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const trimmed = line.trim();
      if (inBlockComment) {
        if (trimmed.includes('*/')) inBlockComment = false;
        continue;
      }
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('#')) continue;
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlockComment = true;
        continue;
      }

      if (/^\s*debugger\s*;?\s*$/.test(line)) {
        diagnostics.push(
          makeDiag(
            'CP-DEAD-002',
            'medium',
            'dead-code',
            relFile,
            i + 1,
            'Leftover `debugger;` breakpoint statement in source code.',
            'Remove `debugger;` before shipping to production.',
            line
          )
        );
      }

      if (
        relFile.includes('/src/') &&
        !CLI_OR_SCRIPT_RE.test(relFile) &&
        !/(?:logger|telemetry|banner|cli)\./i.test(baseName) &&
        /\bconsole\.log\s*\(/.test(line)
      ) {
        diagnostics.push(
          makeDiag(
            'CP-DEAD-003',
            'low',
            'dead-code',
            relFile,
            i + 1,
            'Production `console.log()` left in source module.',
            'Replace debug `console.log` with structured logging or remove before merge.',
            line
          )
        );
      }

      // Unbounded SELECT * without WHERE or LIMIT
      if (/\bSELECT\s+\*\s+FROM\s+\w+\s*(?:['"`]|ORDER\s+BY|$)/i.test(line) && !/\b(?:WHERE|LIMIT)\b/i.test(line)) {
        diagnostics.push(
          makeDiag(
            'CP-PERF-002',
            'medium',
            'performance',
            relFile,
            i + 1,
            'Unbounded `SELECT * FROM ...` query without `WHERE` or `LIMIT`.',
            'Select only needed columns and add explicit `LIMIT` / pagination.',
            line
          )
        );
      }

      // Fail-open authorization/permission guard
      if (/\b(?:isAuth|isAdmin|canAccess|hasPermission|verify|authorize|allow)\w*\b[^\n]*(?:\|\|\s*true|\?\?\s*true)/i.test(line)) {
        diagnostics.push(
          makeDiag(
            'CP-REL-002',
            'high',
            'reliability',
            relFile,
            i + 1,
            'Fail-open authorization/permission fallback (`|| true` / `?? true`) grants access on missing data.',
            'Fail closed (`?? false`) when permission or verification values are absent.',
            line
          )
        );
      }

      // Non-constant-time secret comparison
      if (
        /\b(?:secret|token|signature|hmac|apiKey|webhookSecret|authToken)\b\s*={2,3}\s*[A-Za-z0-9_.'"`]/i.test(line) &&
        !/===?\s*(?:''|""|``|null|undefined|true|false|'string'|'object')\b/.test(line) &&
        !/typeof\s+/.test(line) &&
        !/timingSafeEqual/.test(line) &&
        !/^\s*(?:const|let|var)\s/.test(line)
      ) {
        diagnostics.push(
          makeDiag(
            'CP-REL-003',
            'high',
            'reliability',
            relFile,
            i + 1,
            'Direct `===` string comparison on security secret/token/signature (timing side-channel risk).',
            'Use constant-time comparison (`crypto.timingSafeEqual`) on equal-length digests.',
            line
          )
        );
      }

      // Outbound fetch without timeout/signal in server/backend code
      if (
        /(?:server|api|worker|poller|webhook|service|backend)/i.test(relFile) &&
        /\bawait\s+fetch\s*\([^)]*\)/.test(line) &&
        !/signal|AbortController|timeout/i.test(lines.slice(Math.max(0, i - 3), i + 5).join(' '))
      ) {
        diagnostics.push(
          makeDiag(
            'CP-PERF-004',
            'medium',
            'performance',
            relFile,
            i + 1,
            'Server-side `fetch()` call without an `AbortSignal` / timeout can hang workers indefinitely.',
            'Pass `signal: AbortSignal.timeout(...)` or an `AbortController` timeout.',
            line
          )
        );
      }

      // Unreachable code directly after simple single-line `return ...;` / `throw ...;` at same indent
      if (/^(\s*)(?:return\b[^;{]*;|throw\b[^;{]*;)\s*$/.test(line) && i + 1 < lines.length) {
        const indentMatch = /^(\s*)/.exec(line);
        const indent = indentMatch?.[1] ?? '';
        const nextLine = lines[i + 1] ?? '';
        const nextTrim = nextLine.trim();
        if (
          nextTrim &&
          !nextTrim.startsWith('}') &&
          !nextTrim.startsWith('//') &&
          !nextTrim.startsWith('/*') &&
          !nextTrim.startsWith('case ') &&
          !nextTrim.startsWith('default:') &&
          nextLine.startsWith(indent) &&
          !/^\s/.test(nextLine.slice(indent.length))
        ) {
          diagnostics.push(
            makeDiag(
              'CP-DEAD-004',
              'medium',
              'dead-code',
              relFile,
              i + 2,
              'Unreachable statement immediately follows `return` or `throw`.',
              'Remove dead code after early exit or restructure conditional flow.',
              nextLine
            )
          );
        }
      }
    }

    // Whole-file checks (run once per file — NEVER inside per-line loop!)
    const redosHits = await scanContentForRedosDiagnostics(relFile, content);
    if (redosHits.length > 0) diagnostics.push(...redosHits);

    // Sequential await query inside `for` / `while` loop (N+1)
    const loopAwaitRe = /\bfor\s*(?:\([^)]+\)|await\s*\([^)]+\))\s*\{[\s\S]{0,280}?\bawait\s+(?:fetch|db\.|prisma\.|supabase\.|\w+\.(?:query|execute|findMany|findUnique|findOne|select))\s*\(/g;
    for (const loopMatch of content.matchAll(loopAwaitRe)) {
      diagnostics.push(
        makeDiag(
          'CP-PERF-001B',
          'high',
          'performance',
          relFile,
          lineNumberAt(content, loopMatch.index ?? 0),
          'Sequential awaited I/O or database query inside loop triggers N+1 latency.',
          'Hoist queries out of loops using batch `IN (...)` lookups or parallel bounded batches.',
          loopMatch[0].split('\n')[0]
        )
      );
      break;
    }

    // Sharp-Edges: Insecure Math.random() for tokens/secrets/IDs
    const randSecRe = /\b(?:token|secret|session|nonce|otp|resetCode|apiKey|password)\w*\s*[:=][^\n;]*\bMath\.random\s*\(/gi;
    for (const randMatch of content.matchAll(randSecRe)) {
      diagnostics.push(
        makeDiag(
          'CP-SHARP-RAND-001',
          'high',
          'security',
          relFile,
          lineNumberAt(content, randMatch.index ?? 0),
          'Predictable `Math.random()` used to construct security token/secret/OTP.',
          'Use `crypto.randomBytes()` or `crypto.randomUUID()` from CSPRNG instead of `Math.random()`.',
          randMatch[0]
        )
      );
      break;
    }

    // Skip IaC / non-code files for script rules below
    if (isTest || /extended-detectors\.ts$|builtin-rules\.ts$|variant-hunter\.ts$/i.test(relFile)) continue;

    // Resource leak: createReadStream / createWriteStream / setInterval opened without close/clearInterval/finally
    if (/\b(?:createReadStream|createWriteStream|new\s+DatabaseSync)\s*\(/.test(content) && !/\.(?:close|destroy|end)\s*\(|using\s+|\bfinally\b/.test(content)) {
      const leakIdx = content.search(/\b(?:createReadStream|createWriteStream|new\s+DatabaseSync)\s*\(/);
      diagnostics.push(
        makeDiag(
          'CP-PERF-LEAK-001',
          'medium',
          'reliability',
          relFile,
          lineNumberAt(content, Math.max(0, leakIdx)),
          'Opened stream or SQLite handle has no visible `.close()` / `.destroy()` / `finally` cleanup.',
          'Close streams and DB handles deterministically in a `try ... finally` block.',
          lines[lineNumberAt(content, Math.max(0, leakIdx)) - 1]
        )
      );
    }

    // Unbounded timer / event listener leak (CP-PERF-LEAK-002)
    if (isCode && /\bsetInterval\s*\(/.test(content) && !/\bclearInterval\s*\(/.test(content)) {
      const idxHit = content.search(/\bsetInterval\s*\(/);
      diagnostics.push(
        makeDiag(
          'CP-PERF-LEAK-002',
          'medium',
          'performance',
          relFile,
          lineNumberAt(content, Math.max(0, idxHit)),
          '`setInterval(...)` timer created without any matching `clearInterval(...)` teardown.',
          'Store the timer handle and clear it cleanly on unmount/shutdown/cleanup to avoid timer & heap leaks.',
          lines[lineNumberAt(content, Math.max(0, idxHit)) - 1]
        )
      );
    }

    // Uncleaned requestAnimationFrame or IntersectionObserver leak (CP-PERF-LEAK-003)
    if (isCode && !isTest) {
      if (/\brequestAnimationFrame\s*\(/.test(content) && !/\bcancelAnimationFrame\s*\(/.test(content) && /\b(?:while|setInterval|class\s+|addEventListener)\b/.test(content)) {
        const rafIdx = content.search(/\brequestAnimationFrame\s*\(/);
        diagnostics.push(
          makeDiag(
            'CP-PERF-LEAK-003',
            'medium',
            'performance',
            relFile,
            lineNumberAt(content, Math.max(0, rafIdx)),
            '`requestAnimationFrame(...)` loop registered without any matching `cancelAnimationFrame(...)` teardown.',
            'Track the animation frame ID and cancel it on page visibility change, route navigation, or unmount.',
            lines[lineNumberAt(content, Math.max(0, rafIdx)) - 1]
          )
        );
      } else if (/\bnew\s+IntersectionObserver\s*\(/.test(content) && !/\.(?:disconnect|unobserve)\s*\(/.test(content)) {
        const ioIdx = content.search(/\bnew\s+IntersectionObserver\s*\(/);
        diagnostics.push(
          makeDiag(
            'CP-PERF-LEAK-003',
            'low',
            'performance',
            relFile,
            lineNumberAt(content, Math.max(0, ioIdx)),
            '`IntersectionObserver` created without `.disconnect()` or `.unobserve()` teardown.',
            'Call `observer.disconnect()` on unmount or page teardown to prevent detached DOM node leaks.',
            lines[lineNumberAt(content, Math.max(0, ioIdx)) - 1]
          )
        );
      }
    }

    // Missing Rate-Limiting on public mutating/auth API routes (CP-SEC-RATELIMIT-001)
    if (
      isCode &&
      !isTest &&
      /(?:^|\/)(?:api|routes?|controllers?)\//i.test(relFile) &&
      /(?:export\s+(?:default\s+)?(?:async\s+)?function\s+handler|export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)|(?:app|router)\.(?:post|put|patch|delete)\s*\()/i.test(content) &&
      !/(?:rateLimit|ratelimit|limiter|throttle|upstash|429|Too Many Requests|slidingWindow|tokenBucket)/i.test(content) &&
      !/(?:health|ping|version|metrics)\.(?:ts|js|mjs)$/i.test(baseName)
    ) {
      const rlIdx = content.search(/(?:export\s+(?:default\s+)?(?:async\s+)?function\s+handler|export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)|(?:app|router)\.(?:post|put|patch|delete)\s*\()/i);
      diagnostics.push(
        makeDiag(
          'CP-SEC-RATELIMIT-001',
          'medium',
          'security',
          relFile,
          lineNumberAt(content, Math.max(0, rlIdx)),
          'Mutating/serverless API endpoint lacks visible rate-limiting or abuse-throttling protection.',
          'Add IP/token-scoped rate limiting (e.g., Upstash Ratelimit, Redis sliding window, or edge firewall rules returning HTTP 429).',
          lines[lineNumberAt(content, Math.max(0, rlIdx)) - 1]
        )
      );
    }

    // WebSocket missing origin / auth guard (CP-SEC-WS-001)
    if (
      isCode &&
      /(?:new\s+WebSocketServer\b|\bwss?\.on\s*\(\s*['"]connection['"]|websocket:\s*true)/i.test(content) &&
      !/(?:verifyClient|origin|allowedOrigins|authenticate|verifyToken|session|req\.headers\.cookie)/i.test(content)
    ) {
      const wsIdx = content.search(/(?:new\s+WebSocketServer\b|\bwss?\.on\s*\(\s*['"]connection['"]|websocket:\s*true)/i);
      diagnostics.push(
        makeDiag(
          'CP-SEC-WS-001',
          'high',
          'security',
          relFile,
          lineNumberAt(content, Math.max(0, wsIdx)),
          'WebSocket endpoint/server appears to accept connections without Origin validation or authentication checks.',
          'Validate the HTTP `Origin` allowlist and authenticate the upgrade request/token before emitting data over WebSockets.',
          lines[lineNumberAt(content, Math.max(0, wsIdx)) - 1]
        )
      );
    }

    // GraphQL missing depth/complexity guard or unconditional introspection (CP-SEC-GQL-001)
    if (
      isCode &&
      !/(?:extended-detectors|api-schema-auditor|universal-domain-scanners)\.ts$/i.test(relFile) &&
      /\b(?:new\s+ApolloServer|createYoga|graphqlHTTP|makeExecutableSchema)\s*\(/.test(content) &&
      (/introspection\s*:\s*true/.test(content) || !/(?:depthLimit|complexityLimit|queryComplexity|validationRules|disableIntrospection)/i.test(content))
    ) {
      const gqlIdx = content.search(/\b(?:new\s+ApolloServer|createYoga|graphqlHTTP|makeExecutableSchema)\s*\(/);
      diagnostics.push(
        makeDiag(
          'CP-SEC-GQL-001',
          'high',
          'security',
          relFile,
          lineNumberAt(content, Math.max(0, gqlIdx)),
          'GraphQL server lacks visible query depth/complexity limits or exposes introspection unconditionally.',
          'Enforce query depth & complexity validation rules and restrict GraphQL introspection in production environments.',
          lines[lineNumberAt(content, Math.max(0, gqlIdx)) - 1]
        )
      );
    }

    // SSRF multi-hop redirect follow on dynamic/request URL (CP-SEC-SSRF-REDIRECT-001)
    if (isCode) {
      const ssrfRedirectMatch =
        /\bfetch\s*\(\s*(?:req\.(?:query|body|params)\.[A-Za-z0-9_.]+|targetUrl|remoteUrl|webhookUrl)[^)]*redirect\s*:\s*['"]follow['"]/is.exec(
          content
        );
      if (ssrfRedirectMatch) {
        diagnostics.push(
          makeDiag(
            'CP-SEC-SSRF-REDIRECT-001',
            'high',
            'security',
            relFile,
            lineNumberAt(content, ssrfRedirectMatch.index),
            'Outbound `fetch()` on external/user-supplied URL allows automatic `redirect: "follow"` (SSRF redirect bypass risk).',
            'Use `redirect: "manual"` or `redirect: "error"` and re-validate every redirect Location host against private IP blocklists.',
            ssrfRedirectMatch[0].split('\n')[0]
          )
        );
      }

      // Open Redirect sink (CP-SEC-OPEN-REDIRECT-001)
      const openRedirMatch =
        /\b(?:res|reply|NextResponse)\.redirect\s*\([^)]*(?:req\.(?:query|body|params)|request\.(?:query|body)|searchParams\.get)\b/i.exec(
          content
        );
      if (
        openRedirMatch &&
        !/(?:allowedHosts|allowlist|isSafeRedirect|startsWith\s*\(\s*['"]\/['"]\s*\)|new\s+URL)/i.test(
          content.slice(Math.max(0, openRedirMatch.index - 220), openRedirMatch.index + 240)
        )
      ) {
        diagnostics.push(
          makeDiag(
            'CP-SEC-OPEN-REDIRECT-001',
            'high',
            'security',
            relFile,
            lineNumberAt(content, openRedirMatch.index),
            'HTTP redirect target comes directly from untrusted request input without hostname or relative-path allowlist validation.',
            'Validate redirect URLs against an explicit host allowlist or restrict to safe single-slash local paths.',
            openRedirMatch[0].split('\n')[0]
          )
        );
      }

      // Prototype Pollution recursive/loop key assignment (CP-SEC-PROTO-001)
      // Only flag dynamic Object.keys/for-in assignments when not guarded and not iterating static literals/null-proto dicts
      const protoMatch =
        /\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z0-9_$]+)\s+(?:in\s+|of\s+Object\.(?:keys|entries)\()[\s\S]{0,220}?\b[A-Za-z0-9_$]+\[\s*\1\s*\]\s*=/m.exec(
          content
        );
      if (
        protoMatch &&
        !/__proto__|constructor|Object\.hasOwn|hasOwnProperty|Object\.create\s*\(\s*null\s*\)|new\s+Map\s*\(/i.test(
          protoMatch[0]
        ) &&
        !/\bin\s+\[/.test(protoMatch[0])
      ) {
        const surrounding = content.slice(Math.max(0, protoMatch.index - 220), protoMatch.index + protoMatch[0].length + 80);
        const likelyUntrustedSource =
          /\b(?:req\.|request\.|body|query|params|input|payload|src|source|options|opts|merge|extend|assign|deep|clone|data)\b/i.test(
            surrounding
          );
        if (likelyUntrustedSource) {
          diagnostics.push(
            makeDiag(
              'CP-SEC-PROTO-001',
              'high',
              'security',
              relFile,
              lineNumberAt(content, protoMatch.index),
              'Dynamic property merge assigns arbitrary keys (`target[key] = ...`) without filtering `__proto__`, `constructor`, or `prototype`.',
              'Skip unsafe keys (`__proto__`, `constructor`, `prototype`) or use `Object.hasOwn` / `Map` for arbitrary key dictionaries.',
              protoMatch[0].split('\n')[0]
            )
          );
        }
      }

      // Synchronous blocking I/O inside HTTP route/controller handler (CP-PERF-SYNC-001)
      const syncRouteMatch =
        /\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\([^)]*(?:async\s*)?\([^)]*\)\s*=>\s*\{[\s\S]{0,600}?\b(?:readFileSync|writeFileSync|execSync|pbkdf2Sync|scryptSync)\s*\(/m.exec(
          content
        );
      if (syncRouteMatch) {
        diagnostics.push(
          makeDiag(
            'CP-PERF-SYNC-001',
            'medium',
            'performance',
            relFile,
            lineNumberAt(content, syncRouteMatch.index),
            'Synchronous blocking I/O or crypto call (`*Sync`) executed inside HTTP request handler blocks the Node.js event loop.',
            'Replace blocking `*Sync` calls in request paths with `fs/promises` async I/O or worker threads.',
            syncRouteMatch[0].split('\n')[0]
          )
        );
      }
    }
  }

  return diagnostics;
}
