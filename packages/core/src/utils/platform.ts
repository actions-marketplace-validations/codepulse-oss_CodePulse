import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import readline from 'node:readline';
import path from 'node:path';
import pathe from 'pathe';
import crypto from 'node:crypto';
import stripAnsi from 'strip-ansi';

/**
 * Trim trailing forward slashes linearly without regex backtracking (CWE-1333 safe).
 */
export function trimTrailingSlashes(input: string): string {
  let end = input.length;
  while (end > 0 && input.charCodeAt(end - 1) === 47) {
    end--;
  }
  return end === input.length ? input : input.slice(0, end);
}

/**
 * Strip `<script>`, `<style>`, `<noscript>` blocks and HTML tags linearly without regex backtracking.
 */
export function stripHtmlTagsLinear(html: string): string {
  let s = html;
  for (const tag of ['script', 'style', 'noscript']) {
    const openToken = `<${tag}`;
    const closeToken = `</${tag}`;
    let out = '';
    let pos = 0;
    const lower = s.toLowerCase();
    while (pos < s.length) {
      const start = lower.indexOf(openToken, pos);
      if (start < 0) {
        out += s.slice(pos);
        break;
      }
      const nextCh = lower.charCodeAt(start + openToken.length);
      const isTagBoundary = nextCh === 62 || nextCh === 32 || nextCh === 9 || nextCh === 10 || nextCh === 13 || nextCh === 47;
      if (!isTagBoundary) {
        out += s.slice(pos, start + openToken.length);
        pos = start + openToken.length;
        continue;
      }
      out += s.slice(pos, start) + ' ';
      const closeStart = lower.indexOf(closeToken, start + openToken.length);
      if (closeStart < 0) break;
      const closeEnd = s.indexOf('>', closeStart + closeToken.length);
      pos = closeEnd < 0 ? s.length : closeEnd + 1;
    }
    s = out;
  }
  let text = '';
  let inTag = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (ch === 60) {
      inTag = true;
      text += ' ';
    } else if (ch === 62) {
      inTag = false;
    } else if (!inTag) {
      text += s[i];
    }
  }
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * Check whether an HTML href/src uses an unsafe scriptable or data URI scheme.
 */
export function isUnsafeHrefScheme(rawHref: string): boolean {
  const clean = rawHref.trim().toLowerCase();
  return clean.startsWith('javascript:') || clean.startsWith('data:') || clean.startsWith('vbscript:');
}

/**
 * Convert any Windows or POSIX path to forward-slash POSIX notation for
 * consistent storage in SQLite, Git comparisons, and JSON findings.
 */
export function toPosixPath(inputPath: string): string {
  return pathe.normalize(inputPath.replace(/\\/g, '/')).replace(/\/+/g, '/');
}

/**
 * Convert a stored POSIX path to the host OS native path format.
 */
export function toNativePath(inputPath: string): string {
  return path.normalize(inputPath.replace(/[\\/]/g, path.sep));
}

/**
 * Resolve a target path and verify it stays strictly inside `rootDir`.
 * Throws an Error on path traversal (`..`, null bytes, drive escape, or symlink escape).
 */
function normalizeWinDriveLetter(p: string): string {
  return process.platform === 'win32' && /^[a-z]:/.test(p) ? p[0]!.toUpperCase() + p.slice(1) : p;
}

export function safeResolveInside(rootDir: string, targetPath: string): string {
  if (!targetPath || targetPath.includes('\0')) {
    throw new Error('Invalid path: empty or contains null byte');
  }
  const normalizeWinDrive = normalizeWinDriveLetter;

  const resolvedRoot = normalizeWinDrive(path.resolve(rootDir));
  const normalizedInput = normalizeWinDrive(path.isAbsolute(targetPath) ? path.resolve(targetPath) : targetPath);
  const resolvedTarget = normalizeWinDrive(path.resolve(resolvedRoot, normalizedInput));

  const rootWithSep = resolvedRoot.endsWith(path.sep) ? resolvedRoot : resolvedRoot + path.sep;
  const cmpTarget = process.platform === 'win32' ? resolvedTarget.toLowerCase() : resolvedTarget;
  const cmpRoot = process.platform === 'win32' ? resolvedRoot.toLowerCase() : resolvedRoot;
  const cmpRootWithSep = process.platform === 'win32' ? rootWithSep.toLowerCase() : rootWithSep;
  if (cmpTarget !== cmpRoot && !cmpTarget.startsWith(cmpRootWithSep)) {
    throw new Error(`Path traversal blocked: "${targetPath}" escapes "${resolvedRoot}"`);
  }

  return resolvedTarget;
}

function normalizeComparableFsPath(inputPath: string): string {
  const resolved = path.resolve(inputPath);
  const parsed = path.parse(resolved);
  let trimmed = resolved;
  while (trimmed.length > parsed.root.length && (trimmed.endsWith('\\') || trimmed.endsWith('/'))) {
    trimmed = trimmed.slice(0, -1);
  }
  return process.platform === 'win32' ? trimmed.toLowerCase() : trimmed;
}

/**
 * Compare two filesystem paths for equality, handling separators, trailing slashes,
 * and Windows case-insensitivity consistently.
 */
export function isSameFsPath(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  return normalizeComparableFsPath(a) === normalizeComparableFsPath(b);
}

/**
 * Return true if `child` resolves strictly inside `root` (or equals `root`),
 * respecting Windows case-insensitivity and path boundaries.
 */
export function isInsideFsDir(root: string | null | undefined, child: string | null | undefined): boolean {
  if (!root || !child) return false;
  const normRoot = normalizeComparableFsPath(root);
  const normChild = normalizeComparableFsPath(child);
  if (normRoot === normChild) return true;
  const rootWithSep = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normChild.startsWith(rootWithSep);
}

/**
 * Canonicalize and verify a path stays contained inside `baseDir`.
 */
export function resolveContainedPath(baseDir: string, targetPath: string): string {
  return safeResolveInside(baseDir, targetPath);
}

/**
 * Canonicalize symlinks via realpath and verify containment inside `baseDir`.
 */
export async function resolveContainedRealPath(baseDir: string, targetPath: string): Promise<string> {
  const realBase = await fs.realpath(path.resolve(baseDir)).catch(() => path.resolve(baseDir));
  const candidate = safeResolveInside(realBase, targetPath);
  const realCandidate = await fs.realpath(candidate).catch(() => candidate);
  return safeResolveInside(realBase, realCandidate);
}

/**
 * Atomically write text or JSON to disk with Windows-safe retry on EPERM/EBUSY.
 */
export async function writeFileAtomic(
  filePath: string,
  content: string | Uint8Array,
  allowedRoot: string
): Promise<void> {
  if (!filePath || filePath.includes('\0') || !allowedRoot || allowedRoot.includes('\0')) {
    throw new Error('Invalid target file path');
  }
  const safeRoot = path.resolve(allowedRoot);
  const rootPrefix = safeRoot.endsWith(path.sep) ? safeRoot : safeRoot + path.sep;
  const candidate = path.resolve(filePath);
  const relTarget = path.isAbsolute(filePath) ? path.relative(safeRoot, candidate) : filePath;
  const absTarget = path.resolve(safeRoot, relTarget);
  if (!absTarget.startsWith(rootPrefix)) {
    throw new Error(`Path traversal blocked: "${filePath}" escapes "${safeRoot}"`);
  }
  const relDir = path.relative(safeRoot, path.dirname(absTarget));
  const absDir = path.resolve(safeRoot, relDir);
  if (absDir === safeRoot) {
    await fs.mkdir(safeRoot, { recursive: true });
  } else {
    if (!absDir.startsWith(rootPrefix)) {
      throw new Error(`Atomic write directory escapes allowed root: ${absDir}`);
    }
    await fs.mkdir(absDir, { recursive: true });
  }
  const tempName = path.basename(`.cp-tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}.tmp`);
  const tempPath = path.resolve(safeRoot, relDir, tempName);
  if (!tempPath.startsWith(rootPrefix)) {
    throw new Error(`Atomic write temp path escapes allowed root: ${tempPath}`);
  }
  if (typeof content === 'string') {
    await fs.writeFile(tempPath, content, 'utf8');
  } else {
    await fs.writeFile(tempPath, content);
  }

  const maxAttempts = 5;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await fs.rename(tempPath, absTarget);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 30 * attempt));
        continue;
      }
      await fs.rm(tempPath, { force: true }).catch(() => undefined);
      throw err;
    }
  }
}

export async function writeJsonAtomic(
  filePath: string,
  data: unknown,
  allowedRoot: string
): Promise<void> {
  await writeFileAtomic(filePath, JSON.stringify(data, null, 2) + '\n', allowedRoot);
}

/**
 * Return canonicalized real path for existing directory or resolved absolute path.
 */
export function resolveSafeDirectory(dirPath: string): string {
  if (!dirPath || dirPath.includes('\0')) {
    throw new Error('Invalid directory path');
  }
  const abs = path.resolve(dirPath);
  try {
    return fsSync.realpathSync(abs);
  } catch {
    return abs;
  }
}

/**
 * Atomically update or append key=value entries in a local `.env` file
 * without overwriting unrelated keys. Never commit `.env` to git.
 */
export async function persistEnvVariables(
  envFilePath: string,
  updates: Record<string, string | undefined>
): Promise<void> {
  const rawAbs = path.resolve(envFilePath);
  const absPath = safeResolveInside(path.dirname(rawAbs), path.basename(rawAbs));
  const existing = await fs.readFile(absPath, 'utf8').catch(() => '');
  const lines = existing ? existing.split(/\r?\n/) : [];
  const formatted: Record<string, string> = {};

  for (const [k, v] of Object.entries(updates)) {
    if (v === undefined) continue;
    const escaped = v.replace(/\\/g, '\\\\').replace(/\r?\n/g, '\\n').replace(/"/g, '\\"');
    formatted[k] = /[\s#"'\r\n\\]/.test(v) ? `"${escaped}"` : escaped;
    process.env[k] = v;
  }

  const seen = new Set<string>();
  const outLines = lines.map((line) => {
    const m = /^([A-Za-z0-9_]+)\s*=/.exec(line);
    if (m && m[1] && m[1] in formatted) {
      seen.add(m[1]);
      return `${m[1]}=${formatted[m[1]]}`;
    }
    return line;
  });

  for (const [k, v] of Object.entries(formatted)) {
    if (!seen.has(k)) {
      outLines.push(`${k}=${v}`);
    }
  }

  await writeFileAtomic(
    absPath,
    outLines.filter((l, idx, arr) => idx < arr.length - 1 || l !== '').join('\n') + '\n',
    path.dirname(absPath)
  );
}

export function sha256(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
};

/**
 * Canonical HTML-entity escaper shared across Markdown/HTML exporters, UI helpers, and SARIF formatters.
 */
export function escapeHtml(input: unknown): string {
  return String(input ?? '').replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

const SECRET_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, label: '[REDACTED_PRIVATE_KEY]' },
  { pattern: /\b(AIza[0-9A-Za-z\-_]{30,})\b/g, label: '[REDACTED_GEMINI_KEY]' },
  { pattern: /\b(sk-ant-[0-9A-Za-z\-_]{16,})\b/g, label: '[REDACTED_ANTHROPIC_KEY]' },
  { pattern: /\b(sk-or-v1-[0-9A-Za-z]{16,})\b/g, label: '[REDACTED_OPENROUTER_KEY]' },
  { pattern: /\b(sk-(?:proj-)?[0-9A-Za-z\-_]{16,})\b/g, label: '[REDACTED_OPENAI_KEY]' },
  { pattern: /\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,})\b/g, label: '[REDACTED_STRIPE_KEY]' },
  { pattern: /\b(gh[pousr]_[0-9A-Za-z_]{16,}|github_pat_[0-9A-Za-z_]{16,})\b/g, label: '[REDACTED_GITHUB_TOKEN]' },
  { pattern: /\b(glpat-[0-9A-Za-z\-_]{16,})\b/g, label: '[REDACTED_GITLAB_TOKEN]' },
  { pattern: /\b(AKIA[0-9A-Z]{16})\b/g, label: '[REDACTED_AWS_KEY]' },
  { pattern: /\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b/g, label: '[REDACTED_SLACK_TOKEN]' },
  { pattern: /((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|amqps):\/\/[^:\s/]+:)([^@\s]+)(@)/gi, label: '$1[REDACTED_PASSWORD]$3' },
  { pattern: /\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, label: '$1[REDACTED_BEARER]' },
  { pattern: /\b(Basic\s+)[A-Za-z0-9+/=]{6,}/gi, label: '$1[REDACTED_BASIC]' },
  { pattern: /([?&](?:token|key|api[_-]?key|secret|access[_-]?token|password|passwd|auth|signature)=)([^&#\s]+)/gi, label: '$1[REDACTED]' },
  { pattern: /\b((?:set-)?cookie\s*:\s*)([^\r\n;]+(?:;[^\r\n]*)?)/gi, label: '$1[REDACTED_COOKIE]' },
  { pattern: /\b((?:password|passwd|pwd|api[_-]?secret|client[_-]?secret|private[_-]?key)\s*[:=]\s*["']?)([^\s"',;\r\n]{4,})(["']?)/gi, label: '$1[REDACTED_SECRET]$3' }
];

export function stripTerminalAnsi(text: string): string {
  return stripAnsi(String(text || ''));
}

/**
 * Scrub API keys, PATs, Basic/Bearer headers, query secrets, cookies, passwords,
 * private keys, DB credentials, and terminal ANSI codes before persisting or rendering logs.
 */
export function redactSecrets(text: string, extraSecrets: string[] = []): string {
  if (!text) return text;
  let result = stripTerminalAnsi(text);
  for (const { pattern, label } of SECRET_PATTERNS) {
    result = result.replace(pattern, label);
  }
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) {
      result = result.split(secret).join('[REDACTED_SECRET]');
    }
  }
  return result;
}

/**
 * Alias preserved for backwards compatibility across all scanners and exporters.
 */
export function maskSecrets(text: string, extraSecrets: string[] = []): string {
  return redactSecrets(text, extraSecrets);
}

/**
 * Canonical directories skipped across all file discovery walkers (`walkFiles`, `main-scanner`, `tree-sitter-indexer`).
 */
export const IGNORED_WALK_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  '.codepulse',
  '.next',
  '_next',
  '.nuxt',
  '.svelte-kit',
  '_astro',
  '.astro',
  '.output',
  '.vercel',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  'target',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.cache',
  '.parcel-cache',
  'vendor',
  '.agents',
  '.gemini'
]);

const IGNORED_BINARY_OR_ASSET_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.bmp', '.tiff',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.wasm', '.exe', '.dll', '.so', '.dylib', '.bin', '.pdb',
  '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar',
  '.pdf', '.sqlite', '.db', '.sqlite3', '.db-wal', '.db-shm',
  '.mp3', '.wav', '.ogg', '.mp4', '.mov', '.webm', '.avi',
  '.map'
]);

const IGNORED_LOCKFILE_BASENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock'
]);

export const MAX_SCAN_TEXT_FILE_BYTES = 5_000_000;
export const MAX_SCAN_MINIFIED_LINE_CHARS = 2_000;

const HASHED_CHUNK_FILE_RE =
  /(?:^|\/)(?:(?:ScrollTrigger|SplitText|ClientRouter|gsap|lenis|three|echarts|swiper)\.[A-Za-z0-9_-]{6,20}\.(?:js|mjs|cjs|css)|chunk-[A-Za-z0-9_-]{6,20}\.(?:js|mjs|cjs|css)|[^/]+\.[A-Za-z0-9_-]{8,16}\.(?:js|mjs|cjs|css))$/i;

function isContentHashedBuildChunk(fileOrRel: string): boolean {
  const posix = fileOrRel.replace(/\\/g, '/');
  if (!HASHED_CHUNK_FILE_RE.test(posix)) return false;
  const base = path.posix.basename(posix);
  // Protect known human-authored multi-dot files (tests, declarations, versioned scripts, config files)
  if (/\.(?:test|spec|stories|config|setup|d|route|controller|service|model|schema|types|utils|helper)\.(?:js|mjs|cjs|css)$/i.test(base)) {
    return false;
  }
  if (/^(?:ScrollTrigger|SplitText|ClientRouter|gsap|lenis)\.[A-Za-z0-9_-]{4,20}\.(?:js|mjs|cjs)$/i.test(base)) {
    return true;
  }
  if (/^chunk-[A-Za-z0-9_-]{6,20}\.(?:js|mjs|cjs|css)$/i.test(base)) {
    return true;
  }
  const m = /\.([A-Za-z0-9_-]{8,16})\.(?:js|mjs|cjs|css)$/.exec(base);
  if (!m?.[1]) return false;
  const seg = m[1];
  // Real bundler hashes are either 8+ hex chars OR mix uppercase/lowercase/digits (e.g., CQpRpYNk, D4x9Kf_2)
  const isHexHash = /^[0-9a-f]{8,16}$/i.test(seg) && /[0-9]/.test(seg) && /[a-f]/i.test(seg);
  const isMixedBundleHash = /[a-z]/.test(seg) && /[A-Z]/.test(seg) && (/[0-9_-]/.test(seg) || seg.length >= 8);
  const isDigitAlphaHash = /[0-9]/.test(seg) && /[A-Za-z]/.test(seg) && seg.length >= 8;
  // Exclude ordinary English words or kebab-case module names like "analytics.middleware.js"
  if (/^[a-z]+$/.test(seg)) return false;
  return isHexHash || isMixedBundleHash || isDigitAlphaHash;
}

const BUNDLED_BANNER_RE =
  /^(?:\/\*!?\s*(?:GSAP|GreenSock|ScrollTrigger|SplitText|Astro|Vite|Rollup|Webpack|For license information|@license|esbuild|Tailwind CSS|tailwindcss)|\s*var\s+__defProp\s*=\s*Object\.defineProperty|\s*\(function\s*\(\s*[a-z]\s*,\s*[a-z]\s*\)\s*\{["']use strict["'])/i;

/**
 * Heuristic detector for minified or compiled third-party JS/CSS bundles so they are
 * never falsely audited as first-party source code.
 */
export function isLikelyMinifiedContent(content: string, fileOrRel?: string): boolean {
  if (!content) return false;
  if (fileOrRel) {
    const lower = fileOrRel.replace(/\\/g, '/').toLowerCase();
    const ext = path.posix.extname(lower);
    if (ext && !['.js', '.mjs', '.cjs', '.css', '.scss', '.ts', '.tsx'].includes(ext)) {
      return false;
    }
    if (/(?:^|\/)(?:_astro|_next|dist|build|\.next|\.nuxt|\.svelte-kit|out|vendor)\//i.test(lower)) {
      return true;
    }
    if (/\.(?:min\.js|min\.css|min\.mjs|bundle\.js|chunk\.js)$/i.test(lower)) {
      return true;
    }
    if (isContentHashedBuildChunk(lower)) {
      return true;
    }
  }

  const len = content.length;
  if (len < 300) return false;
  const head = content.slice(0, 800);
  if (BUNDLED_BANNER_RE.test(head)) return true;
  if (head.includes('__webpack_require__') || head.includes('__vitePreload')) return true;

  if (len < 600) return false;
  const lines = content.split(/\r?\n/);
  const lineCount = Math.max(1, lines.length);
  const avgLineLen = len / lineCount;
  if (avgLineLen > 300) return true;

  let maxLineLen = 0;
  for (let i = 0; i < Math.min(lines.length, 40); i++) {
    const lLen = lines[i]!.length;
    if (lLen > maxLineLen) maxLineLen = lLen;
  }
  if (maxLineLen >= 1200 && lines.length <= 12) return true;

  if (len >= 1000) {
    const newlineRatio = (lineCount - 1) / len;
    if (newlineRatio < 0.004) return true;
  }

  return false;
}

/**
 * Check whether a file path is a minified asset, sourcemap, lockfile, or non-text binary
 * that should be skipped to prevent event-loop stalls and V8 heap bloat.
 */
export function isIgnoredAssetFile(fileOrRel: string): boolean {
  const lower = fileOrRel.replace(/\\/g, '/').toLowerCase();
  const base = path.posix.basename(lower);
  if (IGNORED_LOCKFILE_BASENAMES.has(base)) return true;
  if (/\.(?:min\.js|min\.css|min\.mjs|bundle\.js|chunk\.js|sql\.bak)$/i.test(base)) return true;
  if (isContentHashedBuildChunk(fileOrRel)) return true;
  const ext = path.posix.extname(base);
  if (ext && IGNORED_BINARY_OR_ASSET_EXTS.has(ext)) return true;
  return false;
}

/**
 * Cooperatively yield one tick back to the Node.js event loop so HTTP, WebSockets, and Cancel stay sub-50ms responsive.
 */
export function yieldEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

/**
 * Extract `<script>` blocks from `.vue`, `.svelte`, and `.astro` (including Astro `---...---` frontmatter)
 * while preserving exact 1-based line numbers by blanking out non-script lines.
 */
export function extractSfcScriptPreservingLines(
  fileRel: string,
  content: string
): { virtualExt: '.ts' | '.tsx'; projectedContent: string; hasScript: boolean } | null {
  const lower = fileRel.toLowerCase();
  if (!lower.endsWith('.vue') && !lower.endsWith('.svelte') && !lower.endsWith('.astro')) {
    return null;
  }
  const lines = content.split(/\r?\n/);
  const out = new Array<string>(lines.length).fill('');
  let hasScript = false;
  let inScript = false;
  let isTsx = lower.endsWith('.astro');

  // Astro `---` frontmatter fence at start of file
  let i = 0;
  if (lower.endsWith('.astro') && lines[0]?.trim() === '---') {
    i = 1;
    while (i < lines.length && lines[i]?.trim() !== '---') {
      out[i] = lines[i]!;
      if (lines[i]!.trim()) hasScript = true;
      i++;
    }
    i++; // skip closing ---
  }

  for (; i < lines.length; i++) {
    const line = lines[i]!;
    if (!inScript) {
      const openMatch = /<script\b([^>]*)>/i.exec(line);
      if (openMatch) {
        const attrs = openMatch[1] || '';
        if (/\btsx\b|\bjsx\b/i.test(attrs)) isTsx = true;
        const afterOpen = line.slice(openMatch.index + openMatch[0].length);
        const closeMatch = /<\/script\s*>/i.exec(afterOpen);
        if (closeMatch) {
          const inlineCode = afterOpen.slice(0, closeMatch.index);
          out[i] = inlineCode;
          if (inlineCode.trim()) hasScript = true;
        } else {
          inScript = true;
          out[i] = afterOpen;
          if (afterOpen.trim()) hasScript = true;
        }
      }
    } else {
      const closeMatch = /<\/script\s*>/i.exec(line);
      if (closeMatch) {
        const beforeClose = line.slice(0, closeMatch.index);
        out[i] = beforeClose;
        if (beforeClose.trim()) hasScript = true;
        inScript = false;
      } else {
        out[i] = line;
        if (line.trim()) hasScript = true;
      }
    }
  }

  return {
    virtualExt: isTsx ? '.tsx' : '.ts',
    projectedContent: out.join('\n'),
    hasScript
  };
}

/**
 * Safely stream-read lines from any UTF-8 text file of arbitrary size (returns null for binary NUL files).
 */
export async function readTextLinesStreaming(
  absPath: string,
  sizeBytes?: number,
  options?: { maxBytes?: number; maxSingleLineChars?: number }
): Promise<string[] | null> {
  if (options?.maxBytes && sizeBytes !== undefined && sizeBytes > options.maxBytes) {
    return null;
  }

  const fh = await fs.open(absPath, 'r');
  try {
    const probe = Buffer.allocUnsafe(Math.min(4096, Math.max(1, sizeBytes ?? 4096)));
    const { bytesRead } = await fh.read(probe, 0, probe.length, 0);
    if (bytesRead > 0 && probe.subarray(0, bytesRead).includes(0)) {
      return null;
    }
    if (options?.maxSingleLineChars && bytesRead >= options.maxSingleLineChars) {
      const probeText = probe.subarray(0, bytesRead).toString('utf8');
      const nlIdx = probeText.indexOf('\n');
      if (nlIdx === -1 || nlIdx > options.maxSingleLineChars) {
        return null;
      }
    }
  } finally {
    await fh.close();
  }

  if (sizeBytes !== undefined && sizeBytes <= 2_000_000) {
    const raw = await fs.readFile(absPath, 'utf8');
    if (raw.includes('\0')) return null;
    const split = raw.split(/\r?\n/);
    if (
      options?.maxSingleLineChars &&
      split.length > 0 &&
      split[0]!.length > options.maxSingleLineChars &&
      split.length <= 5
    ) {
      return null;
    }
    return split;
  }

  const lines: string[] = [];
  const stream = fsSync.createReadStream(absPath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  try {
    let idx = 0;
    for await (const line of rl) {
      if (line.includes('\0')) {
        rl.close();
        stream.destroy();
        return null;
      }
      if (options?.maxSingleLineChars && idx === 0 && line.length > options.maxSingleLineChars) {
        rl.close();
        stream.destroy();
        return null;
      }
      lines.push(line);
      idx++;
      if (idx % 1000 === 0) {
        await yieldEventLoop();
      }
    }
  } finally {
    rl.close();
  }
  return lines;
}

/**
 * Determine whether strict Air-Gap / zero-egress offline mode is enforced via
 * `CODEPULSE_OFFLINE=1`, `CODEPULSE_AIR_GAP=1|true`, or explicit setting.
 */
export function isStrictOfflineMode(airGapSetting?: boolean): boolean {
  if (airGapSetting === true) return true;
  const offline = String(process.env.CODEPULSE_OFFLINE ?? '').trim().toLowerCase();
  const airGap = String(process.env.CODEPULSE_AIR_GAP ?? '').trim().toLowerCase();
  return offline === '1' || offline === 'true' || airGap === '1' || airGap === 'true';
}
