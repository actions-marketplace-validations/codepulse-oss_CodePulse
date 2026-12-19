import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import leven from 'leven';
import semver from 'semver';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

const TOP_NPM_PACKAGES = [
  'lodash', 'express', 'react', 'react-dom', 'next', 'typescript', 'axios', 'chalk', 'commander', 'debug',
  'dotenv', 'uuid', 'zod', 'yaml', 'eslint', 'prettier', 'vitest', 'jest', 'tslib', 'rxjs', 'moment', 'dayjs',
  'date-fns', 'lucide-react', 'tailwindcss', 'postcss', 'autoprefixer', 'fastify', 'koa', 'hono', 'prisma',
  'drizzle-orm', 'mongoose', 'pg', 'mysql2', 'redis', 'ioredis', 'bullmq', 'jsonwebtoken', 'bcrypt', 'bcryptjs',
  'crypto-js', 'dompurify', 'marked', 'semver', 'glob', 'minimatch', 'picomatch', 'yargs', 'inquirer', 'ora',
  'cors', 'helmet', 'multer', 'nodemailer', 'ws', 'socket.io', 'graphql', 'apollo-server', 'stripe', 'openai',
  'anthropic', 'langchain', 'esbuild', 'vite', 'webpack', 'rollup', 'playwright', 'puppeteer', 'cheerio',
  'undici', 'node-fetch', 'got', 'supertest', 'ajv', 'yup', 'joi', 'class-validator', 'ramda', 'immutable',
  'zustand', 'redux', 'mobx', 'jquery', 'bootstrap', 'three', 'echarts', 'd3', 'sharp', 'exceljs', 'fflate',
  'oxlint', 'oxc-resolver', 'oxc-parser', 'biome', 'tsup', 'svelte', 'astro', 'nuxt', 'remix', 'elysia',
  'kysely', 'valibot', 'sqlite-vec', 'z3-solver', 'recheck', 'satori', 'graphology', 'sigma', 'culori', 'croner'
];

const TOP_PYPI_PACKAGES = [
  'requests', 'numpy', 'pandas', 'scipy', 'torch', 'tensorflow', 'scikit-learn', 'fastapi', 'flask', 'django',
  'pydantic', 'sqlalchemy', 'alembic', 'celery', 'redis', 'boto3', 'botocore', 'urllib3', 'httpx', 'aiohttp',
  'pytest', 'black', 'ruff', 'mypy', 'pillow', 'cryptography', 'pyjwt', 'paramiko', 'pyyaml', 'jinja2',
  'beautifulsoup4', 'lxml', 'selenium', 'playwright', 'uvicorn', 'gunicorn', 'typer', 'click', 'rich',
  'openai', 'anthropic', 'langchain', 'transformers', 'huggingface-hub', 'psycopg2', 'asyncpg', 'stripe'
];

const TOP_CARGO_PACKAGES = [
  'serde', 'serde_json', 'tokio', 'reqwest', 'clap', 'anyhow', 'thiserror', 'rand', 'regex', 'chrono',
  'tracing', 'log', 'axum', 'actix-web', 'hyper', 'sqlx', 'diesel', 'uuid', 'futures', 'rayon', 'bytes'
];

const TOP_GO_MODULES = [
  'github.com/gin-gonic/gin', 'github.com/gofiber/fiber', 'github.com/labstack/echo', 'github.com/gorilla/mux',
  'github.com/stretchr/testify', 'github.com/spf13/cobra', 'github.com/spf13/viper', 'go.uber.org/zap',
  'github.com/jackc/pgx', 'gorm.io/gorm', 'github.com/golang-jwt/jwt', 'golang.org/x/crypto'
];

// Known safe non-malicious sibling packages to avoid false positives on short names
const SAFE_SHORT_NAME_ALLOWLIST = new Set([
  'ws', 'pg', 'got', 'ora', 'ajv', 'yup', 'joi', 'd3', 'yq', 'jq', 'hx', 'ts', 'js', 'ai', 'fx', 'v8',
  'yaml', 'toml', 'json', 'uuid', 'nano', 'nanoid', 'ms', 'qs', 'mime', 'send', 'vary', 'etag', 'next',
  'koa', 'fast', 'chalks', 'cors', 'helmet', 'react', 'redux', 'lodash-es', 'lodash.debounce', 'lodash.get'
]);

function checkTyposquatCandidate(
  pkgName: string,
  catalog: string[]
): { lookalike: string; distance: number } | null {
  const normalized = pkgName.toLowerCase().trim();
  const baseName = normalized.startsWith('@') ? normalized.split('/').pop() || normalized : normalized;
  if (baseName.length < 4 || SAFE_SHORT_NAME_ALLOWLIST.has(normalized) || SAFE_SHORT_NAME_ALLOWLIST.has(baseName)) {
    return null;
  }
  if (catalog.includes(normalized) || catalog.includes(baseName)) {
    return null;
  }

  // Also strip common attacker prefixes/suffixes (`node-X`, `py-X`, `X-js`)
  for (const target of catalog) {
    if (Math.abs(target.length - normalized.length) > 2) continue;
    const dist = leven(normalized, target);
    if (dist === 1 || (dist === 2 && target.length >= 6)) {
      return { lookalike: target, distance: dist };
    }
  }
  return null;
}

function pushSupplyHit(
  out: ReviewFinding[],
  seen: Set<string>,
  opts: {
    ruleId: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    file: string;
    line: number;
    title: string;
    body: string;
    recommendation: string;
    cwe?: string;
  }
) {
  const key = `${opts.ruleId}:${opts.file}:${opts.line}:${opts.title}`;
  if (seen.has(key)) return;
  seen.add(key);
  out.push({
    id: `sup-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
    severity: opts.severity,
    tier: mapSeverityToTier(opts.severity),
    confidence: 0.91,
    category: 'security',
    title: `[Supply Chain] ${opts.title}`,
    body: opts.body,
    file: opts.file,
    line_start: opts.line,
    line_end: opts.line,
    source: 'sast',
    rule_id: opts.ruleId,
    ...(opts.cwe ? { cwe: opts.cwe } : {}),
    compliance_tags: ['SLSA', 'OWASP-A08'],
    blast_radius: {
      risk_score: opts.severity === 'critical' ? 92 : opts.severity === 'high' ? 80 : 52,
      direct_callers: [],
      affected_tests: [],
      impacted_files: [opts.file]
    },
    recommendation: opts.recommendation,
    status: 'open'
  });
}

/**
 * Audit manifests (`package.json`, `requirements*.txt`, `Cargo.toml`, `go.mod`)
 * for supply-chain typosquatting via Levenshtein similarity (`leven`) and wildcard/insecure
 * version specifiers via `semver` (`A7`, `A41`).
 */
export async function runSupplyChainTyposquatAudit(options: {
  repoPath: string;
  files: string[];
}): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    const base = path.posix.basename(posix).toLowerCase();

    if (base === 'package.json') {
      let raw = '';
      try {
        raw = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8');
      } catch {
        continue;
      }
      let pkg: {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        optionalDependencies?: Record<string, string>;
      };
      try {
        pkg = JSON.parse(raw) as typeof pkg;
      } catch {
        continue;
      }
      const lines = raw.split(/\r?\n/);
      const findLine = (depName: string): number => {
        const idx = lines.findIndex((l) => l.includes(`"${depName}"`));
        return idx >= 0 ? idx + 1 : 1;
      };

      const allDeps = {
        ...(pkg.dependencies ?? {}),
        ...(pkg.devDependencies ?? {}),
        ...(pkg.optionalDependencies ?? {})
      };
      for (const [dep, spec] of Object.entries(allDeps)) {
        const line = findLine(dep);
        const typo = checkTyposquatCandidate(dep, TOP_NPM_PACKAGES);
        if (typo) {
          pushSupplyHit(findings, seen, {
            ruleId: 'CP-SUPPLY-TYPOSQUAT',
            severity: typo.distance === 1 ? 'critical' : 'high',
            cwe: 'CWE-1357',
            file: posix,
            line,
            title: `Potential npm typosquat "${dep}" (edit distance ${typo.distance} from popular "${typo.lookalike}")`,
            body: `Dependency \`${dep}\` closely resembles high-traffic npm package \`${typo.lookalike}\` (Levenshtein distance ${typo.distance}). Verify package publisher and integrity before installation.`,
            recommendation: `If unintended, replace \`${dep}\` with verified \`${typo.lookalike}\` cleanly.`
          });
        }

        const specTrim = String(spec || '').trim();
        if (specTrim === '*' || specTrim.toLowerCase() === 'latest' || /^>=?\s*0\.0\.0/.test(specTrim) || /^https?:\/\/(?!registry\.npmjs\.org)/i.test(specTrim)) {
          pushSupplyHit(findings, seen, {
            ruleId: 'CP-SUPPLY-UNPINNED-SPEC',
            severity: specTrim.startsWith('http://') ? 'high' : 'medium',
            cwe: 'CWE-1104',
            file: posix,
            line,
            title: `Unpinned/wildcard dependency range "${dep}": "${specTrim}"`,
            body: `Specifying \`"${dep}": "${specTrim}"\` without an upper semver bound or integrity lock lets arbitrary future major/malicious releases enter builds.`,
            recommendation: `Pin \`${dep}\` to a bounded semver range (e.g., \`^${semver.coerce(specTrim)?.version ?? '1.0.0'}\`) committed to a lockfile.`
          });
        }
      }
    } else if (/^requirements(?:-[a-z]+)?\.txt$/i.test(base)) {
      let raw = '';
      try {
        raw = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8');
      } catch {
        continue;
      }
      raw.split(/\r?\n/).forEach((lineText, idx) => {
        const clean = lineText.split('#')[0]?.trim() ?? '';
        if (!clean || clean.startsWith('-')) return;
        const m = /^([A-Za-z0-9_.-]+)(?:\s*(==|>=|<=|~=|!=)\s*([^\s;#]+))?/.exec(clean);
        if (!m?.[1]) return;
        const pkgName = m[1];
        const typo = checkTyposquatCandidate(pkgName, TOP_PYPI_PACKAGES);
        if (typo) {
          pushSupplyHit(findings, seen, {
            ruleId: 'CP-SUPPLY-TYPOSQUAT',
            severity: typo.distance === 1 ? 'critical' : 'high',
            cwe: 'CWE-1357',
            file: posix,
            line: idx + 1,
            title: `Potential PyPI typosquat "${pkgName}" (edit distance ${typo.distance} from "${typo.lookalike}")`,
            body: `Requirement \`${pkgName}\` resembles high-profile Python package \`${typo.lookalike}\`.`,
            recommendation: `Verify maintainer or switch to canonical \`${typo.lookalike}\`.`
          });
        }
      });
    } else if (base === 'cargo.toml') {
      let raw = '';
      try {
        raw = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8');
      } catch {
        continue;
      }
      raw.split(/\r?\n/).forEach((lineText, idx) => {
        const m = /^([A-Za-z0-9_-]+)\s*=\s*(?:"|\{[^}]*version\s*=\s*")([^"]+)/.exec(lineText.trim());
        if (!m?.[1]) return;
        const crate = m[1];
        const typo = checkTyposquatCandidate(crate, TOP_CARGO_PACKAGES);
        if (typo) {
          pushSupplyHit(findings, seen, {
            ruleId: 'CP-SUPPLY-TYPOSQUAT',
            severity: 'high',
            cwe: 'CWE-1357',
            file: posix,
            line: idx + 1,
            title: `Potential crates.io typosquat "${crate}" (near "${typo.lookalike}")`,
            body: `Cargo crate \`${crate}\` matches popular crate \`${typo.lookalike}\` within Levenshtein distance ${typo.distance}.`,
            recommendation: `Verify \`${crate}\` provenance or use \`${typo.lookalike}\`.`
          });
        }
      });
    } else if (base === 'go.mod') {
      let raw = '';
      try {
        raw = await fs.readFile(safeResolveInside(safeRoot, posix), 'utf8');
      } catch {
        continue;
      }
      raw.split(/\r?\n/).forEach((lineText, idx) => {
        const m = /^(?:require\s+)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+)\s+v\d+\.\d+\.\d+/.exec(lineText.trim());
        if (!m?.[1]) return;
        const mod = m[1];
        const typo = checkTyposquatCandidate(mod, TOP_GO_MODULES);
        if (typo) {
          pushSupplyHit(findings, seen, {
            ruleId: 'CP-SUPPLY-TYPOSQUAT',
            severity: 'high',
            cwe: 'CWE-1357',
            file: posix,
            line: idx + 1,
            title: `Potential Go module typosquat "${mod}" (near "${typo.lookalike}")`,
            body: `Go dependency \`${mod}\` differs by ${typo.distance} character(s) from popular module \`${typo.lookalike}\`.`,
            recommendation: `Verify module checksums and confirm \`${typo.lookalike}\` spelling.`
          });
        }
      });
    }
  }

  return findings;
}
