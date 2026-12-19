import crypto from 'node:crypto';
import fsSync from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { FindingSeverity, NormalizedDiagnostic, ReviewFinding } from '../types/review.js';
import { mapSeverityToTier } from '../types/review.js';
import { maskSecrets } from '../utils/platform.js';
import { auditResponseHeadersStructured } from './passive-dast-headers.js';
import {
  isBlockedPrivateOrMetadataIp,
  isExplicitLoopbackHostname,
  safeFetchWithSsrfPinning
} from './ssrf-fetch.js';

export interface PassiveDastLibEntry {
  library: string;
  detectedVersion: string;
  minSafeVersion: string;
  advisory: string;
  sourceUrl: string;
}

export interface PassiveDastResult {
  checked: boolean;
  securityHeadersMissing: string[];
  cookieIssues: string[];
  exposedEndpoints: string[];
  vulnerableClientLibs: PassiveDastLibEntry[];
  corsMisconfigured: boolean;
  nucleiRulesMatched?: string[];
  findings: ReviewFinding[];
  diagnostics: NormalizedDiagnostic[];
  skippedReason?: string;
}

interface RetireJsEntry {
  name: string;
  extractors: string[];
  below: [number, number, number];
  severity: FindingSeverity;
  cve: string;
  summary: string;
}

interface NucleiPassiveRule {
  id: string;
  type: 'probe' | 'header' | 'html';
  method?: 'HEAD' | 'GET';
  path?: string;
  bodyMatch?: string;
  expectNonHtml?: boolean;
  header?: string;
  pattern?: string;
  severity: FindingSeverity;
  title: string;
  rec: string;
  cwe: string;
}

let cachedRetireRules: RetireJsEntry[] | null = null;
let cachedNucleiRules: NucleiPassiveRule[] | null = null;

function resolveDataJsonPath(filename: string): string | null {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const resourcesPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  const candidates = [
    path.resolve(__dirname, `../../data/${filename}`),
    path.resolve(__dirname, `../../../data/${filename}`),
    path.resolve(process.cwd(), `packages/core/data/${filename}`),
    ...(resourcesPath ? [path.join(resourcesPath, 'data', filename)] : [])
  ];
  for (const p of candidates) {
    try {
      if (fsSync.existsSync(p)) return p;
    } catch {
      // try next
    }
  }
  return null;
}

function loadRetireJsRules(): RetireJsEntry[] {
  if (cachedRetireRules) return cachedRetireRules;
  const fp = resolveDataJsonPath('retirejs-repo.json');
  if (fp) {
    try {
      const parsed = JSON.parse(fsSync.readFileSync(fp, 'utf8')) as { libraries?: RetireJsEntry[] };
      if (Array.isArray(parsed.libraries) && parsed.libraries.length > 0) {
        cachedRetireRules = parsed.libraries;
        return cachedRetireRules;
      }
    } catch {
      // fallback below
    }
  }
  cachedRetireRules = [
    {
      name: 'jQuery',
      extractors: ['jquery[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'],
      below: [3, 5, 0],
      severity: 'high',
      cve: 'CVE-2020-11022 / CVE-2020-11023',
      summary: 'DOM XSS in jQuery < 3.5.0'
    },
    {
      name: 'Lodash',
      extractors: ['lodash[-./@]v?(\\d+)\\.(\\d+)\\.(\\d+)'],
      below: [4, 17, 21],
      severity: 'high',
      cve: 'CVE-2021-23337',
      summary: 'Command injection / prototype pollution in Lodash < 4.17.21'
    }
  ];
  return cachedRetireRules;
}

function loadNucleiPassiveRules(): NucleiPassiveRule[] {
  if (cachedNucleiRules) return cachedNucleiRules;
  const fp = resolveDataJsonPath('nuclei-passive-rules.json');
  if (fp) {
    try {
      const parsed = JSON.parse(fsSync.readFileSync(fp, 'utf8')) as { rules?: NucleiPassiveRule[] };
      if (Array.isArray(parsed.rules) && parsed.rules.length > 0) {
        cachedNucleiRules = parsed.rules;
        return cachedNucleiRules;
      }
    } catch {
      // fallback below
    }
  }
  cachedNucleiRules = [
    {
      id: 'CP-NUC-GIT-HEAD',
      type: 'probe',
      method: 'HEAD',
      path: '/.git/HEAD',
      severity: 'critical',
      title: 'Exposed Git repository HEAD (/.git/HEAD)',
      rec: 'Block public access to .git directories immediately.',
      cwe: 'CWE-538',
      expectNonHtml: true
    },
    {
      id: 'CP-NUC-ENV-FILE',
      type: 'probe',
      method: 'GET',
      path: '/.env',
      severity: 'critical',
      title: 'Publicly readable .env configuration file',
      bodyMatch: '(?:=|DB_|API_KEY|SECRET)',
      rec: 'Deny access to dotfiles at reverse proxy edge.',
      cwe: 'CWE-215',
      expectNonHtml: true
    }
  ];
  return cachedNucleiRules;
}

export function getBundledPassiveRuleCounts(): { retireLibraries: number; nucleiPassiveRules: number } {
  return {
    retireLibraries: loadRetireJsRules().length,
    nucleiPassiveRules: loadNucleiPassiveRules().length
  };
}

function isSemverOlder(v: [number, number, number], minSafe: [number, number, number]): boolean {
  if (v[0] !== minSafe[0]) return v[0] < minSafe[0];
  if (v[1] !== minSafe[1]) return v[1] < minSafe[1];
  return v[2] < minSafe[2];
}

function makeDastHit(
  ruleId: string,
  severity: FindingSeverity,
  url: string,
  title: string,
  body: string,
  rec: string,
  cwe: string
): { finding: ReviewFinding; diag: NormalizedDiagnostic } {
  const id = `dast-${crypto.createHash('sha1').update(`${ruleId}:${url}:${title}`).digest('hex').slice(0, 10)}`;
  const finding: ReviewFinding = {
    id,
    severity,
    tier: mapSeverityToTier(severity),
    confidence: 0.9,
    category: 'security',
    title: `[${ruleId}] ${maskSecrets(title)}`,
    body: maskSecrets(body),
    file: url,
    line_start: 1,
    line_end: 1,
    source: 'sast',
    rule_id: ruleId,
    cwe,
    compliance_tags: ['OWASP-A05', 'PASSIVE-DAST'],
    blast_radius: {
      risk_score: severity === 'critical' ? 90 : severity === 'high' ? 74 : severity === 'medium' ? 48 : 28,
      direct_callers: [],
      affected_tests: [],
      impacted_files: [url]
    },
    recommendation: rec,
    status: 'open'
  };
  const diag: NormalizedDiagnostic = {
    ruleId,
    tool: 'codepulse-passive-dast',
    severity,
    category: 'security',
    file: url,
    lineStart: 1,
    lineEnd: 1,
    message: maskSecrets(title),
    cwe,
    suggestion: rec
  };
  return { finding, diag };
}

/**
 * Run strictly passive, read-only (`GET`/`HEAD`, bounded timeout) DAST,
 * bundled Nuclei passive rules, and RetireJS Client JS fingerprinting.
 */
export async function runPassiveDastAndClientLibAudit(options: {
  url: URL;
  headers: Record<string, string>;
  setCookies?: string[];
  rawHtml: string;
  airGapMode?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<PassiveDastResult> {
  const isLoopback = isExplicitLoopbackHostname(options.url.hostname);
  if (options.airGapMode && !isLoopback) {
    return {
      checked: false,
      securityHeadersMissing: [],
      cookieIssues: [],
      exposedEndpoints: [],
      vulnerableClientLibs: [],
      corsMisconfigured: false,
      findings: [],
      diagnostics: [],
      skippedReason: 'Skipped outbound Passive DAST probe in Strict Air-Gap Mode.'
    };
  }

  const customFetch = options.fetchImpl;
  const findings: ReviewFinding[] = [];
  const diagnostics: NormalizedDiagnostic[] = [];
  const nucleiRulesMatched: string[] = [];
  const add = (hit: { finding: ReviewFinding; diag: NormalizedDiagnostic }) => {
    findings.push(hit.finding);
    diagnostics.push(hit.diag);
  };

  // 1. Missing security headers
  const securityHeadersMissing: string[] = [];
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(options.headers)) {
    h[k.toLowerCase()] = v;
  }
  const requiredHeaders: Array<[string, string]> = [
    ['x-frame-options', 'X-Frame-Options'],
    ['x-content-type-options', 'X-Content-Type-Options'],
    ['referrer-policy', 'Referrer-Policy'],
    ['permissions-policy', 'Permissions-Policy'],
    ['content-security-policy', 'Content-Security-Policy']
  ];
  if (options.url.protocol === 'https:') {
    requiredHeaders.push(['strict-transport-security', 'Strict-Transport-Security']);
  }
  for (const [key, label] of requiredHeaders) {
    if (!h[key]) securityHeadersMissing.push(label);
  }
  if (securityHeadersMissing.length > 0) {
    add(
      makeDastHit(
        'CP-DAST-HEADERS',
        securityHeadersMissing.includes('Content-Security-Policy') ? 'medium' : 'low',
        options.url.href,
        `Missing HTTP security response headers (${securityHeadersMissing.join(', ')})`,
        `Passive header inspection identified missing browser hardening headers: ${securityHeadersMissing.join(', ')}.`,
        'Configure hardened CSP, HSTS, X-Content-Type-Options: nosniff, X-Frame-Options, Referrer-Policy, and Permissions-Policy headers.',
        'CWE-693'
      )
    );
  }

  // 2. Structured CSP directive AST, Set-Cookie, and Public Suffix CORS checks (`A19`-`A21`)
  const structuredHeaders = auditResponseHeadersStructured({
    url: options.url,
    headers: options.headers,
    setCookies: options.setCookies
  });
  const corsMisconfigured = structuredHeaders.corsMisconfigured;
  const cookieIssues = structuredHeaders.cookieIssues;
  for (const hit of structuredHeaders.hits) {
    add(makeDastHit(hit.ruleId, hit.severity, options.url.href, hit.title, hit.body, hit.recommendation, hit.cwe));
  }

  // 3. Offline Bundled Passive Nuclei Rules (Header + HTML + Bounded Read-Only Endpoint Probes)
  const nucleiRules = loadNucleiPassiveRules();
  for (const rule of nucleiRules) {
    if (rule.type === 'header' && rule.header && rule.pattern) {
      const val = h[rule.header.toLowerCase()];
      if (val) {
        try {
          if (new RegExp(rule.pattern, 'i').test(val)) {
            nucleiRulesMatched.push(rule.id);
            add(
              makeDastHit(
                rule.id,
                rule.severity,
                options.url.href,
                rule.title,
                `Passive header rule \`${rule.id}\` matched \`${rule.header}: ${maskSecrets(val.slice(0, 120))}\`.`,
                rule.rec,
                rule.cwe
              )
            );
          }
        } catch {
          // ignore malformed regex
        }
      }
    } else if (rule.type === 'html' && rule.pattern) {
      try {
        if (new RegExp(rule.pattern, 'i').test(options.rawHtml.slice(0, 250_000))) {
          nucleiRulesMatched.push(rule.id);
          add(
            makeDastHit(
              rule.id,
              rule.severity,
              options.url.href,
              rule.title,
              `Passive HTML inspection rule \`${rule.id}\` matched served markup on ${options.url.href}.`,
              rule.rec,
              rule.cwe
            )
          );
        }
      } catch {
        // ignore
      }
    }
  }

  const probeRules = nucleiRules.filter((r) => r.type === 'probe' && r.path);
  const exposedEndpoints: string[] = [];
  const CONCURRENCY = 5;
  for (let i = 0; i < probeRules.length; i += CONCURRENCY) {
    const chunk = probeRules.slice(i, i + CONCURRENCY);
    await Promise.all(
      chunk.map(async (rule) => {
        try {
          if (!rule.path?.startsWith('/')) return;
          const targetUrl = new URL(rule.path, options.url.origin);
          if (targetUrl.origin !== options.url.origin) return;
          if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') return;
          if (isBlockedPrivateOrMetadataIp(targetUrl.hostname) && !isLoopback) return;
          const r = customFetch
            ? await customFetch(targetUrl.href, {
                method: rule.method ?? 'HEAD',
                signal: AbortSignal.timeout(2500)
              })
            : await safeFetchWithSsrfPinning(targetUrl.href, {
                method: rule.method ?? 'HEAD',
                timeoutMs: 2500,
                allowExplicitLoopback: isLoopback,
                airGapMode: options.airGapMode
              });
          if (r.status !== 200) return;
          const ctype = (r.headers.get('content-type') || '').toLowerCase();
          if (rule.expectNonHtml && ctype.includes('text/html')) return;
          let matched = true;
          if (rule.bodyMatch) {
            const text = await r.text().catch(() => '');
            if (!text || text.length > 500_000) return;
            if (rule.expectNonHtml && /^\s*(?:<!doctype\s+html|<html\b|<head\b)/i.test(text)) return;
            matched = new RegExp(rule.bodyMatch, 'im').test(text);
          }
          if (!matched) return;
          exposedEndpoints.push(rule.path!);
          nucleiRulesMatched.push(rule.id);
          add(
            makeDastHit(
              rule.id,
              rule.severity,
              `${options.url.origin}${rule.path}`,
              rule.title,
              `Strictly read-only passive probe (${rule.method ?? 'HEAD'} ${rule.path}) returned HTTP 200.`,
              rule.rec,
              rule.cwe
            )
          );
        } catch {
          // ignore network timeout/unreachable probe path
        }
      })
    );
  }

  // 4. Full Offline RetireJS Client JS Library Vulnerability Database
  const retireLibs = loadRetireJsRules();
  const vulnerableClientLibs: PassiveDastLibEntry[] = [];
  const seenLibs = new Set<string>();
  const scriptSources: string[] = [];
  for (const scMatch of options.rawHtml.matchAll(/<script\b[^>]{0,400}\bsrc\s*=\s*['"]([^'"]+)['"]/gi)) {
    if (scMatch[1]) scriptSources.push(scMatch[1]);
  }
  const htmlSample = options.rawHtml.slice(0, 150_000);

  for (const rule of retireLibs) {
    let matchedVer: [number, number, number] | null = null;
    let sourceUrl = '';
    for (const srcUrl of scriptSources) {
      for (const pat of rule.extractors) {
        try {
          const m = new RegExp(pat, 'i').exec(srcUrl);
          if (m?.[1] !== undefined && m?.[2] !== undefined && m?.[3] !== undefined) {
            matchedVer = [Number(m[1]), Number(m[2]), Number(m[3])];
            sourceUrl = srcUrl;
            break;
          }
        } catch {
          // ignore
        }
      }
      if (matchedVer) break;
    }
    if (!matchedVer) {
      for (const pat of rule.extractors) {
        try {
          const m = new RegExp(pat, 'i').exec(htmlSample);
          if (m?.[1] !== undefined && m?.[2] !== undefined && m?.[3] !== undefined) {
            matchedVer = [Number(m[1]), Number(m[2]), Number(m[3])];
            sourceUrl = options.url.href;
            break;
          }
        } catch {
          // ignore
        }
      }
    }
    if (matchedVer && isSemverOlder(matchedVer, rule.below)) {
      const key = `${rule.name}:${matchedVer.join('.')}`;
      if (seenLibs.has(key)) continue;
      seenLibs.add(key);
      const verStr = matchedVer.join('.');
      const minStr = rule.below.join('.');
      vulnerableClientLibs.push({
        library: rule.name,
        detectedVersion: verStr,
        minSafeVersion: minStr,
        advisory: `${rule.cve}: ${rule.summary}`,
        sourceUrl
      });
      add(
        makeDastHit(
          'CP-DAST-CLIENT-LIB',
          rule.severity,
          options.url.href,
          `Outdated client JS dependency: ${rule.name} v${verStr} (< ${minStr})`,
          `Detected ${rule.name} v${verStr} in \`${sourceUrl}\`. Known advisory: ${rule.cve} — ${rule.summary}.`,
          `Upgrade ${rule.name} to >= ${minStr} with Subresource Integrity (\`integrity="sha384-..."\`).`,
          'CWE-1104'
        )
      );
    }
  }

  return {
    checked: true,
    securityHeadersMissing,
    cookieIssues,
    exposedEndpoints,
    vulnerableClientLibs,
    corsMisconfigured,
    nucleiRulesMatched,
    findings,
    diagnostics
  };
}
