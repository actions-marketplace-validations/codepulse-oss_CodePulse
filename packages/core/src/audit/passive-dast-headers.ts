import parseCsp from 'content-security-policy-parser';
import setCookieParser from 'set-cookie-parser';
import { extractRegistrableDomain } from './ssrf-fetch.js';

export interface StructuredHeaderAuditFinding {
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  body: string;
  recommendation: string;
  cwe: string;
}

/**
 * Inspect Content-Security-Policy directives, Set-Cookie security flags, and CORS origin boundaries
 * via deterministic AST parsers (`content-security-policy-parser`, `set-cookie-parser`, `psl`).
 */
export function auditResponseHeadersStructured(options: {
  url: URL;
  headers: Record<string, string>;
  setCookies?: string[];
}): {
  hits: StructuredHeaderAuditFinding[];
  cookieIssues: string[];
  corsMisconfigured: boolean;
} {
  const hits: StructuredHeaderAuditFinding[] = [];
  const cookieIssues: string[] = [];
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(options.headers)) {
    h[k.toLowerCase()] = v;
  }

  // 1. Content-Security-Policy directive AST audit
  const rawCsp = h['content-security-policy'];
  if (rawCsp) {
    const directives = parseCsp(rawCsp);
    const scriptSrc = directives.get('script-src') ?? directives.get('default-src') ?? [];
    const objectSrc = directives.get('object-src');
    const frameAncestors = directives.get('frame-ancestors');

    if (scriptSrc.some((t) => t === "'unsafe-inline'" || t === "'unsafe-eval'" || t === '*')) {
      hits.push({
        ruleId: 'CP-DAST-CSP-WEAK',
        severity: 'high',
        title: `Weak Content-Security-Policy script directive (${scriptSrc.filter((t) => t === "'unsafe-inline'" || t === "'unsafe-eval'" || t === '*').join(', ')})`,
        body: 'CSP `script-src` allows inline scripts, `eval()`, or wildcard origins, negating XSS defense-in-depth.',
        recommendation: "Replace `'unsafe-inline'`/`'unsafe-eval'` with nonces or strict SHA-256 script hashes.",
        cwe: 'CWE-693'
      });
    }
    if (!frameAncestors || frameAncestors.length === 0) {
      hits.push({
        ruleId: 'CP-DAST-CSP-FRAME',
        severity: 'low',
        title: 'Content-Security-Policy omits `frame-ancestors` directive',
        body: 'Without `frame-ancestors`, clickjacking protection depends entirely on legacy `X-Frame-Options`.',
        recommendation: "Add `frame-ancestors 'self'` (or `'none'`) to the CSP header.",
        cwe: 'CWE-1021'
      });
    }
    if (!objectSrc || !objectSrc.includes("'none'")) {
      hits.push({
        ruleId: 'CP-DAST-CSP-OBJECT',
        severity: 'low',
        title: "Content-Security-Policy missing `object-src 'none'`",
        body: 'Legacy plugin/object embeds remain permitted when `object-src` is omitted.',
        recommendation: "Set `object-src 'none'` in CSP.",
        cwe: 'CWE-693'
      });
    }
  }

  // 2. Structured Set-Cookie parser audit
  for (const rawCookie of options.setCookies ?? []) {
    const parsedCookies = setCookieParser.parse(rawCookie, { map: false });
    for (const c of parsedCookies) {
      const missing: string[] = [];
      if (!c.httpOnly) missing.push('HttpOnly');
      if (options.url.protocol === 'https:' && !c.secure) missing.push('Secure');
      if (!c.sameSite) missing.push('SameSite');
      if (c.sameSite?.toLowerCase() === 'none' && !c.secure) missing.push('Secure (required for SameSite=None)');
      if (c.name.startsWith('__Host-') && (c.domain || c.path !== '/' || !c.secure)) {
        missing.push('__Host- prefix violation (requires Secure, Path=/, no Domain)');
      }
      if (missing.length > 0) {
        cookieIssues.push(`${c.name} missing [${missing.join(', ')}]`);
      }
    }
  }
  if (cookieIssues.length > 0) {
    hits.push({
      ruleId: 'CP-DAST-COOKIE',
      severity: 'medium',
      title: `Session cookie missing hardening attributes (${cookieIssues[0]})`,
      body: `Observed Set-Cookie attribute gaps: ${cookieIssues.join('; ')}.`,
      recommendation: 'Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on authentication/session cookies.',
      cwe: 'CWE-614'
    });
  }

  // 3. CORS + Public Suffix List registrable-domain validation
  const allowOrigin = (h['access-control-allow-origin'] || '').trim();
  const allowCreds = String(h['access-control-allow-credentials'] || '').toLowerCase() === 'true';
  let corsMisconfigured = allowOrigin === '*' && allowCreds;
  if (!corsMisconfigured && allowCreds && allowOrigin && allowOrigin !== '*') {
    try {
      const originHost = new URL(allowOrigin).hostname;
      const siteReg = extractRegistrableDomain(options.url.hostname);
      const acaoReg = extractRegistrableDomain(originHost);
      if (siteReg && acaoReg && siteReg !== acaoReg && allowOrigin.toLowerCase() !== 'null') {
        hits.push({
          ruleId: 'CP-DAST-CORS-CROSS-SITE',
          severity: 'medium',
          title: `Cross-domain credentialed CORS origin (${acaoReg} != ${siteReg})`,
          body: `Server returns \`Access-Control-Allow-Origin: ${allowOrigin}\` with \`Credentials: true\` across distinct registrable domains.`,
          recommendation: 'Verify trusted allowlist strictly matches expected application eTLD+1 origins.',
          cwe: 'CWE-942'
        });
      }
    } catch {
      if (allowOrigin.toLowerCase() === 'null') {
        corsMisconfigured = true;
        hits.push({
          ruleId: 'CP-DAST-CORS-NULL',
          severity: 'high',
          title: 'Dangerous `Access-Control-Allow-Origin: null` with Credentials enabled',
          body: 'Sandboxed iframes and local HTML files forge `Origin: null` to read authenticated responses.',
          recommendation: 'Never reflect `Origin: null` when `Access-Control-Allow-Credentials: true` is set.',
          cwe: 'CWE-942'
        });
      }
    }
  } else if (allowOrigin === '*' && allowCreds) {
    hits.push({
      ruleId: 'CP-DAST-CORS',
      severity: 'high',
      title: 'Unsafe CORS header combination (`Access-Control-Allow-Origin: *` + `Credentials: true`)',
      body: 'Server advertises wildcard CORS origin paired with credentials support.',
      recommendation: 'Restrict `Access-Control-Allow-Origin` to explicit trusted origin domains.',
      cwe: 'CWE-942'
    });
  }

  return { hits, cookieIssues, corsMisconfigured };
}
