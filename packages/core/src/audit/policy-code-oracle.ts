import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import nlp from 'compromise';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

function makeOracleId(seed: string): string {
  return `ora-${crypto.createHash('sha1').update(seed).digest('hex').slice(0, 10)}`;
}

interface ExtractedPriceClaim {
  dollars: number;
  cents: number;
  raw: string;
  file: string;
  line: number;
}

interface ExtractedRateLimitClaim {
  reqPerMin: number;
  raw: string;
  file: string;
  line: number;
}

/**
 * Policy-vs-Code Contradiction Oracle (`B4` + `A39`):
 * Cross-checks UI/Marketing/Docs (`TERMS.md`, `PRIVACY.md`, `README.md`, `Pricing.tsx`)
 * against runtime Checkout/Rate-Limit/Consent/Account-Deletion code to catch:
 * 1) Numerical Pricing/Currency mismatches (`$5/mo` or `500` cents in code vs `$2/mo` in UI/docs)
 * 2) Rate-Limit mismatches (`60 req/min` in code vs `100 req/min` in docs)
 * 3) Tier/Plan feature contradiction (`plan === 'pro'` vs "Free" UI copy)
 * 4) GDPR / Saudi PDPL / CCPA Cookie-Consent & Right-to-Erasure violations vs `PRIVACY.md`.
 */
export async function runPolicyVsCodeOracle(options: {
  repoPath: string;
  files: string[];
}): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const docFiles: Array<{ rel: string; text: string }> = [];
  const codeFiles: Array<{ rel: string; text: string }> = [];

  const candidateSet = new Set<string>([
    ...options.files.map(toPosixPath),
    'PRIVACY.md',
    'TERMS.md',
    'README.md',
    'PRICING.md',
    'docs/PRIVACY.md',
    'docs/TERMS.md',
    'docs/pricing.md'
  ]);

  for (const rel of candidateSet) {
    const posix = toPosixPath(rel);
    if (/(?:^|\/)(?:node_modules|dist|build|coverage|\.git|__tests__|tests?|e2e|benchmarks?)\/|\.(?:test|spec|min|d)\./i.test(posix)) {
      continue;
    }
    const lower = posix.toLowerCase();
    const isPolicyOrMarketingDoc =
      /\b(?:privacy|terms|pricing|plans?|billing|readme)\b/i.test(lower) && /\.(?:md|mdx|txt|html)$/i.test(lower);
    const isCode = /\.(?:ts|tsx|js|jsx|mjs|py|go)$/i.test(lower);
    if (!isPolicyOrMarketingDoc && !isCode) continue;

    let text = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size === 0 || st.size > 350_000) continue;
      text = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }
    if (isPolicyOrMarketingDoc) docFiles.push({ rel: posix, text });
    else codeFiles.push({ rel: posix, text });
  }

  // Separate UI pricing display files from backend billing/checkout code
  const uiMarketingClaims: ExtractedPriceClaim[] = [];
  const backendCharges: ExtractedPriceClaim[] = [];
  const docRateClaims: ExtractedRateLimitClaim[] = [];
  const codeRateLimits: ExtractedRateLimitClaim[] = [];

  let privacyDoc: { rel: string; text: string } | null = null;
  let claimsConsentBeforeTracking = false;
  let claimsRightToErasure = false;
  let hasAccountDeleteHandler = false;
  const unguardedTrackers: Array<{ rel: string; line: number; lib: string }> = [];
  let hasFreeMarketingClaim = false;
  const proGateLocations: Array<{ rel: string; line: number; raw: string }> = [];

  for (const d of docFiles) {
    const lines = d.text.split(/\r?\n/);
    if (/privacy/i.test(d.rel)) {
      privacyDoc = d;
      const docNlp = nlp(d.text);
      if (
        /(?:cookie\s*consent|before\s+(?:setting|loading)\s+(?:analytics|tracking)|opt[-\s]?in\s+consent|no\s+tracking\s+without\s+consent|موافقة\s*المستخدم)/i.test(
          d.text
        )
      ) {
        claimsConsentBeforeTracking = true;
      }
      if (
        /(?:right\s+to\s+erasure|delete\s+(?:your\s+)?(?:account|personal\s+data)|right\s+to\s+be\s+forgotten|GDPR|PDPL|CCPA|حذف\s*البيانات)/i.test(
          d.text
        ) &&
        docNlp.sentences().length > 0
      ) {
        claimsRightToErasure = true;
      }
    }

    lines.forEach((lineText, idx) => {
      // Price mentions like $2/mo, $9.99 / month, $5 per user
      for (const pm of lineText.matchAll(/\$\s*(\d+(?:\.\d{1,2})?)\s*(?:\/\s*(?:mo|month|yr|year|seat|user)|per\s+(?:month|user|seat))/gi)) {
        const val = Number(pm[1]);
        if (Number.isFinite(val) && val > 0 && val < 50_000) {
          uiMarketingClaims.push({
            dollars: val,
            cents: Math.round(val * 100),
            raw: pm[0],
            file: d.rel,
            line: idx + 1
          });
        }
      }
      // Rate-limit mentions like "100 req/min", "100 requests per minute"
      for (const rm of lineText.matchAll(/\b(\d{1,6})\s*(?:req(?:uests)?\s*(?:\/|per)\s*min(?:ute)?|rpm)\b/gi)) {
        const rpm = Number(rm[1]);
        if (Number.isFinite(rpm) && rpm > 0) {
          docRateClaims.push({ reqPerMin: rpm, raw: rm[0], file: d.rel, line: idx + 1 });
        }
      }
      if (/\bfree\s+(?:tier|plan|forever|export)\b/i.test(lineText)) {
        hasFreeMarketingClaim = true;
      }
    });
  }

  for (const c of codeFiles) {
    const lines = c.text.split(/\r?\n/);
    const lowerPath = c.rel.toLowerCase();
    const isUiPricing = /\.(?:tsx|jsx|vue|svelte)$/i.test(lowerPath) && /(?:pricing|plan|upgrade|billing)/i.test(lowerPath);
    const isBackendBilling =
      !isUiPricing && /(?:stripe|checkout|billing|payment|invoice|webhook|subscription|charge)/i.test(`${lowerPath}\n${c.text.slice(0, 2000)}`);

    if (/\bDELETE\b[\s\S]{0,60}\/(?:account|user|profile|me|privacy|erasure)|\bdeleteUserAccount\b|\beraseUserData\b/i.test(c.text)) {
      hasAccountDeleteHandler = true;
    }

    lines.forEach((lineText, idx) => {
      if (isUiPricing) {
        for (const pm of lineText.matchAll(/\$\s*(\d+(?:\.\d{1,2})?)\s*(?:\/\s*(?:mo|month|yr|year)|per\s+month)?/gi)) {
          const val = Number(pm[1]);
          if (Number.isFinite(val) && val > 0 && val < 50_000) {
            uiMarketingClaims.push({
              dollars: val,
              cents: Math.round(val * 100),
              raw: pm[0],
              file: c.rel,
              line: idx + 1
            });
          }
        }
        if (/["'`]Free["'`]/i.test(lineText)) {
          hasFreeMarketingClaim = true;
        }
      }

      if (isBackendBilling) {
        // Look for Stripe unit_amount: 500 or amount: 500 or priceCents = 500
        for (const am of lineText.matchAll(/\b(?:unit_amount|amount_cents|price_cents|priceCents|amount)\s*[:=]\s*(\d{2,7})\b/g)) {
          const cents = Number(am[1]);
          if (Number.isFinite(cents) && cents >= 50) {
            backendCharges.push({
              dollars: cents / 100,
              cents,
              raw: am[0],
              file: c.rel,
              line: idx + 1
            });
          }
        }
      }

      // Rate-limit code values (e.g., max: 60 alongside windowMs: 60000 or 60_000)
      if (/(?:rateLimit|windowMs|requestsPerMinute|rpm)/i.test(c.text)) {
        const rpmVar = /\b(?:maxRequestsPerMin|requestsPerMinute|rpm|rateLimitMax)\s*[:=]\s*(\d{1,6})\b/i.exec(lineText);
        if (rpmVar?.[1]) {
          codeRateLimits.push({ reqPerMin: Number(rpmVar[1]), raw: rpmVar[0], file: c.rel, line: idx + 1 });
        } else if (/\bmax\s*:\s*(\d{1,6})\b/.test(lineText) && /windowMs\s*:\s*(?:60_?000|60\s*\*\s*1000)/i.test(lines.slice(Math.max(0, idx - 3), idx + 4).join('\n'))) {
          const mm = /\bmax\s*:\s*(\d{1,6})\b/.exec(lineText);
          if (mm?.[1]) {
            codeRateLimits.push({ reqPerMin: Number(mm[1]), raw: mm[0], file: c.rel, line: idx + 1 });
          }
        }
      }

      // Plan tier gate check
      const proCheck = /\b(?:plan|tier|subscription)\s*===?\s*['"](?:pro|enterprise|paid)['"]/i.exec(lineText);
      if (proCheck && /(?:export|scan|feature)/i.test(lines.slice(Math.max(0, idx - 2), idx + 5).join('\n'))) {
        proGateLocations.push({ rel: c.rel, line: idx + 1, raw: proCheck[0] });
      }

      // Analytics / tracker calls lacking consent guard
      const trackerM = /\b(posthog\.init|gtag|mixpanel\.init|analytics\.identify|Sentry\.init|amplitude\.init)\s*\(/i.exec(lineText);
      if (trackerM?.[1]) {
        const surrounding = lines.slice(Math.max(0, idx - 5), idx + 2).join('\n');
        if (!/(?:consent|cookieConsent|hasConsent|optIn|isOptedIn|dnt)/i.test(surrounding)) {
          unguardedTrackers.push({ rel: c.rel, line: idx + 1, lib: trackerM[1] });
        }
      }
    });
  }

  // 1. Emit Numerical Pricing Contradictions (when UI/Docs advertises values disagreeing with EVERY backend charge literal)
  if (uiMarketingClaims.length > 0 && backendCharges.length > 0) {
    const backendCentsSet = new Set(backendCharges.map((b) => b.cents));
    const uiCentsSet = new Set(uiMarketingClaims.map((u) => u.cents));
    const overlap = Array.from(uiCentsSet).some((c) => backendCentsSet.has(c));
    if (!overlap) {
      const uiClaim = uiMarketingClaims[0]!;
      const backCharge = backendCharges[0]!;
      findings.push({
        id: makeOracleId(`price:${uiClaim.file}:${backCharge.file}:${uiClaim.cents}:${backCharge.cents}`),
        severity: 'critical',
        tier: mapSeverityToTier('critical'),
        confidence: 0.94,
        category: 'finance',
        title: `[Contradiction Oracle] Pricing mismatch: UI/Docs states "$${uiClaim.dollars}" vs Backend charges "$${backCharge.dollars}" (${backCharge.cents} cents)`,
        body: `Cross-layer numeric oracle detected a billing contradiction: \`${uiClaim.file}:${uiClaim.line}\` advertises \`${uiClaim.raw}\` (${uiClaim.cents} cents), whereas backend payment logic in \`${backCharge.file}:${backCharge.line}\` specifies \`${backCharge.raw}\` ($${backCharge.dollars.toFixed(2)}).`,
        file: backCharge.file,
        line_start: backCharge.line,
        line_end: backCharge.line,
        source: 'ast',
        rule_id: 'CP-ORACLE-PRICE-MISMATCH',
        cwe: 'CWE-840',
        blast_radius: {
          risk_score: 94,
          direct_callers: [`${uiClaim.file}:${uiClaim.line}`],
          affected_tests: [],
          impacted_files: [uiClaim.file, backCharge.file]
        },
        recommendation: 'Unify display pricing and backend billing minor-unit constants from a single shared pricing catalog.',
        evidence: `UI/Docs: ${uiClaim.raw} | Code: ${backCharge.raw}`,
        status: 'open'
      });
    }
  }

  // 2. Emit Rate-Limit Contradictions
  if (docRateClaims.length > 0 && codeRateLimits.length > 0) {
    const codeSet = new Set(codeRateLimits.map((r) => r.reqPerMin));
    const docClaim = docRateClaims.find((d) => !codeSet.has(d.reqPerMin));
    const codeVal = codeRateLimits[0];
    if (docClaim && codeVal && docClaim.reqPerMin !== codeVal.reqPerMin) {
      findings.push({
        id: makeOracleId(`rpm:${docClaim.file}:${codeVal.file}:${docClaim.reqPerMin}:${codeVal.reqPerMin}`),
        severity: 'medium',
        tier: mapSeverityToTier('medium'),
        confidence: 0.9,
        category: 'documentation',
        title: `[Contradiction Oracle] Rate limit drift: Docs state ${docClaim.reqPerMin} req/min vs Code enforces ${codeVal.reqPerMin}/min`,
        body: `\`${docClaim.file}:${docClaim.line}\` promises \`${docClaim.raw}\`, while runtime limiter in \`${codeVal.file}:${codeVal.line}\` enforces \`${codeVal.raw}\`.`,
        file: codeVal.file,
        line_start: codeVal.line,
        line_end: codeVal.line,
        source: 'ast',
        rule_id: 'CP-ORACLE-RATELIMIT-MISMATCH',
        blast_radius: { risk_score: 62, direct_callers: [], affected_tests: [], impacted_files: [docClaim.file, codeVal.file] },
        recommendation: 'Synchronize API documentation quota promises with actual server rate-limiter configuration.',
        status: 'open'
      });
    }
  }

  // 3. Emit Tier contradiction if Free marketing copy sits directly alongside Pro tier gate in pricing/export flows
  if (hasFreeMarketingClaim && proGateLocations.length > 0 && uiMarketingClaims.some((u) => /pricing/i.test(u.file))) {
    const g = proGateLocations[0]!;
    findings.push({
      id: makeOracleId(`tier:${g.rel}:${g.line}`),
      severity: 'low',
      tier: mapSeverityToTier('low'),
      confidence: 0.78,
      category: 'logic',
      title: `[Contradiction Oracle] Potential Free-tier copy vs paid gate (${g.raw})`,
      body: `UI/docs contain Free plan assertions while \`${g.rel}:${g.line}\` restricts functionality via \`${g.raw}\`. Confirm gated capability matches documented free-tier boundaries.`,
      file: g.rel,
      line_start: g.line,
      line_end: g.line,
      source: 'ast',
      rule_id: 'CP-ORACLE-TIER-MISMATCH',
      blast_radius: { risk_score: 40, direct_callers: [], affected_tests: [], impacted_files: [g.rel] },
      recommendation: 'Ensure marketing/UI plan matrix matches backend authorization plan checks.',
      status: 'open'
    });
  }

  // 4. Privacy Policy vs Telemetry Consent / Right-to-Erasure Checks
  if (claimsConsentBeforeTracking && unguardedTrackers.length > 0) {
    for (const tr of unguardedTrackers.slice(0, 6)) {
      findings.push({
        id: makeOracleId(`consent:${tr.rel}:${tr.line}:${tr.lib}`),
        severity: 'high',
        tier: mapSeverityToTier('high'),
        confidence: 0.91,
        category: 'security',
        title: `[Privacy Oracle] "${tr.lib}" runs without user consent check promised in "${privacyDoc?.rel ?? 'PRIVACY.md'}"`,
        body: `\`${privacyDoc?.rel ?? 'PRIVACY.md'}\` states analytics/tracking requires prior user consent, yet \`${tr.rel}:${tr.line}\` initializes \`${tr.lib}()\` without an explicit consent gate.`,
        file: tr.rel,
        line_start: tr.line,
        line_end: tr.line,
        source: 'ast',
        rule_id: 'CP-ORACLE-CONSENT',
        cwe: 'CWE-359',
        compliance_tags: ['GDPR Art. 6/7', 'Saudi PDPL Art. 5', 'ePrivacy'],
        blast_radius: { risk_score: 78, direct_callers: [], affected_tests: [], impacted_files: privacyDoc ? [privacyDoc.rel, tr.rel] : [tr.rel] },
        recommendation: `Guard \`${tr.lib}()\` behind explicit \`if (consentStore.hasAnalyticsConsent())\` before loading or transmitting user events.`,
        status: 'open'
      });
    }
  }

  if (claimsRightToErasure && !hasAccountDeleteHandler && codeFiles.some((f) => /route|api|controller|server/i.test(f.rel))) {
    findings.push({
      id: makeOracleId(`erasure:${privacyDoc?.rel ?? 'PRIVACY.md'}`),
      severity: 'medium',
      tier: mapSeverityToTier('medium'),
      confidence: 0.85,
      category: 'security',
      title: `[Privacy Oracle] Right-to-Erasure promised in "${privacyDoc?.rel ?? 'PRIVACY.md'}" lacks DELETE account/data route`,
      body: `\`${privacyDoc?.rel ?? 'PRIVACY.md'}\` advertises Right-to-Erasure / data deletion (GDPR Art. 17 / PDPL / CCPA), but no \`DELETE /api/account\` or user-erasure handler was found in backend routes.`,
      file: privacyDoc?.rel ?? 'PRIVACY.md',
      line_start: 1,
      line_end: 1,
      source: 'ast',
      rule_id: 'CP-ORACLE-ERASURE',
      cwe: 'CWE-359',
      compliance_tags: ['GDPR Art. 17', 'Saudi PDPL Art. 23', 'CCPA'],
      blast_radius: { risk_score: 64, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Implement a verified `DELETE /api/account` erasure endpoint (cascading PII deletion + token revocation).',
      status: 'open'
    });
  }

  return findings;
}
