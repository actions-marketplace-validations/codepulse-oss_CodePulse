import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  mapSeverityToTier,
  type BlastRadiusQueryResult,
  type FindingCategory,
  type FindingSeverity,
  type ReviewFinding
} from '../types/review.js';
import {
  extractSfcScriptPreservingLines,
  isIgnoredAssetFile,
  maskSecrets,
  resolveSafeDirectory,
  safeResolveInside,
  toPosixPath,
  yieldEventLoop
} from '../utils/platform.js';

export interface UniversalDomainScanOptions {
  repoPath: string;
  files: string[];
  blastLookup?: (file: string) => BlastRadiusQueryResult | undefined;
  signal?: AbortSignal;
}

const SKIP_TEST_FIXTURE_DOC_RE =
  /(?:^|\/)(?:__tests__|tests?|test|e2e|fixtures?|mocks?|benchmarks?|examples?|docs?)\/|(?:\.test\.|\.spec\.|_test\.|\.stories\.|\.md$|\.mdx$)/i;

function lineAt(content: string, index: number): number {
  if (index <= 0) return 1;
  let ln = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) ln++;
  }
  return ln;
}

function snippetAround(lines: string[], lineOneBased: number, pad = 2): string {
  const start = Math.max(0, lineOneBased - 1 - pad);
  const end = Math.min(lines.length, lineOneBased + pad);
  return lines.slice(start, end).join('\n').trim().slice(0, 320);
}

function makeFinding(params: {
  ruleId: string;
  severity: FindingSeverity;
  category: FindingCategory;
  cwe: string;
  file: string;
  lineStart: number;
  lineEnd?: number;
  title: string;
  body: string;
  recommendation: string;
  evidence?: string;
  patchSuggestion?: string;
  confidence?: number;
  blast?: BlastRadiusQueryResult;
}): ReviewFinding {
  const lineEnd = Math.max(params.lineStart, params.lineEnd ?? params.lineStart);
  const id = `uds-${crypto
    .createHash('sha1')
    .update(`${params.ruleId}:${params.file}:${params.lineStart}:${params.title}`)
    .digest('hex')
    .slice(0, 10)}`;
  return {
    id,
    severity: params.severity,
    tier: mapSeverityToTier(params.severity),
    confidence: params.confidence ?? 0.91,
    category: params.category,
    title: maskSecrets(params.title),
    body: maskSecrets(params.body),
    file: params.file,
    line_start: params.lineStart,
    line_end: lineEnd,
    source: 'sast',
    rule_id: params.ruleId,
    cwe: params.cwe,
    blast_radius: {
      risk_score: params.blast?.riskScore ?? (params.severity === 'critical' ? 88 : 70),
      direct_callers: params.blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
      affected_tests: params.blast?.affectedTests ?? [],
      impacted_files: params.blast?.dependents ?? []
    },
    recommendation: maskSecrets(params.recommendation),
    ...(params.patchSuggestion ? { patch_suggestion: maskSecrets(params.patchSuggestion) } : {}),
    ...(params.evidence ? { evidence: maskSecrets(params.evidence) } : {}),
    status: 'open'
  };
}

/**
 * High-precision, zero-token Universal Multi-Domain & Polyglot Scanner:
 * Covers Next.js/RSC, Webhooks, CSRF, Zip-Slip/Uploads, XXE/SSTI, GraphQL/WS,
 * Cloud FinOps cost-bombs, SQL migration lock hazards, Solidity Web3, Android/iOS Mobile,
 * C/C++, Python async/mutable defaults, Go leaks, Ruby security, and Vue/Svelte/Astro `<script>`.
 */
export async function runUniversalDomainScanners(
  options: UniversalDomainScanOptions
): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];

  for (let i = 0; i < options.files.length; i++) {
    if (options.signal?.aborted) {
      throw new DOMException('Universal domain scan aborted', 'AbortError');
    }
    if ((i + 1) % 10 === 0) {
      await yieldEventLoop();
    }

    const rel = toPosixPath(options.files[i]!);
    if (isIgnoredAssetFile(rel) || SKIP_TEST_FIXTURE_DOC_RE.test(rel)) continue;

    let rawContent: string;
    try {
      const abs = safeResolveInside(safeRoot, rel);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 1_500_000) continue;
      rawContent = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }
    if (rawContent.includes('\0')) continue;

    const sfc = extractSfcScriptPreservingLines(rel, rawContent);
    const content = sfc?.hasScript ? sfc.projectedContent : rawContent;
    const lines = rawContent.split(/\r?\n/);
    const ext = path.posix.extname(rel).toLowerCase();
    const baseName = path.posix.basename(rel);
    const blast = options.blastLookup?.(rel);

    const isJsTs =
      ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts', '.cjs', '.cts'].includes(ext) || Boolean(sfc?.hasScript);

    // --- 1. Next.js / RSC / Modern Web & APIs ---
    if (isJsTs) {
      // CP-NEXT-SERVER-ACTION-AUTH
      const hasUseServer = /^\s*['"]use server['"]\s*;?/m.test(content);
      if (hasUseServer) {
        const authRe =
          /\b(?:auth|getServerSession|currentUser|requireAuth|requireUser|verifySession|getSession|verifyJwt|checkPermission|assertAuthenticated|supabase\.auth\.getUser)\s*\(/;
        const fnRe = /export\s+async\s+function\s+([A-Za-z0-9_$]+)\s*\([^)]*\)\s*\{/g;
        let m: RegExpExecArray | null;
        while ((m = fnRe.exec(content)) !== null) {
          const fnName = m[1]!;
          const ln = lineAt(content, m.index);
          const bodyWindow = content.slice(m.index, Math.min(content.length, m.index + 1600));
          const mutatesState =
            /\b(?:prisma|db|drizzle|supabase|stripe|fs)\b[\s\S]{0,120}\b(?:create|update|delete|upsert|insert|execute|query|checkout|charges|refunds|transfers|writeFile|rm)\b/i.test(
              bodyWindow
            ) || /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b/i.test(bodyWindow);
          if (mutatesState && !authRe.test(bodyWindow)) {
            findings.push(
              makeFinding({
                ruleId: 'CP-NEXT-SERVER-ACTION-AUTH',
                severity: 'critical',
                category: 'auth',
                cwe: 'CWE-306',
                file: rel,
                lineStart: ln,
                title: `Next.js Server Action "${fnName}" mutates state without verifying caller session`,
                body: `Exported \`'use server'\` function \`${fnName}\` in \`${rel}:${ln}\` is directly callable as a public HTTP POST endpoint by any client, yet mutates database/payment state without calling an authentication or authorization guard.`,
                recommendation: `Verify the authenticated user/session inside \`${fnName}()\` (e.g., \`const session = await auth(); if (!session?.user) throw new Error('Unauthorized');\`) before executing any mutation.`,
                evidence: snippetAround(lines, ln, 3),
                blast
              })
            );
          }
        }
      }

      // CP-NEXT-RSC-DATA-LEAK
      if ((ext === '.tsx' || ext === '.jsx') && !/^\s*['"]use client['"]/m.test(rawContent)) {
        const sensitiveFieldRe = /\b(?:passwordHash|password_hash|hashedPassword|twoFactorSecret|totpSecret|recoveryCodes|privateKey|secretKey)\b/;
        const propPassRe = /<([A-Z][A-Za-z0-9_]*)\b[^>]*\b(?:user|account|member|profile)=\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}/g;
        if (sensitiveFieldRe.test(rawContent) || /\bprisma\.(?:user|account)\.find(?:Unique|First)\s*\(\s*\{\s*where:/m.test(rawContent)) {
          const hasSelectOmit = /\b(?:select|omit)\s*:\s*\{/.test(rawContent);
          let pm: RegExpExecArray | null;
          while ((pm = propPassRe.exec(rawContent)) !== null) {
            if (hasSelectOmit && !sensitiveFieldRe.test(rawContent)) continue;
            const ln = lineAt(rawContent, pm.index);
            findings.push(
              makeFinding({
                ruleId: 'CP-NEXT-RSC-DATA-LEAK',
                severity: 'high',
                category: 'security',
                cwe: 'CWE-200',
                file: rel,
                lineStart: ln,
                title: `Raw user/account record passed into JSX component <${pm[1]}> risks serializing secrets in RSC payload`,
                body: `Server Component \`${rel}:${ln}\` passes \`${pm[2]}\` directly into \`<${pm[1]}>\` props without an explicit DTO/field allowlist, risking exposure of \`passwordHash\`/\`twoFactorSecret\` inside the public Next.js RSC flight payload.`,
                recommendation: `Project only public UI fields (\`{ id: user.id, name: user.name, avatar: user.avatar }\`) or use Prisma \`select\`/\`omit\` before passing props to Client Components.`,
                evidence: snippetAround(lines, ln, 2),
                blast
              })
            );
          }
        }
      }

      // CP-WEBHOOK-UNVERIFIED
      const webhookRouteMatch = /(?:app|router)\.\s*post\s*\(\s*['"`][^'"`]*webhook[^'"`]*['"`]/i.exec(content);
      const isWebhookFile = /webhook/i.test(rel) || Boolean(webhookRouteMatch);
      if (isWebhookFile) {
        const hasSigVerify =
          /\b(?:constructEvent|constructEventAsync|verifyWebhook|verifyWebhookSignature|verifyGitHubWebhookSignature|Webhook\s*\(|timingSafeEqual|createHmac|verifySignature|svix-signature|stripe-signature|x-hub-signature|x-shopify-hmac|clerk-signature|paymob)/i.test(
            content
          ) && /\b(?:constructEvent|verify|verifyWebhookSignature|verifyGitHubWebhookSignature|timingSafeEqual|createHmac)\b/i.test(content);
        const mutatesOrProcesses =
          /\b(?:export\s+async\s+function\s+POST|(?:app|router)\.post)\b/.test(content) &&
          /\b(?:prisma|db|supabase|update|insert|create|delete|status|paid|subscription|order)\b/i.test(content);
        if (mutatesOrProcesses && !hasSigVerify) {
          const m = webhookRouteMatch ?? /\b(?:export\s+async\s+function\s+POST|(?:app|router)\.post)\b/.exec(content);
          const ln = m ? lineAt(content, m.index) : 1;
          findings.push(
            makeFinding({
              ruleId: 'CP-WEBHOOK-UNVERIFIED',
              severity: 'critical',
              category: 'security',
              cwe: 'CWE-345',
              file: rel,
              lineStart: ln,
              title: 'Webhook endpoint processes events without cryptographic HMAC/signature verification',
              body: `Webhook handler in \`${rel}:${ln}\` mutates application/order state from incoming POST JSON without verifying the provider's HMAC signature (\`stripe.webhooks.constructEvent\`, \`svix.verify\`, or \`crypto.timingSafeEqual\`).`,
              recommendation:
                'Read the raw request body and verify the provider webhook signature + timestamp tolerance before parsing or mutating database state.',
              evidence: snippetAround(lines, ln, 3),
              blast
            })
          );
        }
      }

      // CP-WEB-CSRF-MUTATION
      const usesCookieSession = /\b(?:req\.cookies|cookies\(\)\.get|req\.session\.user)/i.test(content);
      const isMutatingHandler =
        /\bexport\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)\b/.test(content) ||
        /\b(?:app|router)\.(?:post|put|patch|delete)\s*\(/.test(content);
      const hasCsrfCheck =
        /\b(?:csrf|xsrf|x-csrf-token|sec-fetch-site|origin\b[\s\S]{0,80}host|verifyOrigin|sameSite\s*:\s*['"]strict['"]|authorization)/i.test(
          content
        );
      if (usesCookieSession && isMutatingHandler && !hasCsrfCheck && !isWebhookFile) {
        const m = /\b(?:export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)|(?:app|router)\.(?:post|put|patch|delete))\b/.exec(
          content
        );
        const ln = m ? lineAt(content, m.index) : 1;
        findings.push(
          makeFinding({
            ruleId: 'CP-WEB-CSRF-MUTATION',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-352',
            file: rel,
            lineStart: ln,
            title: 'Cookie-authenticated mutating endpoint lacks CSRF token or Origin/Sec-Fetch-Site verification',
            body: `State-changing endpoint in \`${rel}:${ln}\` authenticates via browser cookies without verifying a CSRF token or validating \`Origin\` / \`Sec-Fetch-Site\`.`,
            recommendation:
              'Validate `Origin` against allowed hosts, check `Sec-Fetch-Site`, or enforce an anti-CSRF synchronizer token on cookie-authenticated mutations.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      // CP-SEC-ZIPSLIP-UPLOAD
      const zipMatch = /\b(?:extractAllTo|unzipper\.Extract|tar\.(?:x|extract))\s*\(/.exec(content);
      if (zipMatch && !/\b(?:safeResolveInside|startsWith|normalize|filter\s*:)\b/.test(content)) {
        const ln = lineAt(content, zipMatch.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SEC-ZIPSLIP-UPLOAD',
            severity: 'critical',
            category: 'security',
            cwe: 'CWE-22',
            file: rel,
            lineStart: ln,
            title: 'Archive extraction without Zip-Slip path containment validation',
            body: `Archive extraction call in \`${rel}:${ln}\` writes archive entries directly to disk without verifying that resolved entry paths remain inside the target directory (\`../\` traversal risk).`,
            recommendation:
              'Validate every archive entry path with `path.resolve` containment check and reject symlinks or `..` segments before extracting.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      // CP-SEC-XXE-SSTI
      const xxeMatch =
        /\b(?:noent\s*:\s*true|resolveEntities\s*:\s*true|processEntities\s*:\s*true)\b/.exec(content) ??
        /\b(?:ejs\.render|pug\.render|Handlebars\.compile|nunjucks\.renderString)\s*\(\s*(?:req\.|body\.|query\.|params\.|user)/i.exec(
          content
        );
      if (xxeMatch) {
        const isXxe = /noent|Entities/i.test(xxeMatch[0]);
        const ln = lineAt(content, xxeMatch.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SEC-XXE-SSTI',
            severity: 'critical',
            category: 'security',
            cwe: isXxe ? 'CWE-611' : 'CWE-1336',
            file: rel,
            lineStart: ln,
            title: isXxe
              ? 'XML external entity (XXE) resolution enabled in parser configuration'
              : 'Server-Side Template Injection (SSTI) compiling untrusted request input',
            body: isXxe
              ? `XML parser in \`${rel}:${ln}\` enables external entity expansion (\`${xxeMatch[0]}\`), allowing local file disclosure or SSRF.`
              : `Template engine in \`${rel}:${ln}\` compiles raw user-controlled template text (\`${xxeMatch[0]}\`), enabling arbitrary server-side code execution.`,
            recommendation: isXxe
              ? 'Set `noent: false` / `resolveEntities: false` and disallow DTD external entities.'
              : 'Render static pre-compiled templates and pass untrusted user values strictly as data context variables.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      // CP-API-GRAPHQL-WS
      const gqlIntrospect = /\bnew\s+ApolloServer\s*\(\s*\{[\s\S]{0,400}\bintrospection\s*:\s*true\b/.exec(content);
      if (gqlIntrospect && !/NODE_ENV/.test(gqlIntrospect[0])) {
        const ln = lineAt(content, gqlIntrospect.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-API-GRAPHQL-WS',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-400',
            file: rel,
            lineStart: ln,
            title: 'GraphQL server forces unconditional introspection: true without depth limit',
            body: `GraphQL configuration in \`${rel}:${ln}\` enables \`introspection: true\` unconditionally in production${!/depthLimit/i.test(content) ? ' and lacks query depth limiting' : ''}.`,
            recommendation:
              'Gate GraphQL introspection behind `process.env.NODE_ENV !== "production"` and attach `graphql-depth-limit`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      // CP-FINOPS-RECURSIVE-LOOP
      const s3Trigger = /\b(?:onObjectFinalized|s3Event|Records\[0\]\.s3|onDocumentWritten|onWrite)\b/.exec(content);
      if (
        s3Trigger &&
        /\b(?:PutObjectCommand|s3\.putObject|bucket\.upload|\.set\(|\.update\()\b/.test(content) &&
        !/\b(?:isProcessed|skipTrigger|metadata\.processed|startsWith\s*\(\s*['"]thumbnails\/)/i.test(content)
      ) {
        const ln = lineAt(content, s3Trigger.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-FINOPS-RECURSIVE-LOOP',
            severity: 'critical',
            category: 'finance',
            cwe: 'CWE-835',
            file: rel,
            lineStart: ln,
            title: 'Cloud FinOps Cost-Bomb: Storage/DB event trigger writes back without a loop guard',
            body: `Event-driven trigger in \`${rel}:${ln}\` writes back to storage/collection inside the same trigger handler without an explicit prefix/metadata loop guard, risking runaway recursive invocations and cloud billing spikes.`,
            recommendation:
              'Write derived outputs to a dedicated non-triggering bucket/prefix or guard early on a `metadata.processed === "true"` marker.',
            evidence: snippetAround(lines, ln, 3),
            blast
          })
        );
      }

      // CP-FINOPS-UNBOUNDED-AI-OR-QUERY
      const aiInLoop =
        /\b(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,360}\bawait\s+[A-Za-z0-9_$.]+\.(?:chat\.completions\.create|messages\.create|generateContent)\s*\(/.exec(
          content
        );
      if (aiInLoop) {
        const ln = lineAt(content, aiInLoop.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-FINOPS-UNBOUNDED-AI-OR-QUERY',
            severity: 'high',
            category: 'performance',
            cwe: 'CWE-770',
            file: rel,
            lineStart: ln,
            title: 'Unbounded sequential LLM API call inside loop risks token cost spike & request timeout',
            body: `Loop in \`${rel}:${ln}\` dispatches LLM completions per iteration without an explicit batch cap or token budget guard.`,
            recommendation:
              'Batch items into bounded chunks, enforce a strict `MAX_ITEMS` cap, and guard total token consumption.',
            evidence: snippetAround(lines, ln, 3),
            blast
          })
        );
      }
    }

    // --- 2. SQL Production Lock & Unindexed Foreign Key Hazards ---
    if (ext === '.sql' && /migrations?\//i.test(rel)) {
      const fkRegex = /\b([A-Za-z_][A-Za-z0-9_]*)\s+[A-Za-z0-9_()]+\s+(?:NOT\s+NULL\s+)?REFERENCES\s+[A-Za-z0-9_."`]+/gi;
      let fkm: RegExpExecArray | null;
      while ((fkm = fkRegex.exec(rawContent)) !== null) {
        const fkCol = fkm[1]!;
        if (/^(?:FOREIGN|CONSTRAINT|PRIMARY)$/i.test(fkCol)) continue;
        const hasSupportingIndex = new RegExp(`CREATE\\s+(?:UNIQUE\\s+)?INDEX[\\s\\S]{0,160}\\([^)]*\\b${fkCol}\\b`, 'i').test(
          rawContent
        );
        if (!hasSupportingIndex) {
          const ln = lineAt(rawContent, fkm.index);
          findings.push(
            makeFinding({
              ruleId: 'CP-SQL-LOCK-HAZARD',
              severity: 'high',
              category: 'performance',
              cwe: 'CWE-400',
              file: rel,
              lineStart: ln,
              title: `Foreign key column "${fkCol}" lacks a supporting index (seq-scan & DELETE lock amplification)`,
              body: `Migration \`${rel}:${ln}\` declares \`${fkCol} ... REFERENCES ...\` without creating an index on \`${fkCol}\`, causing full table scans on joins and parent-row \`DELETE\`/\`UPDATE\` lock amplification.`,
              recommendation: `Add \`CREATE INDEX CONCURRENTLY idx_<table>_${fkCol} ON <table> (${fkCol});\` to cover the foreign key.`,
              evidence: snippetAround(lines, ln, 2),
              blast
            })
          );
        }
      }
    }

    // --- 3. Web3 / Solidity (`.sol`) ---
    if (ext === '.sol') {
      const callIdx = rawContent.search(/\.call\s*\{\s*value\s*:/);
      if (callIdx >= 0 && !/\bnonReentrant\b/.test(rawContent)) {
        const afterCall = rawContent.slice(callIdx, Math.min(rawContent.length, callIdx + 500));
        if (/\b[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]\s*(?:-=|=)/.test(afterCall)) {
          const ln = lineAt(rawContent, callIdx);
          findings.push(
            makeFinding({
              ruleId: 'CP-SOL-REENTRANCY',
              severity: 'critical',
              category: 'security',
              cwe: 'CWE-841',
              file: rel,
              lineStart: ln,
              title: 'Solidity Reentrancy: external `.call{value: ...}` before state balance update',
              body: `Contract in \`${rel}:${ln}\` transfers ETH via low-level \`.call{value: ...}\` before updating storage balances and lacks a \`nonReentrant\` guard (Checks-Effects-Interactions violation).`,
              recommendation:
                'Move all storage balance updates BEFORE `.call{value: ...}` and attach OpenZeppelin `ReentrancyGuard` (`nonReentrant`).',
              evidence: snippetAround(lines, ln, 3),
              blast
            })
          );
        }
      }

      const txOrigin = /\b(?:require|if)\s*\([^)]*\btx\.origin\b/.exec(rawContent);
      if (txOrigin) {
        const ln = lineAt(rawContent, txOrigin.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SOL-TX-ORIGIN',
            severity: 'high',
            category: 'auth',
            cwe: 'CWE-477',
            file: rel,
            lineStart: ln,
            title: 'Solidity authorization relies on phishable `tx.origin` instead of `msg.sender`',
            body: `Authorization check in \`${rel}:${ln}\` inspects \`tx.origin\`, allowing a malicious contract called by the owner to relay privileged transactions.`,
            recommendation: 'Replace `tx.origin` with `msg.sender` for access control checks.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      const delCall = /\b(?:delegatecall|selfdestruct)\s*\(/.exec(rawContent);
      if (delCall && !/\bonlyOwner\b/.test(rawContent)) {
        const ln = lineAt(rawContent, delCall.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SOL-DELEGATECALL-SELFDESTRUCT',
            severity: 'critical',
            category: 'security',
            cwe: 'CWE-829',
            file: rel,
            lineStart: ln,
            title: `Unguarded Solidity \`${delCall[0].replace('(', '')}\` risks arbitrary storage takeover or contract destruction`,
            body: `Contract in \`${rel}:${ln}\` invokes \`${delCall[0].replace('(', '')}\` without strict owner/immutable target access control.`,
            recommendation: 'Restrict `delegatecall` to immutable trusted implementation addresses and eliminate `selfdestruct`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    // --- 4. Mobile Security (Android / iOS / React Native / Flutter) ---
    if (baseName === 'AndroidManifest.xml') {
      const clearTraffic = /android:usesCleartextTraffic\s*=\s*"true"/.exec(rawContent);
      if (clearTraffic) {
        const ln = lineAt(rawContent, clearTraffic.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-MOB-ANDROID-EXPORTED',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-319',
            file: rel,
            lineStart: ln,
            title: 'Android Manifest enables plaintext HTTP (`android:usesCleartextTraffic="true"`)',
            body: `\`${rel}:${ln}\` allows unencrypted HTTP network traffic across the app, exposing tokens and user payloads to MITM interception.`,
            recommendation: 'Set `android:usesCleartextTraffic="false"` and scope any local debug exceptions to `debug/res/xml/network_security_config.xml`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
      const exportedComp = /<(?:service|receiver|provider|activity)\b[^>]*android:exported\s*=\s*"true"[^>]*>([\s\S]{0,260})/g;
      let em: RegExpExecArray | null;
      while ((em = exportedComp.exec(rawContent)) !== null) {
        const tagText = em[0];
        if (/android:permission\s*=|android\.intent\.category\.LAUNCHER/.test(tagText)) continue;
        const ln = lineAt(rawContent, em.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-MOB-ANDROID-EXPORTED',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-926',
            file: rel,
            lineStart: ln,
            title: 'Exported Android component lacks `android:permission` protection',
            body: `Component in \`${rel}:${ln}\` sets \`android:exported="true"\` without requiring a caller permission, allowing arbitrary third-party apps on the device to invoke it.`,
            recommendation: 'Set `android:exported="false"` unless external IPC is required, and guard exported components with a signature-level `android:permission`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    if (baseName === 'Info.plist') {
      const ats = /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>/.exec(rawContent);
      if (ats) {
        const ln = lineAt(rawContent, ats.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-MOB-IOS-ATS',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-319',
            file: rel,
            lineStart: ln,
            title: 'iOS App Transport Security disabled globally (`NSAllowsArbitraryLoads = true`)',
            body: `\`${rel}:${ln}\` disables Apple App Transport Security globally, permitting insecure HTTP connections and risking App Store review rejection.`,
            recommendation: 'Set `NSAllowsArbitraryLoads` to `<false/>` and use `NSExceptionDomains` only if a specific legacy host requires it.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    if (['.kt', '.java', '.ts', '.tsx', '.js', '.jsx', '.swift', '.dart'].includes(ext)) {
      const wvRce = /\baddJavascriptInterface\s*\(/.exec(rawContent);
      if (wvRce && /setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true/.test(rawContent)) {
        const ln = lineAt(rawContent, wvRce.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-MOB-WEBVIEW-RCE',
            severity: 'critical',
            category: 'security',
            cwe: 'CWE-749',
            file: rel,
            lineStart: ln,
            title: 'WebView exposes native Java/Kotlin bridge (`addJavascriptInterface`) with JavaScript enabled',
            body: `\`${rel}:${ln}\` attaches \`addJavascriptInterface\` to a JavaScript-enabled WebView; loading any untrusted or HTTP URL allows remote scripts to invoke native host methods.`,
            recommendation: 'Restrict WebView navigation strictly to pinned HTTPS origins and validate every `@JavascriptInterface` method input.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      const insecureStore =
        /\b(?:AsyncStorage\.setItem|SharedPreferences|UserDefaults\.standard\.set)\s*\(\s*['"`](?:[^'"`]*(?:access_?token|refresh_?token|id_?token|private_?key|secret_?key|jwt|api_?key))['"`]/i.exec(
          rawContent
        );
      if (insecureStore) {
        const ln = lineAt(rawContent, insecureStore.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-MOB-INSECURE-STORAGE',
            severity: 'high',
            category: 'security',
            cwe: 'CWE-922',
            file: rel,
            lineStart: ln,
            title: 'Sensitive auth token/secret persisted in unencrypted mobile storage',
            body: `\`${rel}:${ln}\` stores sensitive credential material via plaintext \`AsyncStorage\`/\`SharedPreferences\`/\`UserDefaults\`, which is readable on rooted/jailbroken devices and unencrypted backups.`,
            recommendation: 'Store tokens and cryptographic secrets in hardware-backed `expo-secure-store`, `EncryptedSharedPreferences` / Android Keystore, or iOS Keychain.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    // --- 5. Polyglot Systems & Concurrency ---
    // C / C++
    if (['.c', '.cpp', '.cc', '.cxx', '.h', '.hpp'].includes(ext)) {
      const unsafeMem = /\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/.exec(rawContent);
      if (unsafeMem) {
        const fn = unsafeMem[0].replace(/\s*\($/, '');
        const ln = lineAt(rawContent, unsafeMem.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-CPP-UNSAFE-MEM',
            severity: 'critical',
            category: 'security',
            cwe: 'CWE-120',
            file: rel,
            lineStart: ln,
            title: `Unbounded C/C++ buffer write \`${fn}()\` risks stack/heap buffer overflow`,
            body: `\`${rel}:${ln}\` calls unbounded \`${fn}()\` without destination buffer length enforcement.`,
            recommendation: `Replace \`${fn}()\` with bounded \`snprintf()\`, \`strncpy_s()\`, \`fgets()\`, or \`std::string\`.`,
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    // Python
    if (ext === '.py') {
      const pyAsyncRe = /\basync\s+def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)(?:\s*->[^:]+)?:/g;
      let pm: RegExpExecArray | null;
      while ((pm = pyAsyncRe.exec(rawContent)) !== null) {
        const fnName = pm[1]!;
        const fnStart = pm.index;
        const nextDef = rawContent.slice(fnStart + pm[0].length).search(/\n(?:async\s+)?def\s+/);
        const fnBody =
          nextDef >= 0
            ? rawContent.slice(fnStart, fnStart + pm[0].length + nextDef)
            : rawContent.slice(fnStart, Math.min(rawContent.length, fnStart + 1800));
        const blockingCall = /\b(?:time\.sleep|requests\.(?:get|post|put|delete|request)|subprocess\.run)\s*\(/.exec(fnBody);
        if (blockingCall) {
          const ln = lineAt(rawContent, fnStart + blockingCall.index);
          findings.push(
            makeFinding({
              ruleId: 'CP-PY-ASYNC-BLOCKING',
              severity: 'high',
              category: 'concurrency',
              cwe: 'CWE-400',
              file: rel,
              lineStart: ln,
              title: `Blocking call \`${blockingCall[0].replace('(', '')}\` inside Python \`async def ${fnName}\` freezes event loop`,
              body: `\`${rel}:${ln}\` invokes synchronous \`${blockingCall[0].replace('(', '')}()\` inside \`async def ${fnName}\`, stalling all concurrent coroutines on the asyncio event loop.`,
              recommendation:
                'Use `await asyncio.sleep(...)`, async `httpx.AsyncClient()`, or offload blocking calls with `await asyncio.to_thread(...)`.',
              evidence: snippetAround(lines, ln, 2),
              blast
            })
          );
        }
      }

      const mutDef = /\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*=\s*(?:\[\]|\{\})\s*[,)]/.exec(rawContent);
      if (mutDef) {
        const ln = lineAt(rawContent, mutDef.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-PY-MUTABLE-DEFAULT',
            severity: 'medium',
            category: 'logic',
            cwe: 'CWE-665',
            file: rel,
            lineStart: ln,
            title: `Mutable default argument in Python function \`${mutDef[1]}()\` leaks state across calls`,
            body: `\`${rel}:${ln}\` uses \`[]\` or \`{}\` as a default parameter in \`def ${mutDef[1]}\`, sharing the same mutated list/dict across every invocation.`,
            recommendation: 'Default the parameter to `None` and initialize `items = [] if items is None else items` inside the function body.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      const pyXxeSsti = /\b(?:render_template_string\s*\(|resolve_entities\s*=\s*True)/.exec(rawContent);
      if (pyXxeSsti) {
        const ln = lineAt(rawContent, pyXxeSsti.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SEC-XXE-SSTI',
            severity: 'critical',
            category: 'security',
            cwe: pyXxeSsti[0].includes('resolve_entities') ? 'CWE-611' : 'CWE-1336',
            file: rel,
            lineStart: ln,
            title: pyXxeSsti[0].includes('resolve_entities')
              ? 'Python XML parser enables external entity resolution (`resolve_entities=True`)'
              : 'Flask/Jinja2 `render_template_string` risks Server-Side Template Injection (SSTI)',
            body: `\`${rel}:${ln}\` invokes \`${pyXxeSsti[0]}\`, exposing the service to XXE or Jinja2 SSTI remote code execution.`,
            recommendation: pyXxeSsti[0].includes('resolve_entities')
              ? 'Use `defusedxml` or set `resolve_entities=False`.'
              : 'Use `render_template("file.html", value=user_input)` instead of `render_template_string`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }

      const pyZipSlip = /\b(?:zipfile|tarfile)[\s\S]{0,160}\.extractall\s*\(/.exec(rawContent);
      if (pyZipSlip && !/filter\s*=\s*['"]data['"]|commonpath|abspath/.test(rawContent)) {
        const ln = lineAt(rawContent, pyZipSlip.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-SEC-ZIPSLIP-UPLOAD',
            severity: 'critical',
            category: 'security',
            cwe: 'CWE-22',
            file: rel,
            lineStart: ln,
            title: 'Python archive `.extractall()` without path traversal containment (`Zip-Slip`)',
            body: `\`${rel}:${ln}\` calls \`.extractall()\` without validating member paths or passing \`filter='data'\`, allowing \`../\` path traversal overwrite.`,
            recommendation: 'Validate every member with `os.path.commonpath` or pass `filter="data"` on Python 3.12+ `tarfile.extractall`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    // Go
    if (ext === '.go') {
      const goNoTimeout = /\bhttp\.(?:Get|Post|PostForm|Head)\s*\(/.exec(rawContent);
      const deferInLoop = /\bfor\s+[^{]*\{[\s\S]{0,240}\bdefer\s+/.exec(rawContent);
      const hit = deferInLoop ?? goNoTimeout;
      if (hit) {
        const isDeferLoop = Boolean(deferInLoop && hit === deferInLoop);
        const ln = lineAt(rawContent, hit.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-GO-GOROUTINE-LEAK',
            severity: 'high',
            category: 'reliability',
            cwe: 'CWE-404',
            file: rel,
            lineStart: ln,
            title: isDeferLoop
              ? 'Go `defer` inside `for` loop delays resource release until function exit'
              : 'Go `http.DefaultClient` (`http.Get`/`http.Post`) has zero request timeout (goroutine leak risk)',
            body: isDeferLoop
              ? `\`${rel}:${ln}\` schedules \`defer\` inside a loop, accumulating open file descriptors/sockets until the enclosing function returns.`
              : `\`${rel}:${ln}\` uses Go's global \`http.DefaultClient\` which has \`Timeout: 0\`, allowing stalled upstream servers to leak goroutines indefinitely.`,
            recommendation: isDeferLoop
              ? 'Close resources explicitly at the end of each loop iteration or extract the loop body into a helper function.'
              : 'Use an explicit `&http.Client{Timeout: 10 * time.Second}` with `http.NewRequestWithContext(ctx, ...)` and `defer resp.Body.Close()`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }

    // Ruby
    if (ext === '.rb') {
      const rbSec = /\b(?:Marshal\.load|YAML\.load\s*\(|params\.permit!|\.html_safe\b)/.exec(rawContent);
      if (rbSec) {
        const ln = lineAt(rawContent, rbSec.index);
        findings.push(
          makeFinding({
            ruleId: 'CP-RB-SECURITY',
            severity: rbSec[0].includes('Marshal') || rbSec[0].includes('YAML') ? 'critical' : 'high',
            category: 'security',
            cwe: rbSec[0].includes('Marshal') || rbSec[0].includes('YAML') ? 'CWE-502' : 'CWE-79',
            file: rel,
            lineStart: ln,
            title: `Unsafe Ruby/Rails call \`${rbSec[0].trim()}\` exposes deserialization, mass-assignment, or XSS risk`,
            body: `\`${rel}:${ln}\` invokes \`${rbSec[0].trim()}\`, bypassing Ruby/Rails safety guards.`,
            recommendation:
              'Use `JSON.parse` / `YAML.safe_load`, explicit `params.permit(:field1, :field2)` allowlists, and ERB auto-escaping instead of `.html_safe`.',
            evidence: snippetAround(lines, ln, 2),
            blast
          })
        );
      }
    }
  }

  return findings;
}
