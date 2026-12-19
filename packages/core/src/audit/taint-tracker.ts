import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { UnifiedModuleResolver } from '../graph/module-resolver.js';
import {
  mapSeverityToTier,
  type AstEdgeRecord,
  type AstNodeRecord,
  type BlastRadiusQueryResult,
  type FindingCategory,
  type FindingSeverity,
  type ReviewFinding
} from '../types/review.js';
import {
  extractSfcScriptPreservingLines,
  isLikelyMinifiedContent,
  maskSecrets,
  resolveSafeDirectory,
  safeResolveInside,
  toPosixPath
} from '../utils/platform.js';

export interface TaintTrackOptions {
  repoPath: string;
  files: string[];
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
  blastLookup?: (file: string) => BlastRadiusQueryResult | undefined;
}

interface SinkSpec {
  kind: string;
  severity: FindingSeverity;
  category: FindingCategory;
  cwe: string;
  regex: RegExp;
  recommendation: string;
}

const TAINT_SOURCE_RE =
  /\b(?:req\.(?:body|query|params)|request\.(?:args|form)|searchParams\.get|url\.searchParams|ctx\.request\.body|event\.body|c\.Query|c\.Param)\b|\b(?:req|request)\.(?:json|formData|text)\s*\(|\br\.URL\.Query\s*\(/;

const SANITIZER_RE =
  /\b(?:z\.[A-Za-z]+\([^)]*\)\.parse|safeParse|valibot|DOMPurify\.sanitize|escapeHtml|validator\.escape|resolveContainedPath|safeResolveInside)\b|\b(?:Number|parseInt|Boolean)\s*\(/;

const SINKS: SinkSpec[] = [
  {
    kind: 'Command Execution Sink',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-78',
    regex:
      /(?:^|[^A-Za-z0-9_$.]|\b(?:child_process|cp|os|subprocess|Runtime)\.)(?:execSync|exec|execFile|spawnSync|system|popen|getRuntime\(\)\.exec)\s*\(\s*([^)]+)\)/g,
    recommendation:
      'Avoid shell execution on user-derived values; use `execFile(bin, argsArray, { shell: false })` and strict allowlists.'
  },
  {
    kind: 'SQL Query Sink',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-89',
    regex: /\.(?:query|execute|executeQuery|executeUpdate|raw|\$queryRawUnsafe)\s*\(\s*(`[^`]*\$\{[^}]+\}[^`]*`|[^)]*\+[^)]+|f["'][^"']*\{[^}]+\}[^"']*["'])\)/g,
    recommendation: 'Use parameterized prepared statements (`?` / `$1`) instead of string interpolation.'
  },
  {
    kind: 'Dynamic Eval / Code Sink',
    severity: 'critical',
    category: 'security',
    cwe: 'CWE-94',
    regex: /(?<![.$\w])\b(?:eval|exec|new\s+Function)\s*\(\s*([^)]+)\)/g,
    recommendation: 'Remove `eval`/`new Function` on untrusted data; parse structured JSON or allowlisted actions.'
  },
  {
    kind: 'SSRF Fetch Sink',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-918',
    regex: /\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post)|http\.Get)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[,)]/g,
    recommendation: 'Validate external URLs against an explicit HTTPS hostname allowlist and reject private/loopback IP ranges.'
  },
  {
    kind: 'Filesystem Path Traversal Sink',
    severity: 'high',
    category: 'security',
    cwe: 'CWE-22',
    regex: /\b(?:fs\.(?:readFile|writeFile|createReadStream|rm|unlink)|os\.path\.join)\s*\([^)]*\)/g,
    recommendation: 'Canonicalize paths with `path.resolve` and verify containment inside the sanctioned root directory.'
  }
];

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function extractFunctionSnippet(content: string, node: AstNodeRecord): string {
  const lines = content.split(/\r?\n/);
  return lines.slice(Math.max(0, node.lineStart - 1), Math.min(lines.length, node.lineEnd)).join('\n');
}

function extractParamNames(signature?: string, firstLine?: string): string[] {
  const header = signature || firstLine || '';
  const openIdx = header.indexOf('(');
  const closeIdx = openIdx >= 0 ? header.indexOf(')', openIdx + 1) : -1;
  if (openIdx < 0 || closeIdx <= openIdx + 1) return [];
  return header
    .slice(openIdx + 1, closeIdx)
    .split(',')
    .map((p) => p.trim().split(/[:=\s]/)[0]?.replace(/^\.\.\./, '').trim() ?? '')
    .filter((p) => Boolean(p && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(p)));
}

function resolveCanonicalEdgeTarget(
  edge: AstEdgeRecord,
  fnByQualified: Map<string, AstNodeRecord>,
  fnByName: Map<string, AstNodeRecord>
): AstNodeRecord | undefined {
  if (edge.targetName.includes('::')) {
    const exact = fnByQualified.get(edge.targetName);
    if (exact) return exact;
    const bare = edge.targetName.split('::').pop() ?? edge.targetName;
    return fnByName.get(bare);
  }
  return fnByName.get(edge.targetName);
}

/**
 * Pillar 3: Multi-Hop Parameter-Aware Cross-File Dataflow Taint Tracker (`Source -> Hop 1..4 -> Sink`).
 * Propagates untrusted HTTP/CLI inputs across Controller -> Service -> Repository chains
 * across JS/TS, Python, Go, & Java while honoring schema/validator sanitizers.
 */
export async function runCrossFileTaintTracker(options: TaintTrackOptions): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const fileContents = new Map<string, string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (/(?:^|\/)(?:node_modules|dist|build|__tests__|tests?|e2e|benchmarks?|fixtures?)\/|(?:\.test\.|\.spec\.|_test\.)/i.test(posix)) {
      continue;
    }
    const ext = path.posix.extname(posix).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts', '.vue', '.svelte', '.astro', '.py', '.go', '.java'].includes(ext)) continue;
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 350_000) continue;
      const rawText = await fs.readFile(abs, 'utf8');
      const sfc = extractSfcScriptPreservingLines(posix, rawText);
      fileContents.set(posix, sfc?.hasScript ? sfc.projectedContent : rawText);
    } catch {
      continue;
    }
  }

  const fnByName = new Map<string, AstNodeRecord>();
  const fnByQualified = new Map<string, AstNodeRecord>();
  const resolver = new UnifiedModuleResolver({ repoPath: safeRoot, knownFiles: fileContents.keys() });
  const importedFilesBySource = new Map<string, Set<string>>();

  for (const n of options.nodes) {
    if ((n.kind === 'function' || n.kind === 'method') && n.name) {
      const cleanFile = toPosixPath(n.file);
      fnByQualified.set(`${cleanFile}::${n.name}`, n);
      if (!fnByName.has(n.name)) fnByName.set(n.name, n);
    }
  }

  const callsFromFile = new Map<string, AstEdgeRecord[]>();
  for (const e of options.edges) {
    const f = toPosixPath(e.file);
    if (e.kind === 'imports') {
      const resolvedTarget = resolver.resolve(f, e.targetName);
      if (resolvedTarget) {
        if (!importedFilesBySource.has(f)) importedFilesBySource.set(f, new Set());
        importedFilesBySource.get(f)!.add(resolvedTarget);
      }
      continue;
    }
    if (e.kind !== 'calls') continue;
    const list = callsFromFile.get(f) ?? [];
    list.push(e);
    callsFromFile.set(f, list);
  }

  const resolveEdgeForCaller = (callerFile: string, edge: AstEdgeRecord): AstNodeRecord | undefined => {
    const importedTargets = importedFilesBySource.get(callerFile);
    if (importedTargets && importedTargets.size > 0 && !edge.targetName.includes('::')) {
      for (const targetMod of importedTargets) {
        const hit = fnByQualified.get(`${targetMod}::${edge.targetName}`);
        if (hit) return hit;
      }
    }
    return resolveCanonicalEdgeTarget(edge, fnByQualified, fnByName);
  };

  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();

  for (const [srcFile, content] of fileContents.entries()) {
    if (!TAINT_SOURCE_RE.test(content)) continue;
    const lines = content.split(/\r?\n/);

    // Collect tainted variable names and track local sanitization
    const taintedVars = new Set<string>();
    const sanitizedVars = new Set<string>();
    let firstSourceStep = `${srcFile}:1 (Input Source)`;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const srcMatch = TAINT_SOURCE_RE.exec(line);
      if (srcMatch) {
        firstSourceStep = `${srcFile}:${i + 1} (${srcMatch[1]})`;
        const assign = /(?:const|let|var|final\s+[A-Za-z<>]+\s+)?(?:\{\s*([^}]+)\s*\}|([A-Za-z_][A-Za-z0-9_]*))\s*:?=\s*/.exec(line);
        if (assign?.[1]) {
          for (const part of assign[1].split(',')) {
            const name = part.split(':')[0]?.trim().split('=')[0]?.trim();
            if (name) taintedVars.add(name);
          }
        } else if (assign?.[2]) {
          taintedVars.add(assign[2]);
        }
      }
      if (SANITIZER_RE.test(line)) {
        const cleanAssign = /(?:const|let|var)\s+(?:\{\s*([^}]+)\s*\}|([A-Za-z_][A-Za-z0-9_]*))\s*=/.exec(line);
        if (cleanAssign?.[2]) {
          sanitizedVars.add(cleanAssign[2]);
          taintedVars.delete(cleanAssign[2]);
        }
      }
    }

    // 1. Intra-file sinks
    for (const sink of SINKS) {
      sink.regex.lastIndex = 0;
      for (const m of content.matchAll(sink.regex)) {
        const callExpr = m[0] ?? '';
        if (/shell\s*:\s*false/.test(callExpr) || SANITIZER_RE.test(callExpr)) continue;
        const usesDirectSource = TAINT_SOURCE_RE.test(callExpr);
        const matchedVar = Array.from(taintedVars).find((v) => !sanitizedVars.has(v) && new RegExp(`\\b${v}\\b`).test(callExpr));
        if (!usesDirectSource && !matchedVar) continue;

        const sinkLine = lineNumberAt(content, m.index ?? 0);
        const callPath = [
          firstSourceStep,
          ...(matchedVar ? [`${srcFile}:${sinkLine} (var ${matchedVar})`] : []),
          `${srcFile}:${sinkLine} (${sink.kind})`
        ];
        const key = `${srcFile}:${sinkLine}:${sink.cwe}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const blast = options.blastLookup?.(srcFile);
        findings.push({
          id: `taint-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
          severity: sink.severity,
          tier: mapSeverityToTier(sink.severity),
          confidence: 0.88,
          category: sink.category,
          title: `[CP-TAINT-${sink.cwe}] Tainted input reaches ${sink.kind}`,
          body: `Untrusted input flows through \`${callPath.join(' -> ')}\` without validation or parameterization.`,
          file: srcFile,
          line_start: sinkLine,
          line_end: sinkLine,
          source: 'ast',
          rule_id: `CP-TAINT-${sink.cwe}`,
          cwe: sink.cwe,
          reachability: 'external_reachable',
          call_path: callPath,
          blast_radius: {
            risk_score: Math.max(78, blast?.riskScore ?? 78),
            direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
            affected_tests: blast?.affectedTests ?? [],
            impacted_files: blast?.dependents ?? []
          },
          recommendation: sink.recommendation,
          evidence: maskSecrets(callExpr.slice(0, 220)),
          status: 'open'
        });
      }
    }

    // 2. Multi-hop BFS propagation (up to 4 hops across files & layers)
    interface TaintHopState {
      node: AstNodeRecord | null;
      file: string;
      lines: string[];
      activeVars: Set<string>;
      pathSteps: string[];
      depth: number;
    }

    const bfsQueue: TaintHopState[] = [];
    const visitedNodes = new Set<string>();

    for (const edge of callsFromFile.get(srcFile) ?? []) {
      const targetNode = resolveEdgeForCaller(srcFile, edge);
      if (!targetNode) continue;
      const targetFile = toPosixPath(targetNode.file);
      if (targetFile === srcFile) continue;
      const callLineText = lines[Math.max(0, edge.line - 1)] ?? '';
      const passedTaint =
        TAINT_SOURCE_RE.test(callLineText) ||
        Array.from(taintedVars).some((v) => !sanitizedVars.has(v) && new RegExp(`\\b${v}\\b`).test(callLineText));
      if (!passedTaint || SANITIZER_RE.test(callLineText)) continue;

      const targetContent = fileContents.get(targetFile);
      if (!targetContent) continue;
      const targetLines = targetContent.split(/\r?\n/);
      const params = extractParamNames(targetNode.signature, targetLines[targetNode.lineStart - 1]);
      const nextVars = new Set<string>(params.length > 0 ? params : Array.from(taintedVars));
      bfsQueue.push({
        node: targetNode,
        file: targetFile,
        lines: targetLines,
        activeVars: nextVars,
        pathSteps: [firstSourceStep, `${srcFile}:${edge.line} -> calls ${targetNode.name}()`],
        depth: 1
      });
    }

    while (bfsQueue.length > 0) {
      const cur = bfsQueue.shift()!;
      if (!cur.node || cur.depth > 4) continue;
      const visitKey = `${cur.file}::${cur.node.name}::${cur.node.lineStart}`;
      if (visitedNodes.has(visitKey)) continue;
      visitedNodes.add(visitKey);

      const fnContent = extractFunctionSnippet(cur.lines.join('\n'), cur.node);
      if (!fnContent) continue;

      // Track sanitized params inside callee
      const localVars = new Set(cur.activeVars);
      for (const fl of fnContent.split(/\r?\n/)) {
        const passAssign = /(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(fl);
        if (passAssign?.[1]) {
          if (SANITIZER_RE.test(fl)) {
            localVars.delete(passAssign[1]);
          } else if (Array.from(localVars).some((v) => new RegExp(`\\b${v}\\b`).test(fl))) {
            localVars.add(passAssign[1]);
          }
        }
      }

      // Check sinks inside current hop function
      for (const sink of SINKS) {
        sink.regex.lastIndex = 0;
        const sm = sink.regex.exec(fnContent);
        if (!sm || /shell\s*:\s*false/.test(sm[0] ?? '') || SANITIZER_RE.test(sm[0] ?? '')) continue;
        const callExpr = sm[0] ?? '';
        const argExpr = (sm[1] ?? callExpr).trim();
        if (!argExpr || /^['"][^$`{}]*['"]$/.test(argExpr)) continue;
        const varHit = Array.from(localVars).find((v) => new RegExp(`\\b${v}\\b`).test(callExpr));
        if (!varHit && localVars.size > 0) continue;

        const sinkLine = cur.node.lineStart + lineNumberAt(fnContent, sm.index) - 1;
        const callPath = [...cur.pathSteps, `${cur.file}:${sinkLine} (${sink.kind}${varHit ? ` via ${varHit}` : ''})`];
        const key = `${cur.file}:${sinkLine}:${sink.cwe}:hop`;
        if (seen.has(key)) continue;
        seen.add(key);

        const blast = options.blastLookup?.(cur.file);
        findings.push({
          id: `taint-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
          severity: sink.severity,
          tier: mapSeverityToTier(sink.severity),
          confidence: Math.max(0.75, 0.89 - (cur.depth - 1) * 0.04),
          category: sink.category,
          title: `[CP-TAINT-${sink.cwe}] ${cur.depth}-hop cross-file tainted flow into ${cur.node.name}()`,
          body: `Tainted data propagates across ${cur.depth} module hop(s): \`${callPath.join(' -> ')}\`.`,
          file: cur.file,
          line_start: sinkLine,
          line_end: sinkLine,
          symbol: cur.node.name,
          source: 'ast',
          rule_id: `CP-TAINT-${sink.cwe}`,
          cwe: sink.cwe,
          reachability: 'external_reachable',
          call_path: callPath,
          blast_radius: {
            risk_score: Math.max(82, blast?.riskScore ?? 82),
            direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
            affected_tests: blast?.affectedTests ?? [],
            impacted_files: Array.from(new Set([srcFile, cur.file, ...(blast?.dependents ?? [])]))
          },
          recommendation: sink.recommendation,
          evidence: maskSecrets(callExpr.slice(0, 220)),
          status: 'open'
        });
      }

      // Enqueue downstream hops triggered inside current function body
      if (cur.depth < 4) {
        for (const nextEdge of callsFromFile.get(cur.file) ?? []) {
          if (nextEdge.line < cur.node.lineStart || nextEdge.line > cur.node.lineEnd) continue;
          const nextTarget = resolveEdgeForCaller(cur.file, nextEdge);
          if (!nextTarget) continue;
          const nextFile = toPosixPath(nextTarget.file);
          const nextLineText = cur.lines[Math.max(0, nextEdge.line - 1)] ?? '';
          if (SANITIZER_RE.test(nextLineText)) continue;
          const carriesTaint = Array.from(localVars).some((v) => new RegExp(`\\b${v}\\b`).test(nextLineText));
          if (!carriesTaint) continue;
          const nextContent = fileContents.get(nextFile);
          if (!nextContent) continue;
          const nextLines = nextContent.split(/\r?\n/);
          const nextParams = extractParamNames(nextTarget.signature, nextLines[nextTarget.lineStart - 1]);
          bfsQueue.push({
            node: nextTarget,
            file: nextFile,
            lines: nextLines,
            activeVars: new Set(nextParams.length > 0 ? nextParams : Array.from(localVars)),
            pathSteps: [...cur.pathSteps, `${cur.file}:${nextEdge.line} -> calls ${nextTarget.name}()`],
            depth: cur.depth + 1
          });
        }
      }
    }
  }

  return findings;
}

export type PiiEntityKind =
  | 'EMAIL'
  | 'PHONE'
  | 'NATIONAL_ID'
  | 'PAYMENT_CARD'
  | 'IP_ADDRESS'
  | 'HEALTH_PHI'
  | 'TOKEN_CREDENTIAL'
  | 'PASSWORD'
  | 'ADDRESS';

export interface RopaFlowEdge {
  sourceFile: string;
  piiClass: PiiEntityKind;
  variable: string;
  sinkType: 'logger' | 'sentry' | 'localStorage' | 'url_query' | 'webhook' | 'analytics' | 'response_leak';
  line: number;
  regulations: string[];
}

export interface RopaDataFlowResult {
  findings: ReviewFinding[];
  edges: RopaFlowEdge[];
  sankey: {
    nodes: Array<{ name: string; category: 'source' | 'pii' | 'sink' }>;
    links: Array<{ source: string; target: string; value: number }>;
  };
}

const PII_CLASSIFIERS: Array<{ kind: PiiEntityKind; varRe: RegExp; regs: string[] }> = [
  { kind: 'NATIONAL_ID', varRe: /\b(?:ssn|socialSecurity|nationalId|national_id|iqama|passportNumber|taxId)\b/i, regs: ['GDPR Art. 9', 'Saudi PDPL Art. 11', 'CCPA'] },
  { kind: 'PAYMENT_CARD', varRe: /\b(?:cardNumber|card_number|pan|cvv|iban|bankAccount|routingNumber)\b/i, regs: ['PCI-DSS Req 3', 'GDPR Art. 32', 'Saudi PDPL'] },
  { kind: 'HEALTH_PHI', varRe: /\b(?:diagnosis|medicalRecord|patientId|patientName|healthStatus|prescription)\b/i, regs: ['HIPAA §164.312', 'GDPR Art. 9', 'Saudi PDPL'] },
  { kind: 'PASSWORD', varRe: /\b(?:password|userPassword|passwd|passcode|hashedPassword|rawPassword)\b/i, regs: ['GDPR Art. 32', 'Saudi PDPL', 'OWASP ASVS'] },
  { kind: 'TOKEN_CREDENTIAL', varRe: /\b(?:accessToken|refreshToken|authToken|sessionToken|resetToken|apiKey|idToken)\b/i, regs: ['GDPR Art. 32', 'OWASP ASVS', 'CWE-522'] },
  { kind: 'EMAIL', varRe: /\b(?:userEmail|customerEmail|emailAddress|email)\b/i, regs: ['GDPR Art. 5', 'Saudi PDPL', 'CCPA'] },
  { kind: 'PHONE', varRe: /\b(?:phoneNumber|phone_number|mobileNumber|phone)\b/i, regs: ['GDPR Art. 5', 'Saudi PDPL', 'CCPA'] },
  { kind: 'ADDRESS', varRe: /\b(?:streetAddress|homeAddress|billingAddress|shippingAddress|postalCode|zipCode)\b/i, regs: ['GDPR Art. 5', 'Saudi PDPL', 'CCPA'] },
  { kind: 'IP_ADDRESS', varRe: /\b(?:clientIp|remoteAddress|ipAddress|xForwardedFor)\b/i, regs: ['GDPR Art. 4', 'ePrivacy', 'Saudi PDPL'] }
];

const PII_UNSAFE_SINKS: Array<{
  type: RopaFlowEdge['sinkType'];
  sinkRe: RegExp;
  severity: FindingSeverity;
  recommendation: string;
}> = [
  {
    type: 'logger',
    sinkRe: /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug))\s*\(/i,
    severity: 'high',
    recommendation: 'Redact/hash PII fields via `redactSecrets()` or structured field allowlists before logging.'
  },
  {
    type: 'sentry',
    sinkRe: /\bSentry\.(?:captureException|captureMessage|setUser|setContext|withScope)\s*\(/i,
    severity: 'high',
    recommendation: 'Enable `sendDefaultPii: false` and scrub PII fields inside `beforeSend` before telemetry upload.'
  },
  {
    type: 'localStorage',
    sinkRe: /\b(?:localStorage|sessionStorage)\.setItem\s*\(/i,
    severity: 'medium',
    recommendation: 'Avoid persisting plaintext PII/PCI inside browser Web Storage exposed to XSS; keep sensitive attributes server-side.'
  },
  {
    type: 'url_query',
    sinkRe: /(?:\b(?:URLSearchParams|window\.location|location\.href|router\.push|redirect|searchParams\.set|params\.set)\b|`[^`]*\?[^`]*(?:email|phone|token|ssn|nationalId|password|address)[^`]*\$\{|['"][^'"]*[?&](?:email|phone|token|ssn|password)=['"]\s*\+)/i,
    severity: 'high',
    recommendation: 'Move PII parameters from query strings (leaked via browser history, Referer & proxy logs) into POST request bodies or opaque tokens.'
  },
  {
    type: 'analytics',
    sinkRe: /\b(?:gtag|mixpanel\.track|posthog\.capture|segment\.track|analytics\.track|plausible)\s*\(/i,
    severity: 'high',
    recommendation: 'Strip raw PII/identifiers before sending events to third-party analytics services.'
  },
  {
    type: 'response_leak',
    sinkRe: /\b(?:res\.json|reply\.send|Response\.json|NextResponse\.json)\s*\([^)]*\b(?:password|passwd|ssn|nationalId|iqama|cardNumber|cvv|accessToken|refreshToken)\b/i,
    severity: 'high',
    recommendation: 'Project explicit safe response DTO fields and never serialize raw credentials, passwords, or national IDs in HTTP responses.'
  },
  {
    type: 'webhook',
    sinkRe: /\b(?:fetch|axios\.post|webhook)\s*\(/i,
    severity: 'medium',
    recommendation: 'Verify Data Processing Agreement (DPA) & field minimization before forwarding PII to third-party webhooks.'
  }
];

/**
 * Privacy Engineering & Live PII Data-Flow / Record of Processing Activities (RoPA) (`B14`):
 * Traces PII entity classes from ingestion points into unsafe sinks, emitting structured
 * ECharts Sankey data + GDPR / Saudi PDPL / CCPA / ePrivacy findings.
 */
export async function buildRopaDataFlowMap(options: {
  repoPath: string;
  files: string[];
}): Promise<RopaDataFlowResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const edges: RopaFlowEdge[] = [];
  const seen = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (!/\.(?:ts|tsx|js|jsx|mjs|py|go)$/i.test(posix)) continue;
    if (/(?:^|\/)(?:__tests__|tests?|spec|e2e|benchmarks?)\/|\.(?:test|spec|min|d)\./i.test(posix)) continue;
    if (/(?:^|\/)(?:sast\/(?:builtin-rules|secret-registry|ast-queries|rule-packs)|audit\/(?:taint-tracker|extended-detectors|universal-domain-scanners|llm-security-scanner))\.ts$/i.test(posix)) continue;
    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size === 0 || st.size > 350_000) continue;
      content = await fs.readFile(abs, 'utf8');
      if (isLikelyMinifiedContent(content, posix)) continue;
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) continue;

      for (const sink of PII_UNSAFE_SINKS) {
        if (!sink.sinkRe.test(line)) continue;
        if (/(?:redact|maskSecrets|hashPii|sha256|sanitized)/i.test(line)) continue;
        // Skip benign `encodeURIComponent`? No — encoding still leaks PII in query strings & referer logs!
        // Only require explicit masking/hashing.
        for (const cls of PII_CLASSIFIERS) {
          const m = cls.varRe.exec(line);
          if (!m?.[0]) continue;
          const varName = m[0];
          const key = `${posix}:${i + 1}:${cls.kind}:${sink.type}`;
          if (seen.has(key)) continue;
          seen.add(key);

          edges.push({
            sourceFile: posix,
            piiClass: cls.kind,
            variable: varName,
            sinkType: sink.type,
            line: i + 1,
            regulations: cls.regs
          });

          findings.push({
            id: `pii-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
            severity: sink.severity,
            tier: mapSeverityToTier(sink.severity),
            confidence: 0.89,
            category: 'security',
            title: `[RoPA PII Flow] Unmasked ${cls.kind} ("${varName}") reaches ${sink.type} sink`,
            body: `Privacy data-flow tracer observed \`${varName}\` (${cls.kind}) reaching \`${sink.type}\` at \`${posix}:${i + 1}\` without redaction.\n\nApplicable regulations: ${cls.regs.join(', ')}.`,
            file: posix,
            line_start: i + 1,
            line_end: i + 1,
            source: 'ast',
            rule_id: `CP-PII-${cls.kind}`,
            cwe: 'CWE-359',
            compliance_tags: cls.regs,
            blast_radius: { risk_score: sink.severity === 'high' ? 80 : 58, direct_callers: [], affected_tests: [], impacted_files: [posix] },
            recommendation: sink.recommendation,
            evidence: maskSecrets(trimmed.slice(0, 180)),
            status: 'open'
          });
        }
      }
    }
  }

  const nodeMap = new Map<string, { name: string; category: 'source' | 'pii' | 'sink' }>();
  const linkCounts = new Map<string, { source: string; target: string; value: number }>();

  const addNode = (name: string, category: 'source' | 'pii' | 'sink') => {
    if (!nodeMap.has(name)) nodeMap.set(name, { name, category });
  };
  const addLink = (source: string, target: string) => {
    const k = `${source}-->${target}`;
    const existing = linkCounts.get(k);
    if (existing) existing.value++;
    else linkCounts.set(k, { source, target, value: 1 });
  };

  for (const e of edges) {
    const srcLabel = `File: ${e.sourceFile}`;
    const piiLabel = `PII: ${e.piiClass}`;
    const sinkLabel = `Sink: ${e.sinkType}`;
    addNode(srcLabel, 'source');
    addNode(piiLabel, 'pii');
    addNode(sinkLabel, 'sink');
    addLink(srcLabel, piiLabel);
    addLink(piiLabel, sinkLabel);
  }

  return {
    findings,
    edges,
    sankey: {
      nodes: Array.from(nodeMap.values()),
      links: Array.from(linkCounts.values())
    }
  };
}
