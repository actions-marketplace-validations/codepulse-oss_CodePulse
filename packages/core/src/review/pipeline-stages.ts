import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ByokAiClient,
  TokenBudgetExceededError,
  TokenBudgeter,
  estimateScanBudget,
  getProviderMaxBatchChars,
  parseRepairedJson,
  type AiProviderKind
} from '../ai/provider.js';
import { renderRepoPageRankMap, type RankedFileEntry } from '../graph/pagerank-map.js';
import {
  mapSeverityToTier,
  isDeepAuditDepth,
  type AstEdgeRecord,
  type AstNodeRecord,
  type AuditDepth,
  type BlastRadiusQueryResult,
  type FindingCategory,
  type FindingSeverity,
  type PipelineDiagnosticTraceEntry,
  type ReviewFinding,
  type ReviewMode
} from '../types/review.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { runCommand } from '../utils/process.js';
import { getFlightRecorder } from '../telemetry/flight-recorder.js';

export interface AgentToolCall {
  tool: string;
  file?: string;
  line_start?: number;
  line_end?: number;
  symbol?: string;
  query?: string;
}

export interface SliceSummaryDigest {
  name: string;
  domain: string;
  fileCount: number;
  files: string[];
  riskScore: number;
}

export interface SubBatchChunk {
  batchIndex: number;
  files: Array<{ file: string; snippet: string; tokens: number; chunkKey?: string; startLine?: number; endLine?: number }>;
  totalTokens: number;
}

export interface FileLineChunk {
  chunkKey: string;
  file: string;
  startLine: number;
  endLine: number;
  snippet: string;
  tokens: number;
}

/**
 * Split a full file cleanly into overlapping line windows (e.g., 250 lines with 20-line overlap)
 * and explicit `[Lnnnn]` prefixes so no code past char 10,000 is ever truncated.
 */
export function chunkFileWithLineWindows(
  relPath: string,
  rawContent: string,
  options: { windowLines?: number; overlapLines?: number; maxChunkChars?: number } = {}
): FileLineChunk[] {
  const posix = toPosixPath(relPath);
  const windowLines = Math.max(30, options.windowLines ?? 250);
  const overlapLines = Math.max(0, Math.min(windowLines - 10, options.overlapLines ?? 20));
  const maxChunkChars = Math.max(2500, options.maxChunkChars ?? 40_000);
  const step = Math.max(15, windowLines - overlapLines);
  const allLines = rawContent.split(/\r?\n/);

  if (allLines.length === 0) return [];
  const chunks: FileLineChunk[] = [];
  let startIdx = 0;
  while (startIdx < allLines.length) {
    let endIdx = Math.min(allLines.length, startIdx + windowLines);
    const buildWindow = (s: number, e: number) => {
      const sl = s + 1;
      const el = Math.max(sl, e);
      const numbered = allLines
        .slice(s, e)
        .map((line, i) => `[L${String(sl + i).padStart(4, '0')}] ${maskSecrets(line)}`)
        .join('\n');
      return {
        startLine: sl,
        endLine: el,
        snippet: `### ${posix} (lines ${sl}-${el}/${allLines.length})\n${numbered}`
      };
    };

    let win = buildWindow(startIdx, endIdx);
    // Shrink window dynamically if a long minified/dense file exceeds maxChunkChars (e.g., Pollinations 11.5k cap)
    while (win.snippet.length > maxChunkChars && endIdx - startIdx > 15) {
      endIdx = startIdx + Math.max(15, Math.floor((endIdx - startIdx) * 0.65));
      win = buildWindow(startIdx, endIdx);
    }
    if (win.snippet.length > maxChunkChars) {
      win.snippet = win.snippet.slice(0, maxChunkChars);
    }

    chunks.push({
      chunkKey: `${posix}:${win.startLine}-${win.endLine}`,
      file: posix,
      startLine: win.startLine,
      endLine: win.endLine,
      snippet: win.snippet,
      tokens: Math.max(80, TokenBudgeter.estimateTokens(win.snippet))
    });
    if (endIdx >= allLines.length) break;
    const nextStart = endIdx - overlapLines;
    startIdx = nextStart > startIdx ? nextStart : endIdx;
  }
  return chunks;
}

const SKIP_AI_FILE_RE =
  /(?:^|\/)(?:node_modules|dist|build|coverage|\.git|\.codepulse|vendor|release|__tests__|tests?|e2e)\/|\.(?:test|spec|min|d)\.[^.]+$|\.(?:wasm|png|jpe?g|gif|webp|ico|svg|woff2?|ttf|eot|pdf|zip|exe|dmg|AppImage|deb|rpm|lock|map|md|mdx|txt|rst|csv|tsv)$|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|LICENSE(?:\..*)?|CHANGELOG(?:\..*)?)$/i;

export function isEligibleAiSourceFile(filePath: string): boolean {
  const posix = toPosixPath(filePath);
  return !SKIP_AI_FILE_RE.test(posix);
}

export function extractJsonObjectSafe<T>(text: string): T | null {
  try {
    return parseRepairedJson<T>(text);
  } catch {
    const cleaned = text.trim().replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/i, '').trim();
    const start = cleaned.indexOf('{');
    const end = cleaned.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return parseRepairedJson<T>(cleaned.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

/**
 * Dynamically expand `TokenBudgeter` headroom for deep/comprehensive repository audits unless the user configured a custom cap.
 */
export function alignBudgetForScanMode(
  aiClient: ByokAiClient | undefined,
  options: {
    mode: ReviewMode;
    filesCount: number;
    auditDepth?: AuditDepth;
    explicitUserCap?: number;
  }
): void {
  if (!aiClient) return;
  const auditDepth = options.auditDepth ?? 'standard';
  const isDeepDepth = isDeepAuditDepth(auditDepth);
  const est = estimateScanBudget({
    filesCount: Math.max(1, options.filesCount),
    totalBytes: Math.max(4096, options.filesCount * (isDeepDepth ? 6800 : auditDepth === 'quick' ? 2600 : 4200)),
    mode: options.mode,
    provider: aiClient.config.provider,
    model: aiClient.config.model,
    fastModel: aiClient.config.fastModel,
    auditDepth
  });
  const isDeepMode =
    isDeepDepth ||
    options.mode === 'comprehensive' ||
    options.mode === 'ultrareview' ||
    options.mode === 'deep';
  const dynamicFloor =
    isDeepDepth
      ? Math.max(1_000_000, Math.round(est.estimatedTotalTokens * 1.6))
      : auditDepth === 'quick'
        ? Math.max(60_000, Math.round(est.estimatedTotalTokens * 1.05))
        : isDeepMode
          ? Math.max(350_000, Math.round(est.estimatedTotalTokens * 1.35))
          : Math.max(120_000, Math.round(est.estimatedTotalTokens * 1.15));
  aiClient.budgeter.adjustDynamicJobBudget(dynamicFloor, options.explicitUserCap);
}

/**
 * Partition all eligible files cleanly into token-budgeted AI sub-batches using full-file
 * overlapping line-window chunking (`[Lnnn]`), eliminating fixed character cutoffs.
 */
export async function partitionFilesIntoTokenBatches(
  repoPath: string,
  files: string[],
  rankedEntries: RankedFileEntry[],
  options: {
    targetBatchTokens?: number;
    maxFilesPerBatch?: number;
    maxBatchChars?: number;
    provider?: AiProviderKind;
    model?: string;
    auditDepth?: AuditDepth;
    windowLines?: number;
    overlapLines?: number;
  } = {}
): Promise<{ batches: SubBatchChunk[]; eligibleFilesCount: number; totalChunks: number }> {
  const auditDepth = options.auditDepth ?? 'standard';
  const isDeepDepth = isDeepAuditDepth(auditDepth);
  const providerCeiling = options.maxBatchChars ?? (options.provider ? getProviderMaxBatchChars(options.provider, options.model) : 48_000);
  // Reserve 2,300 chars headroom for system directives & JSON format wrapper
  const effectiveCodeBudgetChars = Math.max(2_400, providerCeiling - 2_300);
  const tokenCapFromChars = Math.max(1_800, Math.floor(effectiveCodeBudgetChars / 3.8));
  const targetBatchTokens = Math.min(
    tokenCapFromChars,
    options.targetBatchTokens ?? (isDeepDepth ? 9_500 : 11_500)
  );
  const maxFilesPerBatch = options.maxFilesPerBatch ?? (isDeepDepth ? 4 : auditDepth === 'quick' ? 12 : 9);
  const windowLines = options.windowLines ?? (providerCeiling <= 12_000 ? 110 : isDeepDepth ? 250 : auditDepth === 'quick' ? 180 : 320);
  const overlapLines = options.overlapLines ?? (providerCeiling <= 12_000 ? 12 : 20);

  const rankScore = new Map(rankedEntries.map((r) => [toPosixPath(r.file), r.normalizedScore]));
  const eligible = Array.from(new Set(files.map(toPosixPath)))
    .filter(isEligibleAiSourceFile)
    .sort((a, b) => (rankScore.get(b) ?? 0) - (rankScore.get(a) ?? 0) || a.localeCompare(b));

  const batches: SubBatchChunk[] = [];
  let currentFiles: Array<{
    file: string;
    snippet: string;
    tokens: number;
    chunkKey?: string;
    startLine?: number;
    endLine?: number;
  }> = [];
  let currentTokens = 0;
  let currentChars = 0;
  let totalChunks = 0;

  const safeRoot = resolveSafeDirectory(repoPath);
  for (const rel of eligible) {
    let raw = '';
    try {
      const abs = safeResolveInside(safeRoot, rel);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 850_000) continue;
      raw = await fs.readFile(abs, 'utf8');
      if (raw.includes('\0')) continue;
    } catch {
      continue;
    }

    const fileChunks = chunkFileWithLineWindows(rel, raw, {
      windowLines,
      overlapLines,
      maxChunkChars: effectiveCodeBudgetChars
    });
    for (const chunk of fileChunks) {
      totalChunks++;
      const chunkChars = chunk.snippet.length + 2;
      if (
        currentFiles.length > 0 &&
        (currentFiles.length >= maxFilesPerBatch ||
          currentTokens + chunk.tokens > targetBatchTokens ||
          currentChars + chunkChars > effectiveCodeBudgetChars)
      ) {
        batches.push({
          batchIndex: batches.length + 1,
          files: currentFiles,
          totalTokens: currentTokens
        });
        currentFiles = [];
        currentTokens = 0;
        currentChars = 0;
      }
      currentFiles.push({
        file: chunk.file,
        snippet: chunk.snippet,
        tokens: chunk.tokens,
        chunkKey: chunk.chunkKey,
        startLine: chunk.startLine,
        endLine: chunk.endLine
      });
      currentTokens += chunk.tokens;
      currentChars += chunkChars;
    }
  }

  if (currentFiles.length > 0) {
    batches.push({
      batchIndex: batches.length + 1,
      files: currentFiles,
      totalTokens: currentTokens
    });
  }

  return { batches, eligibleFilesCount: eligible.length, totalChunks };
}

/**
 * Shared read-only AST, file-line, SQL schema, and git history tool executor for Persona A and Agent 2 Verifier.
 */
export async function executeAgentReadOnlyTool(
  repoPath: string,
  nodes: AstNodeRecord[],
  edges: AstEdgeRecord[],
  toolCall: AgentToolCall
): Promise<string> {
  const safeRoot = resolveSafeDirectory(repoPath);
  try {
    if (toolCall.tool === 'read_file_lines' && toolCall.file) {
      const abs = safeResolveInside(safeRoot, toolCall.file);
      const raw = await fs.readFile(abs, 'utf8');
      const lines = raw.split(/\r?\n/);
      const start = Math.max(1, Number(toolCall.line_start ?? 1));
      const end = Math.min(lines.length, Math.max(start, Number(toolCall.line_end ?? start + 65)));
      return lines
        .slice(start - 1, end)
        .map((l, idx) => `${start + idx}: ${maskSecrets(l)}`)
        .join('\n');
    }
    if (toolCall.tool === 'get_symbol_definition' && toolCall.symbol) {
      const matches = nodes
        .filter((n) => n.name === toolCall.symbol || n.qualifiedName.includes(toolCall.symbol!))
        .slice(0, 8);
      return JSON.stringify(
        matches.map((m) => ({
          file: m.file,
          kind: m.kind,
          name: m.name,
          lineStart: m.lineStart,
          lineEnd: m.lineEnd,
          signature: m.signature
        }))
      );
    }
    if (toolCall.tool === 'find_callers' && toolCall.symbol) {
      const sym = toolCall.symbol;
      const callers = edges
        .filter((e) => {
          if (e.targetName === sym) return true;
          if (e.targetName.includes('::')) {
            const bare = e.targetName.split('::').pop();
            return bare === sym || e.targetName.endsWith(`::${sym}`);
          }
          return false;
        })
        .slice(0, 14);
      return JSON.stringify(callers.map((c) => ({ file: c.file, line: c.line, kind: c.kind })));
    }
    if (toolCall.tool === 'inspect_db_schema') {
      const tables = nodes.filter((n) => n.kind === 'sql_table');
      return JSON.stringify(tables.slice(0, 25).map((t) => ({ table: t.name, file: t.file, lineStart: t.lineStart })));
    }
    if (toolCall.tool === 'get_git_history') {
      const targetArgs = toolCall.file
        ? ['log', '--stat', '-n', '15', '--', toPosixPath(toolCall.file)]
        : ['log', '--stat', '-n', '25'];
      const hist = await runCommand('git', targetArgs, { cwd: safeRoot, timeoutMs: 8000 }).catch(() => ({
        exitCode: 1,
        stdout: '',
        stderr: ''
      }));
      return hist.exitCode === 0 && hist.stdout.trim()
        ? maskSecrets(hist.stdout.trim().slice(0, 4500))
        : 'Git commit history unavailable.';
    }
  } catch (err) {
    return `Tool error: ${(err as Error).message}`;
  }
  return 'Unsupported or incomplete tool call.';
}

/**
 * Stage 3: Global Cross-Module & Temporal Synthesis Pass.
 * Combines weighted PageRank Core Map, DB Schema, recent git commit churn (`git log --stat -n 25`),
 * all slice/bundle digests, and Stage 2 candidate summaries to uncover compound cross-module bugs & regressions.
 */
export async function runGlobalCrossModuleSynthesisPass(options: {
  aiClient: ByokAiClient;
  repoId: string;
  repoPath: string;
  repoName: string;
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
  sliceSummaries: SliceSummaryDigest[];
  candidates: ReviewFinding[];
  blastLookup: (file: string) => BlastRadiusQueryResult | undefined;
  signal?: AbortSignal;
  onDiagnosticTrace?: (entry: PipelineDiagnosticTraceEntry) => void;
}): Promise<{ findings: ReviewFinding[]; budgetWarning?: string; stoppedEarly?: boolean }> {
  const { aiClient, repoPath, repoName, nodes, edges, sliceSummaries, candidates, blastLookup, signal, onDiagnosticTrace } = options;
  if (!aiClient.isConfigured() || sliceSummaries.length === 0) {
    return { findings: [] };
  }

  const pageRankMap = renderRepoPageRankMap(nodes, edges, { maxFiles: 25, maxTokens: 2800 });
  const sqlTables = nodes
    .filter((n) => n.kind === 'sql_table')
    .map((t) => `${t.name} (${t.file}:${t.lineStart})`);
  const gitHistText = await executeAgentReadOnlyTool(repoPath, nodes, edges, { tool: 'get_git_history' });

  const DIGEST_PAGE_SIZE = 120;
  const totalPages = Math.max(1, Math.ceil(candidates.length / DIGEST_PAGE_SIZE));
  const out: ReviewFinding[] = [];
  const seenSynthKeys = new Set<string>();

  for (let pageIdx = 0; pageIdx < totalPages; pageIdx++) {
    const start = pageIdx * DIGEST_PAGE_SIZE;
    const candidatePage = candidates.slice(start, start + DIGEST_PAGE_SIZE);
    const digestPayload = {
      repository: repoName,
      digestPage: `${pageIdx + 1}/${totalPages}`,
      totalCandidateFindings: candidates.length,
      slices: sliceSummaries.map((s) => ({
        domain: s.domain,
        fileCount: s.fileCount,
        riskScore: s.riskScore,
        sampleFiles: s.files.slice(0, 8)
      })),
      sqlTables: pageIdx === 0 ? sqlTables : sqlTables.slice(0, 25),
      existingFindingsDigest: candidatePage.map((f) => ({
        severity: f.severity,
        category: f.category,
        file: f.file,
        line: f.line_start,
        title: f.title
      }))
    };

    try {
      const res = await aiClient.complete({
        systemPrompt: `You are the Stage 3 System-Wide Cross-Module & Temporal Synthesis Architect.
Analyze the condensed module map, Weighted PageRank hubs, SQL tables, recent git commit churn, and Stage 2 findings page ${pageIdx + 1}/${totalPages} to detect MULTI-HOP COMPOUND VULNERABILITIES and TEMPORAL REGRESSIONS across modules (e.g., auth middleware relaxation in module A leaving webhook/admin route in module B exposed, or recent migration drift breaking a downstream worker).
Only report real, concrete file coordinates from the repository map. Avoid duplicating findings already listed in existingFindingsDigest.
Return ONLY valid JSON: { "findings": [ { "severity": "critical|high|medium|low", "confidence": 0.0-1.0, "category": "security|auth|logic|finance|concurrency|migration-drift|architecture|reliability", "title": "...", "body": "...", "file": "exact/path", "line_start": 1, "line_end": 1, "recommendation": "..." } ] }`,
        userPrompt: `SUMMARY:\n${JSON.stringify(digestPayload, null, 2)}\n\nPAGERANK MAP:\n${pageRankMap.mapText}\n\nRECENT GIT CHURN:\n${gitHistText}`,
        jsonMode: true,
        temperature: 0.1,
        signal,
        onDiagnosticTrace: onDiagnosticTrace
          ? (ev) =>
              onDiagnosticTrace({
                timestamp: new Date().toISOString(),
                stage: 4,
                batch: pageIdx + 1,
                fileRange: `${sliceSummaries.length} slices (digest ${pageIdx + 1}/${totalPages})`,
                provider: ev.provider,
                model: ev.model,
                status: ev.status,
                payloadBytes: ev.payloadBytes,
                outcome: ev.outcome,
                detail: ev.detail
              })
          : undefined
      });

      const parsed = extractJsonObjectSafe<{ findings?: Array<Partial<ReviewFinding>> }>(res.text);
      for (const f of parsed?.findings ?? []) {
        if (!f.file || !f.title) continue;
        const file = toPosixPath(f.file);
        const lineStart = Math.max(1, Number(f.line_start ?? 1));
        const dedupeKey = `${file}:${lineStart}:${f.title.trim().toLowerCase()}`;
        if (seenSynthKeys.has(dedupeKey)) continue;
        seenSynthKeys.add(dedupeKey);
        const blast = blastLookup(file);
        out.push({
          id: `synth-${crypto.createHash('sha256').update(`${file}:${lineStart}:${f.title}`).digest('hex').slice(0, 10)}`,
          severity: (f.severity as FindingSeverity) ?? 'high',
          tier: mapSeverityToTier((f.severity as FindingSeverity) ?? 'high'),
          confidence: Math.max(0.65, Math.min(1, Number(f.confidence ?? 0.84))),
          category: (f.category as FindingCategory) ?? 'architecture',
          title: `[Cross-Module Synthesis] ${f.title}`,
          body: f.body ?? f.title,
          file,
          line_start: lineStart,
          line_end: Math.max(lineStart, Number(f.line_end ?? lineStart)),
          source: 'ai',
          blast_radius: {
            risk_score: blast?.riskScore ?? 55,
            direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
            affected_tests: blast?.affectedTests ?? [],
            impacted_files: blast?.dependents ?? []
          },
          recommendation: f.recommendation ?? 'Verify cross-module boundary and add integration tests.',
          status: 'open'
        });
      }
    } catch (err) {
      if (err instanceof TokenBudgetExceededError) {
        return { findings: out, budgetWarning: err.message, stoppedEarly: true };
      }
      // Continue remaining pages gracefully on transient failure
    }
  }
  return { findings: out };
}

export type DiscoveryPersona =
  | '2A_security_concurrency'
  | '2B_integrity_contracts'
  | '2A_2B_combined';

/**
 * Execute a Dual-Persona Stage-2 AI discovery pass (`2A` Security/SQL/Race/Taint,
 * `2B` Data-Integrity/Cache/Swallowed-Error/Business-Logic, or `2A_2B_combined` single-pass)
 * over a token-budgeted chunk batch with up to 4 read-only AST/SQL/git tool turns.
 */
export async function runPersonaDiscoveryBatch(options: {
  aiClient: ByokAiClient;
  persona: DiscoveryPersona;
  sliceDomain: string;
  batch: SubBatchChunk;
  totalBatches: number;
  repoPath: string;
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
  useAgentTools: boolean;
  maxToolTurns?: number;
  signal?: AbortSignal;
  blastLookup: (file: string) => BlastRadiusQueryResult | undefined;
  onDiagnosticTrace?: (entry: PipelineDiagnosticTraceEntry) => void;
}): Promise<{ findings: ReviewFinding[]; auditedFiles: string[] }> {
  const {
    aiClient,
    persona,
    sliceDomain,
    batch,
    totalBatches,
    repoPath,
    nodes,
    edges,
    useAgentTools,
    maxToolTurns = 4,
    signal,
    blastLookup,
    onDiagnosticTrace
  } = options;

  const batchBody = batch.files.map((x) => x.snippet).join('\n\n');
  const transcript: string[] = [];
  const effectiveTurns = useAgentTools ? Math.max(2, Math.min(5, maxToolTurns)) : 1;

  const focusDirective =
    persona === '2A_security_concurrency'
      ? 'Hunt ruthlessly for: SECURITY DEFINER RPC/SQL authorization gaps, cross-tenant RLS bypass, race conditions/TOCTOU, IDOR/BOLA, SQL/command/prompt injection, fail-open auth guards, SSRF, and cross-file tainted data flows.'
      : persona === '2B_integrity_contracts'
        ? 'Hunt ruthlessly for: swallowed `{ error }` SDK returns, empty Zod `z.object({})` request schemas, cache poisoning with partial/truncated lists, `.limit(N)` aggregation truncation, non-atomic multi-table writes, currency/negative-quantity precision errors, and migration drift.'
        : 'Hunt ruthlessly in ONE combined pass for: (A) Security/Auth/RLS bypass, TOCTOU/race conditions, IDOR/BOLA, SQL/command/prompt injection, fail-open auth, SSRF, cross-file taint; AND (B) Data/Financial integrity, swallowed errors, empty validation schemas, cache poisoning, truncated `.limit(N)` aggregation, non-atomic multi-table writes, migration drift.';

  const findings: ReviewFinding[] = [];
  const auditedFiles = new Set<string>();

  for (let turn = 0; turn < effectiveTurns; turn++) {
    const sysPrompt = `You are Stage 2 Discovery Agent (${persona}) auditing the "${sliceDomain}" slice (batch ${batch.batchIndex}/${totalBatches}).
Line numbers are marked explicitly with [Lnnnn] prefixes on every line — use exact line numbers.
${focusDirective}
${useAgentTools ? `Inspect cross-file callers, symbol definitions, DB schemas, or git history first via {"tool_calls":[{"tool":"find_callers"|"get_symbol_definition"|"read_file_lines"|"inspect_db_schema"|"get_git_history",...}],"findings":[]} before returning final JSON.` : ''}
Return ONLY valid JSON: { "findings": [ { "severity": "critical|high|medium|low", "confidence": 0.0-1.0, "category": "security|auth|logic|finance|concurrency|migration-drift|architecture|reliability|llm-security", "title": "...", "body": "...", "file": "exact/path", "line_start": 1, "line_end": 1, "symbol": "optionalSymbol", "recommendation": "...", "evidence": "exact code snippet" } ] }`;

    const firstFile = batch.files[0]?.file ?? sliceDomain;
    const lastFile = batch.files[batch.files.length - 1]?.file ?? firstFile;
    const fileRange = firstFile === lastFile ? firstFile : `${firstFile} .. ${lastFile} (${batch.files.length})`;
    const aiRes = await aiClient.complete({
      systemPrompt: sysPrompt,
      userPrompt: transcript.length > 0 ? `${batchBody}\n\nTOOL_RESULTS:\n${transcript.join('\n')}` : batchBody,
      jsonMode: true,
      temperature: 0.1,
      signal,
      onDiagnosticTrace: onDiagnosticTrace
        ? (ev) =>
            onDiagnosticTrace({
              timestamp: new Date().toISOString(),
              stage: persona === '2A_security_concurrency' ? 2 : 3,
              batch: batch.batchIndex,
              fileRange,
              provider: ev.provider,
              model: ev.model,
              status: ev.status,
              payloadBytes: ev.payloadBytes,
              outcome: ev.outcome,
              detail: ev.detail
            })
        : undefined
    });

    const parsedTurn = extractJsonObjectSafe<{
      tool_calls?: AgentToolCall[];
      findings?: Array<Partial<ReviewFinding>>;
    }>(aiRes.text);

    if (useAgentTools && parsedTurn?.tool_calls && parsedTurn.tool_calls.length > 0 && turn < effectiveTurns - 1) {
      for (const tc of parsedTurn.tool_calls.slice(0, 4)) {
        const out = await executeAgentReadOnlyTool(repoPath, nodes, edges, tc);
        transcript.push(`TOOL(${tc.tool} ${tc.file || tc.symbol || ''}):\n${out.slice(0, 3200)}`);
      }
      continue;
    }

    for (const f of parsedTurn?.findings ?? []) {
      if (!f.file || !f.title) continue;
      const file = toPosixPath(f.file);
      const blast = blastLookup(file);
      findings.push({
        id: `main-ai-${crypto.createHash('sha256').update(`${persona}:${file}:${f.line_start}:${f.title}`).digest('hex').slice(0, 10)}`,
        severity: (f.severity as FindingSeverity) ?? 'medium',
        tier: mapSeverityToTier((f.severity as FindingSeverity) ?? 'medium'),
        confidence: Number(f.confidence ?? 0.8),
        category: (f.category as FindingCategory) ?? 'logic',
        title: f.title,
        body: f.body ?? f.title,
        file,
        line_start: Math.max(1, Number(f.line_start ?? 1)),
        line_end: Math.max(1, Number(f.line_end ?? f.line_start ?? 1)),
        symbol: f.symbol,
        source: 'ai',
        blast_radius: {
          risk_score: blast?.riskScore ?? 45,
          direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
          affected_tests: blast?.affectedTests ?? [],
          impacted_files: blast?.dependents ?? []
        },
        recommendation: f.recommendation ?? 'Review and fix.',
        evidence: f.evidence,
        status: 'open'
      });
    }
    for (const fEntry of batch.files) auditedFiles.add(fEntry.file);
    break;
  }

  return { findings, auditedFiles: Array.from(auditedFiles) };
}

/**
 * Stage 4: Independent Tool-Using Verifier Agent (Persona B Skeptic).
 * Verifies ALL priority candidate findings in chunked batches of 25 (no 30-item truncation cap!),
 * using real read-only AST, DB schema, and git tools.
 */
export async function runIndependentVerifierStage(options: {
  aiClient: ByokAiClient;
  repoPath: string;
  nodes: AstNodeRecord[];
  edges: AstEdgeRecord[];
  candidates: ReviewFinding[];
  contextSummary?: string;
  batchSize?: number;
  useAgentTools?: boolean;
  skipDeterministicAstOnRateLimit?: boolean;
  signal?: AbortSignal;
  onDiagnosticTrace?: (entry: PipelineDiagnosticTraceEntry) => void;
}): Promise<{
  verifiedFindings: ReviewFinding[];
  verifiedCount: number;
  contestedCount: number;
  refutedCount: number;
  failedBatches: number;
  verifierError?: string;
  budgetWarning?: string;
  stoppedEarly?: boolean;
}> {
  const {
    aiClient,
    repoPath,
    nodes,
    edges,
    candidates,
    contextSummary = '',
    batchSize = 25,
    useAgentTools = true,
    skipDeterministicAstOnRateLimit = false,
    signal,
    onDiagnosticTrace
  } = options;
  if (!aiClient.isConfigured() || candidates.length === 0) {
    return {
      verifiedFindings: candidates,
      verifiedCount: 0,
      contestedCount: 0,
      refutedCount: 0,
      failedBatches: 0
    };
  }

  const sortedForVerify = [...candidates].sort((a, b) => {
    const aiDiff = (b.source === 'ai' || b.source === 'debate' || b.source === 'ultrareview' ? 1 : 0) -
      (a.source === 'ai' || a.source === 'debate' || a.source === 'ultrareview' ? 1 : 0);
    if (aiDiff !== 0) return aiDiff;
    const rank: Record<FindingSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    return rank[b.severity] - rank[a.severity];
  });

  const verifierSystem = `You are Stage 5 Adversarial Defense Counsel (Independent Verifier Agent-2).
Your mission is to TRY TO DISPROVE every candidate finding against real source code, AST callers, sanitizers, DB RLS policies, and route auth guards.
Never inflate theoretical Defense-in-Depth hardening (missing headers/HSTS without an active exploit path) to critical or high.
Assign one of 4 verdicts:
- "agreed" (CONFIRMED): grounded, exploitable or real production defect with no blocking mitigation.
- "primitives" (PRIMITIVE): partial weakness/missing check not exploitable alone, but dangerous if chained with another primitive.
- "contested" (NEEDS_VALIDATION): plausible risk requiring runtime/environment confirmation.
- "refuted_ids" (REFUTED): false positive disproven by code/sanitizers/guards.
${useAgentTools ? `You have up to 3 read-only tool turns:
- To inspect files/callers first: { "tool_calls": [ { "tool": "read_file_lines"|"find_callers"|"get_symbol_definition"|"inspect_db_schema"|"get_git_history", "file": "...", "line_start": 1, "line_end": 65, "symbol": "..." } ], "agreed": [], "primitives": [], "contested": [], "refuted_ids": [] }
- When ready with final proof: return ONLY valid JSON:` : 'Return ONLY valid JSON with zero prose:'}
{
  "agreed": [ { "id": "optional_id", "file": "...", "line_start": 1, "title": "...", "severity": "critical|high|medium|low", "confidence": 0.9, "category": "...", "body": "...", "recommendation": "...", "reviewer_argument": "...", "skeptic_argument": "...", "resolution_note": "Verified against file/callers" } ],
  "primitives": [ { "id": "optional_id", "file": "...", "line_start": 1, "title": "...", "severity": "medium|low", "confidence": 0.72, "category": "...", "body": "...", "recommendation": "...", "resolution_note": "Partial primitive" } ],
  "contested": [ { "id": "optional_id", "file": "...", "line_start": 1, "title": "...", "severity": "medium|low|high|critical", "confidence": 0.65, "category": "...", "body": "...", "recommendation": "...", "reviewer_argument": "...", "skeptic_argument": "...", "resolution_note": "..." } ],
  "refuted_ids": ["exact_finding_id_if_false_positive"],
  "refuted_count": 0
}`;

  const effectiveBatchSize = Math.max(5, Math.min(40, batchSize));
  const reconciledAll: ReviewFinding[] = [];
  let verifiedCount = 0;
  let contestedCount = 0;
  let refutedCount = 0;
  let failedBatches = 0;
  let verifierError: string | undefined;
  let budgetWarning: string | undefined;
  let stoppedEarly = false;
  const maxTurns = useAgentTools ? 3 : 2;
  const hasAiCandidates = sortedForVerify.some(
    (f) => f.source === 'ai' || f.source === 'debate' || f.source === 'ultrareview'
  );

  for (let offset = 0; offset < sortedForVerify.length; offset += effectiveBatchSize) {
    if (signal?.aborted) {
      stoppedEarly = true;
      reconciledAll.push(...sortedForVerify.slice(offset));
      break;
    }
    const batchIdx = Math.floor(offset / effectiveBatchSize) + 1;
    const chunk = sortedForVerify.slice(offset, offset + effectiveBatchSize);

    // On slow rate-limited free endpoints, skip redundant AI verification ONLY for secondary
    // deterministic SAST/AST batches when AI findings already received verification passes.
    if (
      skipDeterministicAstOnRateLimit &&
      hasAiCandidates &&
      chunk.every((f) => f.source === 'sast' || f.source === 'ast' || f.source === 'hybrid')
    ) {
      reconciledAll.push(...chunk);
      continue;
    }

    const executeBatchAttempt = async (items: ReviewFinding[], attemptLabel: string) => {
      const compactCandidates = items.map((f) => ({
        id: f.id,
        severity: f.severity,
        confidence: f.confidence,
        category: f.category,
        source: f.source,
        file: f.file,
        line_start: f.line_start,
        line_end: f.line_end,
        symbol: f.symbol,
        title: f.title,
        body: f.body.slice(0, 500),
        recommendation: f.recommendation,
        evidence: f.evidence?.slice(0, 300)
      }));
      const transcript: string[] = [];
      let strictJsonRetryUsed = false;
      for (let turn = 0; turn < maxTurns; turn++) {
        const userPrompt = [
          `CANDIDATE FINDINGS TO VERIFY (${attemptLabel}, ${compactCandidates.length} items):`,
          JSON.stringify(compactCandidates, null, 2),
          contextSummary ? `\nCONTEXT DIGEST:\n${contextSummary.slice(0, 6000)}` : '',
          transcript.length > 0 ? `\nVERIFIER TOOL OBSERVATIONS:\n${transcript.join('\n\n')}` : '',
          strictJsonRetryUsed ? '\nCRITICAL: Your previous output was not parseable JSON. Reply with ONLY valid JSON matching the schema.' : ''
        ]
          .filter(Boolean)
          .join('\n');

        const res = await aiClient.complete({
          systemPrompt: `${verifierSystem}\n(Agent-2 Turn ${turn + 1}/${maxTurns})`,
          userPrompt,
          temperature: 0.1,
          jsonMode: true,
          signal,
          onDiagnosticTrace: onDiagnosticTrace
            ? (ev) =>
                onDiagnosticTrace({
                  timestamp: new Date().toISOString(),
                  stage: 5,
                  batch: batchIdx,
                  fileRange: `${items.length} candidate(s)`,
                  provider: ev.provider,
                  model: ev.model,
                  status: ev.status,
                  payloadBytes: ev.payloadBytes,
                  outcome: ev.outcome,
                  detail: ev.detail
                })
            : undefined
        });

        const parsed = extractJsonObjectSafe<{
          tool_calls?: AgentToolCall[];
          agreed?: Array<Partial<ReviewFinding> & { id?: string; reviewer_argument?: string; skeptic_argument?: string; resolution_note?: string }>;
          primitives?: Array<Partial<ReviewFinding> & { id?: string; resolution_note?: string }>;
          contested?: Array<Partial<ReviewFinding> & { id?: string; reviewer_argument?: string; skeptic_argument?: string; resolution_note?: string }>;
          refuted_ids?: string[];
          refuted_count?: number;
        }>(res.text);

        if (useAgentTools && parsed?.tool_calls && parsed.tool_calls.length > 0 && turn < maxTurns - 1) {
          for (const tc of parsed.tool_calls.slice(0, 4)) {
            const out = await executeAgentReadOnlyTool(repoPath, nodes, edges, tc);
            transcript.push(`TOOL(${tc.tool} ${tc.file || tc.symbol || ''}):\n${out.slice(0, 3200)}`);
          }
          continue;
        }
        if (!parsed && !strictJsonRetryUsed && turn < maxTurns - 1) {
          strictJsonRetryUsed = true;
          continue;
        }
        return parsed;
      }
      return null;
    };

    let verdictObj: {
      agreed?: Array<Partial<ReviewFinding> & { id?: string; reviewer_argument?: string; skeptic_argument?: string; resolution_note?: string }>;
      primitives?: Array<Partial<ReviewFinding> & { id?: string; resolution_note?: string }>;
      contested?: Array<Partial<ReviewFinding> & { id?: string; reviewer_argument?: string; skeptic_argument?: string; resolution_note?: string }>;
      refuted_ids?: string[];
      refuted_count?: number;
    } | null = null;
    const batchLabel = `Batch ${batchIdx}/${Math.ceil(sortedForVerify.length / effectiveBatchSize)}`;

    try {
      verdictObj = await executeBatchAttempt(chunk, batchLabel);
    } catch (err) {
      if (err instanceof TokenBudgetExceededError) {
        budgetWarning = err.message;
        stoppedEarly = true;
        reconciledAll.push(...sortedForVerify.slice(offset).map((f) => ({ ...f, verificationStatus: f.verificationStatus ?? 'unverified' })));
        break;
      }
      // Adaptive half-batch recovery when a large batch fails due to timeout/rate-limit/transient breaker error
      const isAbort = (err as Error)?.name === 'AbortError' || signal?.aborted;
      if (!isAbort && chunk.length > 6) {
        try {
          const jitterMs = 300 + Math.floor(Math.random() * 400);
          await new Promise((r) => setTimeout(r, jitterMs));
          const mid = Math.ceil(chunk.length / 2);
          const left = await executeBatchAttempt(chunk.slice(0, mid), `${batchLabel}a`);
          const right = await executeBatchAttempt(chunk.slice(mid), `${batchLabel}b`);
          if (left || right) {
            verdictObj = {
              agreed: [...(left?.agreed ?? []), ...(right?.agreed ?? [])],
              primitives: [...(left?.primitives ?? []), ...(right?.primitives ?? [])],
              contested: [...(left?.contested ?? []), ...(right?.contested ?? [])],
              refuted_ids: [...(left?.refuted_ids ?? []), ...(right?.refuted_ids ?? [])],
              refuted_count: Number(left?.refuted_count ?? 0) + Number(right?.refuted_count ?? 0)
            };
          }
        } catch (retryErr) {
          err = retryErr;
        }
      }
      if (!verdictObj) {
        failedBatches++;
        verifierError = (err as Error).message.slice(0, 240);
        getFlightRecorder().record({
          level: 'warn',
          source: 'ai',
          event: 'verifier.batch_error',
          message: `Stage 5 Agent-2 verifier batch ${batchIdx} failed: ${verifierError}`,
          detail: { batch: batchIdx, candidates: chunk.length }
        });
        onDiagnosticTrace?.({
          timestamp: new Date().toISOString(),
          stage: 5,
          batch: batchIdx,
          fileRange: `${chunk.length} candidate(s)`,
          provider: aiClient.config.provider,
          model: aiClient.config.model,
          outcome: 'error',
          detail: verifierError
        });
        reconciledAll.push(
          ...chunk.map((f) => ({
            ...f,
            verificationStatus: f.verificationStatus ?? ('unverified' as const)
          }))
        );
        continue;
      }
    }

    if (!verdictObj) {
      failedBatches++;
      verifierError = `Agent-2 verifier batch ${batchIdx} returned unparseable JSON`;
      getFlightRecorder().record({
        level: 'warn',
        source: 'ai',
        event: 'verifier.parse_error',
        message: verifierError,
        detail: { batch: batchIdx, candidates: chunk.length }
      });
      onDiagnosticTrace?.({
        timestamp: new Date().toISOString(),
        stage: 5,
        batch: batchIdx,
        fileRange: `${chunk.length} candidate(s)`,
        provider: aiClient.config.provider,
        model: aiClient.config.model,
        outcome: 'error',
        detail: verifierError
      });
      reconciledAll.push(
        ...chunk.map((f) => ({
          ...f,
          verificationStatus: f.verificationStatus ?? ('unverified' as const)
        }))
      );
      continue;
    }

    const byId = new Map(chunk.map((f) => [f.id, f]));
    const refutedSet = new Set(verdictObj.refuted_ids ?? []);
    const handledIds = new Set<string>(refutedSet);

    const matchExisting = (item: Partial<ReviewFinding> & { id?: string }): ReviewFinding | undefined => {
      if (item.id && byId.has(item.id)) return byId.get(item.id);
      if (item.file && item.title) {
        const fNorm = toPosixPath(item.file);
        const exact = chunk.find((x) => x.file === fNorm && x.title === item.title);
        if (exact) return exact;
      }
      if (item.file && item.line_start !== undefined) {
        const fNorm = toPosixPath(item.file);
        const ln = Number(item.line_start);
        if (Number.isFinite(ln)) {
          const fuzzy = chunk.find((x) => !handledIds.has(x.id) && x.file === fNorm && Math.abs(x.line_start - ln) <= 3);
          if (fuzzy) return fuzzy;
        }
      }
      return undefined;
    };

    for (const item of verdictObj.agreed ?? []) {
      const base = matchExisting(item);
      if (base) handledIds.add(base.id);
      verifiedCount++;
      const file = toPosixPath(item.file ?? base?.file ?? 'unknown');
      reconciledAll.push({
        ...(base ?? {
          id: `v2-${crypto.createHash('sha256').update(`${file}:${item.line_start ?? 1}:${item.title ?? ''}`).digest('hex').slice(0, 10)}`,
          severity: (item.severity as FindingSeverity) ?? 'medium',
          tier: mapSeverityToTier((item.severity as FindingSeverity) ?? 'medium'),
          confidence: Number(item.confidence ?? 0.88),
          category: (item.category as FindingCategory) ?? 'logic',
          title: String(item.title ?? 'Verified finding'),
          body: String(item.body ?? item.title ?? 'Verified by Agent-2'),
          file,
          line_start: Math.max(1, Number(item.line_start ?? 1)),
          line_end: Math.max(1, Number(item.line_end ?? item.line_start ?? 1)),
          source: 'debate',
          blast_radius: { risk_score: 40, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: String(item.recommendation ?? 'Fix verified issue.'),
          status: 'open' as const
        }),
        corroborated_by: Array.from(new Set([...(base?.corroborated_by ?? ['agent-1']), 'agent-2'])),
        verificationStatus: 'ai_verified',
        debate: {
          status: 'agreed',
          reviewer_argument: item.reviewer_argument ?? 'Flagged during Stage 2/3 deep discovery.',
          skeptic_argument: item.skeptic_argument ?? 'Independently checked referenced code and callers.',
          resolution_note: `✓ Verified by Agent-2: ${item.resolution_note ?? 'Confirmed grounded in repository code.'}`
        }
      });
    }

    for (const item of verdictObj.primitives ?? []) {
      const base = matchExisting(item);
      if (base) handledIds.add(base.id);
      const file = toPosixPath(item.file ?? base?.file ?? 'unknown');
      const sev: FindingSeverity = item.severity === 'low' ? 'low' : 'medium';
      reconciledAll.push({
        ...(base ?? {
          id: `p2-${crypto.createHash('sha256').update(`${file}:${item.line_start ?? 1}:${item.title ?? ''}`).digest('hex').slice(0, 10)}`,
          severity: sev,
          tier: mapSeverityToTier(sev),
          confidence: Number(item.confidence ?? 0.72),
          category: (item.category as FindingCategory) ?? 'security',
          title: String(item.title ?? 'Security primitive'),
          body: String(item.body ?? item.title ?? 'Partial primitive flagged by Agent-2'),
          file,
          line_start: Math.max(1, Number(item.line_start ?? 1)),
          line_end: Math.max(1, Number(item.line_end ?? item.line_start ?? 1)),
          source: 'debate',
          blast_radius: { risk_score: 35, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: String(item.recommendation ?? 'Harden primitive to prevent attack-chain composition.'),
          status: 'open' as const
        }),
        severity: base && base.severity === 'low' ? 'low' : sev,
        tier: mapSeverityToTier(base && base.severity === 'low' ? 'low' : sev),
        rule_id: base?.rule_id || 'CP-PRIMITIVE',
        verificationStatus: 'unverified',
        debate: {
          status: 'contested',
          reviewer_argument: 'Identified partial weakness / primitive.',
          skeptic_argument: 'Not exploitable standalone; monitored for attack-chain promotion.',
          resolution_note: `PRIMITIVE: ${item.resolution_note ?? 'Eligible for multi-primitive attack-chain correlation.'}`
        }
      });
    }

    for (const item of verdictObj.contested ?? []) {
      const base = matchExisting(item);
      if (base) handledIds.add(base.id);
      contestedCount++;
      const file = toPosixPath(item.file ?? base?.file ?? 'unknown');
      reconciledAll.push({
        ...(base ?? {
          id: `c2-${crypto.createHash('sha256').update(`${file}:${item.line_start ?? 1}:${item.title ?? ''}`).digest('hex').slice(0, 10)}`,
          severity: (item.severity as FindingSeverity) ?? 'medium',
          tier: mapSeverityToTier((item.severity as FindingSeverity) ?? 'medium'),
          confidence: Number(item.confidence ?? 0.65),
          category: (item.category as FindingCategory) ?? 'logic',
          title: String(item.title ?? 'Contested finding'),
          body: String(item.body ?? item.title ?? 'Contested by Agent-2'),
          file,
          line_start: Math.max(1, Number(item.line_start ?? 1)),
          line_end: Math.max(1, Number(item.line_end ?? item.line_start ?? 1)),
          source: 'debate',
          blast_radius: { risk_score: 30, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: String(item.recommendation ?? 'Inspect runtime conditions.'),
          status: 'open' as const
        }),
        verificationStatus: 'contested',
        debate: {
          status: 'contested',
          reviewer_argument: item.reviewer_argument ?? 'Candidate risk detected.',
          skeptic_argument: item.skeptic_argument ?? 'Mitigation or precondition may exist upstream.',
          resolution_note: item.resolution_note ?? 'Requires human confirmation.'
        }
      });
    }

    // Deterministic SAST/AST/OSV & corroborated Hybrid findings NOT explicitly refuted remain protected
    for (const f of chunk) {
      if (handledIds.has(f.id)) continue;
      if (f.source === 'sast' || f.source === 'ast' || f.source === 'hybrid') {
        reconciledAll.push(f);
      }
    }

    const droppedUnmentionedAi = chunk.filter(
      (f) => !handledIds.has(f.id) && f.source !== 'sast' && f.source !== 'ast' && f.source !== 'hybrid'
    ).length;
    refutedCount += Math.max(Number(verdictObj.refuted_count ?? 0), refutedSet.size + droppedUnmentionedAi);
  }

  const capped = enforceDefenseInDepthCeiling(reconciledAll);
  const chained = combineAttackChainPrimitives(capped, edges);

  return {
    verifiedFindings: chained,
    verifiedCount,
    contestedCount,
    refutedCount,
    failedBatches,
    ...(verifierError ? { verifierError } : {}),
    ...(budgetWarning ? { budgetWarning } : {}),
    ...(stoppedEarly ? { stoppedEarly } : {})
  };
}

/**
 * Cap pure Defense-in-Depth hardening suggestions (missing HSTS/headers/CSP without
 * a concrete exploit path) at `medium` so they never inflate to `critical` or `high`.
 */
export function enforceDefenseInDepthCeiling(findings: ReviewFinding[]): ReviewFinding[] {
  const DEFENSE_IN_DEPTH_RE = /\b(?:missing\s+(?:hsts|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|corp|coop|csp|sri|security\s+headers?)|server\s+header\s+version|x-powered-by|autocomplete\s+attribute)\b/i;
  return findings.map((f) => {
    const isDid = DEFENSE_IN_DEPTH_RE.test(`${f.title} ${f.rule_id || ''}`) && !/sql|xss|ssrf|rce|idor|bola|bypass|leak|secret|token/i.test(f.title);
    if (isDid && (f.severity === 'critical' || f.severity === 'high')) {
      return {
        ...f,
        severity: 'medium',
        tier: mapSeverityToTier('medium')
      };
    }
    return f;
  });
}

const PRIMITIVE_SIGNALS: Array<{ label: string; re: RegExp }> = [
  { label: 'weak_token', re: /\b(?:math\.random|predictable|weak\s*(?:token|secret|random)|nonce|reset\s*code)\b/i },
  { label: 'open_redirect', re: /\b(?:open\s*redirect|unvalidated\s*redirect)\b/i },
  { label: 'token_in_query', re: /\b(?:token|jwt|session|email|api[_-]?key)\b.*\b(?:url_query|query\s*string|searchparams)\b/i },
  { label: 'missing_auth', re: /\b(?:unauth|missing\s*auth|no\s*auth|idor|bola|ownership)\b/i },
  { label: 'csrf_or_cors', re: /\b(?:csrf|cors.*wildcard|null\s*origin)\b/i },
  { label: 'info_leak', re: /\b(?:info\s*leak|disclosure|stack\s*trace|user\s*enum|metadata|debug\s*endpoint)\b/i }
];

/**
 * Layer 2 Attack-Chain Combiner:
 * When 2+ partial/primitive findings share the same file or sit within the same reachable
 * module neighborhood, synthesize a promoted `critical` Attack-Chain Finding (`CP-CHAIN-*`).
 */
export function combineAttackChainPrimitives(
  findings: ReviewFinding[],
  edges: AstEdgeRecord[] = []
): ReviewFinding[] {
  const candidates = findings.filter(
    (f) =>
      f.rule_id !== 'CP-CHAIN-COMPOSED' &&
      (f.rule_id === 'CP-PRIMITIVE' ||
        f.debate?.resolution_note?.startsWith('PRIMITIVE:') ||
        f.severity === 'medium' ||
        f.severity === 'low')
  );
  if (candidates.length < 2) return findings;

  const tagged = candidates
    .map((f) => {
      const hay = `${f.title} ${f.body} ${f.rule_id || ''}`;
      const sig = PRIMITIVE_SIGNALS.find((s) => s.re.test(hay));
      return sig ? { finding: f, signal: sig.label } : null;
    })
    .filter((x): x is { finding: ReviewFinding; signal: string } => Boolean(x));

  if (tagged.length < 2) return findings;

  // Build undirected file adjacency from AST call edges (1-hop)
  const fileAdj = new Map<string, Set<string>>();
  for (const e of edges) {
    const a = toPosixPath(e.file);
    const b = toPosixPath((e.targetName || '').split(':')[0] || '');
    if (!a || !b || a === b) continue;
    const sa = fileAdj.get(a) ?? new Set<string>();
    sa.add(b);
    fileAdj.set(a, sa);
    const sb = fileAdj.get(b) ?? new Set<string>();
    sb.add(a);
    fileAdj.set(b, sb);
  }

  const promoted: ReviewFinding[] = [];
  const usedPairs = new Set<string>();
  const chainablePairs = new Set([
    'info_leak+weak_token',
    'open_redirect+token_in_query',
    'missing_auth+info_leak',
    'missing_auth+weak_token',
    'csrf_or_cors+token_in_query',
    'csrf_or_cors+info_leak'
  ]);

  for (let i = 0; i < tagged.length; i++) {
    for (let j = i + 1; j < tagged.length; j++) {
      const a = tagged[i]!;
      const b = tagged[j]!;
      if (a.signal === b.signal) continue;
      const pairSig = [a.signal, b.signal].sort().join('+');
      if (!chainablePairs.has(pairSig)) continue;
      const sameFile = a.finding.file === b.finding.file;
      const connected = fileAdj.get(a.finding.file)?.has(b.finding.file) ?? false;
      const sameDir = path.posix.dirname(a.finding.file) === path.posix.dirname(b.finding.file);
      if (!sameFile && !connected && !sameDir) continue;
      const pairKey = [a.finding.id, b.finding.id].sort().join('::');
      if (usedPairs.has(pairKey)) continue;
      usedPairs.add(pairKey);

      promoted.push({
        id: `chain-${crypto.createHash('sha256').update(pairKey).digest('hex').slice(0, 10)}`,
        severity: 'critical',
        tier: mapSeverityToTier('critical'),
        confidence: 0.9,
        category: 'security',
        title: `[Attack Chain] Composed ${a.signal} + ${b.signal} across ${sameFile ? a.finding.file : `${a.finding.file} -> ${b.finding.file}`}`,
        body: `Two individually partial primitives compose into a high-impact exploit chain:\n1. **${a.signal}:** ${a.finding.title} (\`${a.finding.file}:${a.finding.line_start}\`)\n2. **${b.signal}:** ${b.finding.title} (\`${b.finding.file}:${b.finding.line_start}\`)`,
        file: a.finding.file,
        line_start: a.finding.line_start,
        line_end: a.finding.line_end,
        source: 'hybrid',
        rule_id: 'CP-CHAIN-COMPOSED',
        cwe: 'CWE-284',
        verificationStatus: 'static_verified',
        corroborated_by: [a.finding.id, b.finding.id],
        blast_radius: {
          risk_score: 94,
          direct_callers: [],
          affected_tests: [],
          impacted_files: Array.from(new Set([a.finding.file, b.finding.file]))
        },
        recommendation: 'Break at least one link in the chain (ideally remediate both primitives) to eliminate end-to-end exploitability.',
        status: 'open'
      });
    }
  }

  return [...promoted, ...findings];
}
