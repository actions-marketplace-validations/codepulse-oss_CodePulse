import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { TokenBudgetExceededError, type ByokAiClient } from '../ai/provider.js';
import { computeDeterministicEmbedding } from '../ai/local-embeddings.js';
import type { CodePulseDatabase } from '../db/database.js';
import { GitAdapter } from '../git/git-adapter.js';
import { computeWeightedPageRank } from '../graph/pagerank-map.js';
import { TreeSitterGraphIndexer } from '../graph/tree-sitter-indexer.js';
import {
  alignBudgetForScanMode,
  isEligibleAiSourceFile,
  partitionFilesIntoTokenBatches,
  runGlobalCrossModuleSynthesisPass,
  runIndependentVerifierStage,
  runPersonaDiscoveryBatch
} from '../review/pipeline-stages.js';
import {
  buildValidatedReviewOutput,
  classifyFindingVerificationStatus,
  computeExecutiveHealthScore,
  deduplicateCanonicalFindings,
  validateAndFilterFindings
} from '../review/validator.js';
import { filterFindingsByMemory } from '../review/memory.js';
import { scanDependenciesWithOsv } from '../sast/osv-scanner.js';
import { runSastSuite } from '../sast/runner.js';
import { runCrossLayerDriftRadar } from './cross-layer-radar.js';
import { runMigrationReplayAudit } from './migration-replay.js';
import { runEnvConfigParityAudit } from './env-parity.js';
import { evaluateConstitutionRules } from '../constitution/constitution-compiler.js';
import { resolveSemanticCallEdges } from '../graph/semantic-resolver.js';
import { runExtendedDetectors } from './extended-detectors.js';
import { annotateFindingsReachability } from './reachability.js';
import { detectAiSlopAndHallucinations } from './slop-detector.js';
import { analyzeDeadCodeAndUnusedDeps } from './dead-code-analyzer.js';
import { detectArchitectureLayerViolations } from './architecture-guard.js';
import { runDeepIacScanner } from './iac-scanner.js';
import { filterFindingsByBaseline } from './baseline.js';
import { enrichFindingsArcheology } from './archeology.js';
import { scanSeoAndGeo } from './seo-geo-scanner.js';
import { runSqlAndRlsAudit } from './sql-rls-auditor.js';
import { runDataIntegrityScanner } from './data-integrity-scanner.js';
import { runCrossFileTaintTracker, buildRopaDataFlowMap } from './taint-tracker.js';
import { runLlmSecurityScanner } from './llm-security-scanner.js';
import { runLogicRaceIdorScanner } from './logic-race-idor-scanner.js';
import { runBugVariantHunter } from './variant-hunter.js';
import { runArchitectureAndI18nAudit } from './architecture-i18n-auditor.js';
import { runApiSchemaAudit } from './api-schema-auditor.js';
import { runUniversalDomainScanners } from './universal-domain-scanners.js';
import { runTestSuiteAudit } from '../testing/test-suite-runner.js';
import {
  applyCompliancePackTags,
  runCompliancePackChecks,
  type CompliancePackId
} from './compliance.js';
import {
  mapSeverityToTier,
  type AstNodeRecord,
  isDeepAuditDepth,
  normalizeAuditDepth,
  type AuditDepth,
  type PipelineDiagnosticTraceEntry,
  type PipelineStageTiming,
  type ReviewFinding,
  type ReviewMode,
  type ReviewOutput
} from '../types/review.js';
import { toPosixPath, yieldEventLoop } from '../utils/platform.js';
import { discoverEligibleProjectFilesWithStats } from '../output/context-pack.js';
import { detectProjectFramework } from './framework-detector.js';
import { runParallelDeterministicScanPool } from './scan-pool.js';
import { buildAndPersistSemanticSlices, isTestSliceFile } from './semantic-slices.js';
import { getFlightRecorder } from '../telemetry/flight-recorder.js';
import { runFinOpsAudit } from './finops-scanner.js';
import { runCicdOptimizerAudit } from './cicd-optimizer.js';
import { runMobilePlistAndXmlAuditor } from './mobile-plist-auditor.js';
import { runCssAuditor } from './css-auditor.js';
import { runSupplyChainTyposquatAudit } from './supply-chain-typosquat.js';
import { applyCoverageWeightedPriority } from './coverage-priority.js';

export interface MainScanOptions {
  repoId: string;
  repoPath: string;
  jobId?: string;
  mode?: ReviewMode;
  auditDepth?: AuditDepth;
  resumeCheckpoint?: boolean;
  executeTests?: boolean;
  forceFullRescan?: boolean;
  enableExternalSast?: boolean;
  enableOsv?: boolean;
  enableRadar?: boolean;
  includeSeoGeo?: boolean;
  includeBuildArtifacts?: boolean;
  compliancePacks?: CompliancePackId[];
  explicitUserCap?: number;
  aiClient?: ByokAiClient;
  aiClientsByStage?: {
    discovery?: ByokAiClient;
    verifier?: ByokAiClient;
    autofix?: ByokAiClient;
  };
  signal?: AbortSignal;
  onProgress?: (progress: number, message: string) => void;
}

export interface MainScanResult {
  output: ReviewOutput;
  slicesTotal: number;
  slicesAudited: number;
  slicesCached: number;
}

/**
 * Scan the entire default branch (`main`/`master`) slice-by-slice with incremental
 * SHA caching, hunting cross-module bugs:
 * - SQL migration vs TypeScript type drift
 * - Unauthenticated API routes / fail-open cron handlers
 * - Financial precision / race conditions / SAST defects
 */
export async function scanMainBranch(
  db: CodePulseDatabase,
  options: MainScanOptions
): Promise<MainScanResult> {
  const {
    repoId,
    repoPath,
    jobId = null,
    forceFullRescan = false,
    auditDepth = 'standard',
    resumeCheckpoint = true,
    aiClient,
    signal,
    onProgress
  } = options;
  const effectiveMode: ReviewMode = options.mode ?? 'deep';
  const effectiveForceRescan = forceFullRescan || (effectiveMode === 'comprehensive' && !isDeepAuditDepth(auditDepth));
  const pipelineStartedAt = Date.now();
  const stageTimings: PipelineStageTiming[] = [];
  const diagnosticTraces: PipelineDiagnosticTraceEntry[] = [];
  const pushTrace = (entry: PipelineDiagnosticTraceEntry) => {
    if (diagnosticTraces.length < 300) {
      diagnosticTraces.push(entry);
    }
  };
  let totalLinesScanned = 0;

  const git = new GitAdapter(repoPath);
  const indexer = new TreeSitterGraphIndexer(db);

  // Stage 1: Full AST Indexing, PageRank & Deterministic SAST Wave
  const stage1Start = Date.now();
  onProgress?.(8, '[Stage 1/7] Indexing full AST graph & PageRank map...');
  await indexer.indexRepository(repoId, repoPath, undefined, signal);
  if (signal?.aborted) throw new DOMException('Main scan aborted', 'AbortError');
  const nodes = db.getAstNodesForRepo(repoId);
  const preEdges = db.getAstEdgesForRepo(repoId);
  for (const n of nodes) totalLinesScanned += n.lineCount ?? 0;

  // Populate local sqlite-vec code chunk index for top symbols (zero network, bounded)
  for (const node of nodes.filter((n) => n.kind === 'function' || n.kind === 'method' || n.kind === 'class').slice(0, 200)) {
    const chunkText = `${node.file} ${node.qualifiedName} ${node.signature || node.name}`;
    try {
      db.upsertCodeChunkEmbedding({
        id: `${repoId}:${node.id}`,
        repoId,
        file: node.file,
        symbol: node.name,
        lineStart: node.lineStart,
        lineEnd: node.lineEnd,
        preview: node.signature || node.qualifiedName,
        embedding: computeDeterministicEmbedding(chunkText)
      });
    } catch {
      // ignore if repo not registered yet or DB mock lacks vector tables
    }
  }

  const isGit = await git.isGitRepo();
  const discoveryRes = await discoverEligibleProjectFilesWithStats(repoPath, git, {
    includeBuildArtifacts: options.includeBuildArtifacts
  });
  const files = discoveryRes.files;
  const skippedBuildVendor = discoveryRes.skippedBuildArtifactsCount;
  const detectedFramework = await detectProjectFramework(repoPath, files);

  onProgress?.(18, `[Stage 1/7] Partitioning ${files.length} files into semantic feature slices...`);
  const slices = await buildAndPersistSemanticSlices({
    db,
    repoId,
    repoPath,
    jobId,
    files,
    astNodes: nodes,
    astEdges: preEdges
  });

  const findings: ReviewFinding[] = [];
  let slicesAudited = 0;
  let slicesCached = 0;
  const blastCache = new Map<string, ReturnType<TreeSitterGraphIndexer['queryBlastRadius']>>();
  const blastLookup = (f: string) => {
    const key = toPosixPath(f);
    let cached = blastCache.get(key);
    if (!cached) {
      cached = indexer.queryBlastRadius(repoId, [key]);
      blastCache.set(key, cached);
    }
    return cached;
  };

  // Cross-module deterministic detector 1: SQL table vs TypeScript model drift
  findings.push(...(await detectSqlToTypeScriptDrift(repoPath, nodes)));

  // Cross-module deterministic detector 2: Unauthenticated route handlers
  findings.push(...(await detectUnguardedRoutes(repoPath, nodes)));

  // Cross-layer Contract & Drift Radar (DB <-> TS <-> API Routes <-> Frontend Fetch)
  if (options.enableRadar !== false) {
    findings.push(...(await runCrossLayerDriftRadar(repoPath, nodes)));
  }

  // Zero-token OSV Dependency CVE scan (gracefully offline-safe)
  if (options.enableOsv !== false) {
    const osvRes = await scanDependenciesWithOsv({ repoPath, db });
    for (const d of osvRes.diagnostics) {
      const blast = blastLookup(d.file);
      findings.push({
        id: `osv-${crypto.createHash('sha1').update(`${d.ruleId}:${d.file}:${d.lineStart}`).digest('hex').slice(0, 10)}`,
        severity: d.severity,
        tier: mapSeverityToTier(d.severity),
        confidence: 0.96,
        category: d.category,
        title: `[OSV CVE] ${d.ruleId}: ${d.message.slice(0, 90)}`,
        body: d.message,
        file: d.file,
        line_start: d.lineStart,
        line_end: d.lineEnd,
        source: 'sast',
        rule_id: d.ruleId,
        cwe: d.cwe,
        cveId: d.cveId,
        epssScore: d.epssScore,
        epssPercentile: d.epssPercentile,
        cisaKev: d.cisaKev,
        blast_radius: {
          risk_score: blast.riskScore,
          direct_callers: blast.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`),
          affected_tests: blast.affectedTests,
          impacted_files: blast.dependents
        },
        recommendation: d.suggestion ?? 'Upgrade dependency to a patched version.',
        status: 'open'
      });
    }
  }

  // Extended 7-Family Detectors (A11y, Dead Code, Perf/N+1, Env/Config, Reliability, i18n, Docker/CI) + Parallel Tinypool Worker Sweep
  onProgress?.(30, 'Running extended deterministic & semantic suite...');
  const [extDiagnostics, poolRes] = await Promise.all([
    runExtendedDetectors({ repoPath, files, signal }),
    files.length >= 25
      ? runParallelDeterministicScanPool({ repoPath, files, signal }).catch(() => ({
          diagnostics: [],
          scannedFiles: 0,
          usedPool: false
        }))
      : Promise.resolve({ diagnostics: [], scannedFiles: 0, usedPool: false })
  ]);
  const combinedExtDiagnostics = [...extDiagnostics, ...poolRes.diagnostics];
  for (const d of combinedExtDiagnostics) {
    const blast = blastLookup(d.file);
    findings.push({
      id: `ext-${crypto.createHash('sha1').update(`${d.ruleId}:${d.file}:${d.lineStart}`).digest('hex').slice(0, 10)}`,
      severity: d.severity,
      tier: mapSeverityToTier(d.severity),
      confidence: 0.9,
      category: d.category,
      title: `[Extended] ${d.ruleId}: ${d.message.slice(0, 90)}`,
      body: d.message + (d.snippet ? `\n\n\`\`\`\n${d.snippet}\n\`\`\`` : ''),
      file: d.file,
      line_start: d.lineStart,
      line_end: d.lineEnd,
      source: 'sast',
      rule_id: d.ruleId,
      blast_radius: {
        risk_score: blast.riskScore,
        direct_callers: blast.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`),
        affected_tests: blast.affectedTests,
        impacted_files: blast.dependents
      },
      recommendation: d.suggestion ?? 'Resolve extended audit diagnostic.',
      evidence: d.snippet,
      status: 'open'
    });
  }

  // Deep Cloud, Container, Kubernetes, Terraform & GitHub Actions IaC scanner + Architecture boundaries
  const iacRes = await runDeepIacScanner(repoPath, files);
  findings.push(...iacRes.findings);

  const astEdgesForRepo = db.getAstEdgesForRepo(repoId);
  const rankedFiles = computeWeightedPageRank(nodes, astEdgesForRepo);

  const discoveryClientStage = options.aiClientsByStage?.discovery ?? aiClient;
  const verifierClientStage = options.aiClientsByStage?.verifier ?? aiClient;
  const eligibleCountForBudget = files.filter(isEligibleAiSourceFile).length;

  alignBudgetForScanMode(discoveryClientStage, {
    mode: effectiveMode,
    auditDepth,
    filesCount: eligibleCountForBudget,
    explicitUserCap: options.explicitUserCap
  });
  // Reserve ~20% of job token quota specifically for Stage 4/5 Independent Verifier (Agent-2)
  discoveryClientStage?.budgeter.reserveVerificationQuota(0.2);
  if (verifierClientStage && verifierClientStage !== discoveryClientStage) {
    alignBudgetForScanMode(verifierClientStage, {
      mode: effectiveMode,
      auditDepth,
      filesCount: Math.max(1, Math.round(eligibleCountForBudget * 0.25)),
      explicitUserCap: options.explicitUserCap
    });
  }

  onProgress?.(32, 'Running architecture coupling, FinOps, CI/CD, Mobile/CSS & i18n parity...');
  const archRes = await detectArchitectureLayerViolations({
    repoPath,
    nodes,
    edges: astEdgesForRepo
  });
  findings.push(...archRes.findings);
  const couplingRes = await runArchitectureAndI18nAudit({
    repoPath,
    files,
    nodes,
    edges: astEdgesForRepo
  });
  findings.push(...couplingRes.findings);

  const [finOpsRes, cicdFindings, mobFindings, cssFindings, supplyFindings, ropaRes] = await Promise.all([
    runFinOpsAudit({ repoPath, files }),
    runCicdOptimizerAudit({ repoPath, files }),
    runMobilePlistAndXmlAuditor({ repoPath, files }),
    runCssAuditor({ repoPath, files }),
    runSupplyChainTyposquatAudit({ repoPath, files }),
    buildRopaDataFlowMap({ repoPath, files })
  ]);
  findings.push(...finOpsRes.findings, ...cicdFindings, ...mobFindings, ...cssFindings, ...supplyFindings, ...ropaRes.findings);

  onProgress?.(34, 'Running SQL/RLS, Migration Replay, Env Parity, Constitution & Taint engines...');
  const semanticRes = await resolveSemanticCallEdges({
    repoId,
    repoPath,
    nodes,
    edges: astEdgesForRepo
  }).catch(() => ({ edges: astEdgesForRepo, resolvedTargetCount: 0 }));
  const effectiveEdges = semanticRes.edges;

  const [sqlFindings, dataIntegrityFindings, taintFindings, llmFindings, logicRaceFindings, apiSchemaFindings, udsFindings, migRes, envRes, constRes] = await Promise.all([
    runSqlAndRlsAudit({ repoPath, files, astNodes: nodes, blastLookup }),
    runDataIntegrityScanner({ repoPath, files, blastLookup }),
    runCrossFileTaintTracker({ repoPath, files, nodes, edges: effectiveEdges, blastLookup }),
    runLlmSecurityScanner({ repoPath, files, blastLookup }),
    runLogicRaceIdorScanner({ repoPath, files, blastLookup }),
    runApiSchemaAudit({ repoPath, files, blastLookup }),
    runUniversalDomainScanners({ repoPath, files, blastLookup, signal }),
    runMigrationReplayAudit({ repoPath, files }),
    runEnvConfigParityAudit({ repoPath, files }),
    evaluateConstitutionRules({ repoPath, files })
  ]);
  findings.push(
    ...sqlFindings,
    ...dataIntegrityFindings,
    ...taintFindings,
    ...llmFindings,
    ...logicRaceFindings,
    ...apiSchemaFindings,
    ...udsFindings,
    ...migRes.findings,
    ...envRes.findings,
    ...constRes.findings
  );

  let phasesExecuted = 11;
  if (effectiveMode === 'comprehensive' || isDeepAuditDepth(auditDepth)) {
    const knipRes = await analyzeDeadCodeAndUnusedDeps(repoPath, nodes, astEdgesForRepo);
    findings.push(...knipRes.findings);
    phasesExecuted++;
  }

  let seoScore: number | undefined;
  let geoScore: number | undefined;
  if (options.includeSeoGeo !== false || effectiveMode === 'comprehensive') {
    const seoGeoRes = await scanSeoAndGeo({ repoPath, files, aiClient });
    if (seoGeoRes.checkedFiles > 0) {
      findings.push(...seoGeoRes.findings);
      seoScore = seoGeoRes.seoScore;
      geoScore = seoGeoRes.geoScore;
    }
    phasesExecuted++;
  }

  const eligibleAllFiles = files.filter(isEligibleAiSourceFile);
  let testFilesCount = 0;
  let nonCodeFilesCount = 0;
  for (const f of files) {
    if (isTestSliceFile(f)) testFilesCount++;
    else if (!isEligibleAiSourceFile(f)) nonCodeFilesCount++;
  }
  stageTimings.push({
    stage: 1,
    name: 'AST, PageRank & Deterministic SAST Wave',
    durationMs: Date.now() - stage1Start,
    itemsProcessed: files.length
  });
  const stage2Start = Date.now();
  const auditedAiFiles = new Set<string>();
  let budgetStoppedEarly = false;
  let budgetWarning: string | undefined;
  let lastAiError: string | undefined;
  let chunksProcessed = 0;
  let totalChunks = 0;
  let resumedFromCheckpoint = false;
  let totalBatchesFailed = 0;
  let slicesPartial = 0;
  let consecutiveFatalAiErrors = 0;
  const isFatalAiConfigError = (err: unknown): boolean => {
    const status = (err as { status?: number })?.status;
    const msg = err instanceof Error ? err.message : String(err ?? '');
    if (status === 401 || status === 403 || status === 404) return true;
    return status === 400 && /invalid model or alias|api key not valid|model.+does not exist|model_not_found/i.test(msg);
  };

  const existingCheckpoints = new Map<string, ReviewFinding[]>();
  if (resumeCheckpoint) {
    for (const cp of db.getCompletedCheckpoints(repoId, effectiveMode, auditDepth)) {
      existingCheckpoints.set(cp.chunkKey, cp.findings);
    }
    if (existingCheckpoints.size > 0) resumedFromCheckpoint = true;
  }

  let ranPersonaB = false;
  const total = Math.max(1, slices.length);
  for (let i = 0; i < slices.length; i++) {
    if (signal?.aborted) throw new DOMException('Main scan aborted', 'AbortError');
    const slice = slices[i]!;
    const sliceWasAiAudited = Boolean(slice.summary?.includes('AI-audited'));
    const canReuseSlice =
      !effectiveForceRescan &&
      !isDeepAuditDepth(auditDepth) &&
      slice.status === 'completed' &&
      (!aiClient?.isConfigured() || slice.domain === 'tests' || sliceWasAiAudited);
    if (canReuseSlice) {
      slicesCached++;
      continue;
    }

    onProgress?.(36 + Math.round(((i + 1) / total) * 38), `[Stage 2/7] Auditing slice ${slice.name}...`);
    db.upsertSlice({ ...slice, status: 'running' });

    const sast = await runSastSuite({
      repoPath,
      files: slice.files,
      enableExternalTools: options.enableExternalSast ?? false,
      signal
    });
    await yieldEventLoop();

    for (const d of sast.diagnostics) {
      const blast = blastLookup(d.file);
      findings.push({
        id: `main-${crypto.createHash('sha1').update(`${d.ruleId}:${d.file}:${d.lineStart}`).digest('hex').slice(0, 10)}`,
        severity: d.severity,
        tier: mapSeverityToTier(d.severity),
        confidence: 0.92,
        category: d.category,
        title: `[Main Audit/${slice.domain}] ${d.ruleId}: ${d.message.slice(0, 80)}`,
        body: d.message + (d.snippet ? `\n\n\`\`\`\n${d.snippet}\n\`\`\`` : ''),
        file: d.file,
        line_start: d.lineStart,
        line_end: d.lineEnd,
        source: 'sast',
        rule_id: d.ruleId,
        blast_radius: {
          risk_score: blast.riskScore,
          direct_callers: blast.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`),
          affected_tests: blast.affectedTests,
          impacted_files: blast.dependents
        },
        recommendation: d.suggestion ?? 'Resolve diagnostic in main branch slice.',
        evidence: d.snippet,
        status: 'open'
      });
    }

    // Stage 2 & Stage 3: Overlapping line-window chunked Dual-Persona AI discovery with SQLite Checkpoint/Resume
    const discoveryClient = options.aiClientsByStage?.discovery ?? aiClient;
    let sliceBatchesAttempted = 0;
    let sliceBatchesSucceeded = 0;
    let sliceBatchesFailed = 0;
    let sliceBudgetStopped = false;
    if (discoveryClient?.isConfigured() && slice.files.length > 0 && slice.domain !== 'tests') {
      if (budgetStoppedEarly) {
        const hasEligibleFiles = slice.files.some(isEligibleAiSourceFile);
        if (hasEligibleFiles) sliceBudgetStopped = true;
      } else {
        const { batches, totalChunks: sliceChunks } = await partitionFilesIntoTokenBatches(repoPath, slice.files, rankedFiles, {
          auditDepth,
          provider: discoveryClient.config.provider,
          model: discoveryClient.config.model
        });
        totalChunks += sliceChunks;
        const isDeepDepth = isDeepAuditDepth(auditDepth);
        const isKeylessPollinations =
          discoveryClient.config.provider === 'pollinations-free' && !discoveryClient.config.apiKey?.trim();
        // On keyless rate-limited free endpoints, collapse 2A+2B into a single focused pass with
        // inline tool calls disabled so multi-file slices achieve full AI coverage reliably.
        const useAgentTools = !isKeylessPollinations && auditDepth !== 'quick' && (isDeepDepth || effectiveMode === 'comprehensive' || effectiveMode === 'ultrareview');
        const runIntegrityPersona = !isKeylessPollinations && auditDepth !== 'quick' && (isDeepDepth || effectiveMode === 'comprehensive');
        if (runIntegrityPersona || isKeylessPollinations) ranPersonaB = true;
        const personas: Array<'2A_security_concurrency' | '2B_integrity_contracts' | '2A_2B_combined'> = isKeylessPollinations
          ? ['2A_2B_combined']
          : runIntegrityPersona
            ? ['2A_security_concurrency', '2B_integrity_contracts']
            : ['2A_security_concurrency'];

        for (const batch of batches) {
          if (signal?.aborted) throw new DOMException('Main scan aborted', 'AbortError');
          for (const persona of personas) {
            if (persona === '2B_integrity_contracts') {
              onProgress?.(46 + Math.round(((i + 1) / total) * 14), `[Stage 3/7] Integrity & Contract Persona auditing ${slice.name}...`);
            }
            sliceBatchesAttempted++;
            const cpKey = `${slice.domain}:${persona}:b${batch.batchIndex}:${batch.files.map((x) => x.chunkKey || x.file).join(',')}`;
            const cached = existingCheckpoints.get(cpKey);
            if (cached) {
              findings.push(...cached);
              for (const fEntry of batch.files) auditedAiFiles.add(fEntry.file);
              chunksProcessed += batch.files.length;
              sliceBatchesSucceeded++;
              consecutiveFatalAiErrors = 0;
              pushTrace({
                timestamp: new Date().toISOString(),
                stage: persona === '2B_integrity_contracts' ? 3 : 2,
                batch: batch.batchIndex,
                fileRange: `${batch.files.length} checkpointed chunk(s)`,
                outcome: 'skipped',
                detail: 'Reused SQLite checkpoint'
              });
              continue;
            }

            try {
              const pRes = await runPersonaDiscoveryBatch({
                aiClient: discoveryClient,
                persona,
                sliceDomain: slice.domain,
                batch,
                totalBatches: batches.length,
                repoPath,
                nodes,
                edges: astEdgesForRepo,
                useAgentTools,
                maxToolTurns: isDeepDepth ? 4 : 3,
                signal,
                blastLookup,
                onDiagnosticTrace: pushTrace
              });
              findings.push(...pRes.findings);
              for (const fPath of pRes.auditedFiles) auditedAiFiles.add(fPath);
              chunksProcessed += batch.files.length;
              sliceBatchesSucceeded++;
              consecutiveFatalAiErrors = 0;

              db.upsertScanCheckpoint({
                repoId,
                jobId,
                mode: effectiveMode,
                auditDepth,
                chunkKey: cpKey,
                filePath: batch.files[0]?.file || slice.domain,
                startLine: batch.files[0]?.startLine ?? 1,
                endLine: batch.files[batch.files.length - 1]?.endLine ?? 1,
                findings: pRes.findings,
                tokensUsed: batch.totalTokens
              });
            } catch (err) {
              if (err instanceof TokenBudgetExceededError) {
                budgetStoppedEarly = true;
                sliceBudgetStopped = true;
                budgetWarning = err.message;
                onProgress?.(78, `Discovery soft cap reached cleanly (verification quota reserved): ${err.message}`);
                break;
              }
              sliceBatchesFailed++;
              totalBatchesFailed++;
              pushTrace({
                timestamp: new Date().toISOString(),
                stage: persona === '2B_integrity_contracts' ? 3 : 2,
                batch: batch.batchIndex,
                fileRange: batch.files[0]?.file ?? slice.domain,
                outcome: 'error',
                detail: (err as Error).message.slice(0, 180)
              });
              lastAiError = (err as Error).message;
              getFlightRecorder().record({
                level: 'warn',
                source: 'ai',
                event: 'slice.batch_error',
                message: `Slice ${slice.name} (${persona}) batch ${batch.batchIndex} error: ${lastAiError.slice(0, 160)}`,
                detail: { slice: slice.name, persona, batch: batch.batchIndex }
              });
              onProgress?.(58, `Slice ${slice.name} (${persona}) warning: ${(err as Error).message}`);
              if (isFatalAiConfigError(err)) {
                consecutiveFatalAiErrors++;
                const status = (err as { status?: number })?.status;
                const abortThreshold = status === 401 || status === 403 ? 1 : 2;
                if (consecutiveFatalAiErrors >= abortThreshold) {
                  budgetStoppedEarly = true;
                  sliceBudgetStopped = true;
                  budgetWarning = `Stopped AI discovery early after non-retryable ${status ?? 'config'} error: ${lastAiError.slice(0, 180)}`;
                  getFlightRecorder().record({
                    level: 'error',
                    source: 'scan',
                    event: 'scan.ai_fatal_abort',
                    message: budgetWarning
                  });
                  onProgress?.(60, budgetWarning);
                  break;
                }
              } else {
                consecutiveFatalAiErrors = 0;
              }
            }
          }
          if (budgetStoppedEarly) break;
        }
      }
    }

    const aiRequiredForSlice = Boolean(discoveryClient?.isConfigured() && slice.domain !== 'tests' && sliceBatchesAttempted > 0);
    const sliceComplete =
      !sliceBudgetStopped && sliceBatchesFailed === 0 && (!aiRequiredForSlice || sliceBatchesSucceeded === sliceBatchesAttempted);
    if (!sliceComplete) {
      slicesPartial++;
    }
    db.upsertSlice({
      ...slice,
      status: sliceComplete ? 'completed' : 'partial',
      summary: sliceComplete
        ? `Audited ${slice.files.length} file(s)${discoveryClient?.isConfigured() && slice.domain !== 'tests' ? ' (AI-audited)' : ''}`
        : `Partial AI coverage in ${slice.name}: ${sliceBatchesSucceeded}/${Math.max(1, sliceBatchesAttempted)} batch(es) completed`
    });
    if (sliceComplete) {
      slicesAudited++;
    }
  }
  const discoveryDurationMs = Date.now() - stage2Start;
  stageTimings.push({
    stage: 2,
    name: 'Persona A Security & Concurrency Discovery',
    durationMs: ranPersonaB ? Math.round(discoveryDurationMs * 0.6) : discoveryDurationMs,
    itemsProcessed: auditedAiFiles.size
  });
  stageTimings.push({
    stage: 3,
    name: 'Persona B Financial, Data & Contract Integrity',
    durationMs: ranPersonaB ? Math.round(discoveryDurationMs * 0.4) : 0,
    itemsProcessed: ranPersonaB ? auditedAiFiles.size : 0
  });
  phasesExecuted += 2;

  // Stage 4: Global Cross-Module & Temporal Synthesis Pass (PageRank + Schema + git log --stat + slices)
  const verifierClient = options.aiClientsByStage?.verifier ?? aiClient;
  verifierClient?.budgeter.unlockReservedVerificationQuota();
  let stagesCompleted = (options.aiClientsByStage?.discovery ?? aiClient)?.isConfigured() ? (ranPersonaB ? 3 : 2) : 1;
  const stage4Start = Date.now();
  if (verifierClient?.isConfigured() && !budgetStoppedEarly) {
    stagesCompleted = 4;
    onProgress?.(82, '[Stage 4/7] Global Cross-Module & Temporal Git Synthesis...');
    const synthRes = await runGlobalCrossModuleSynthesisPass({
      aiClient: verifierClient,
      repoId,
      repoPath,
      repoName: db.getRepo(repoId)?.name ?? path.basename(repoPath),
      nodes,
      edges: astEdgesForRepo,
      sliceSummaries: slices.map((s) => ({
        name: s.name,
        domain: s.domain,
        fileCount: s.files.length,
        files: s.files,
        riskScore: s.riskScore
      })),
      candidates: findings,
      blastLookup,
      signal,
      onDiagnosticTrace: pushTrace
    });
    findings.push(...synthRes.findings);
    if (synthRes.stoppedEarly && synthRes.budgetWarning) {
      budgetStoppedEarly = true;
      budgetWarning = synthRes.budgetWarning;
    }
  }
  stageTimings.push({
    stage: 4,
    name: 'Global Cross-Module & Git Correlation',
    durationMs: Date.now() - stage4Start,
    itemsProcessed: slices.length
  });

  onProgress?.(86, 'Validating coordinates and running AI-Slop / Baseline filters...');
  const { findings: validatedRaw } = await validateAndFilterFindings(repoPath, findings, {
    astNodes: nodes
  });
  const memFiltered = await filterFindingsByMemory(repoPath, validatedRaw);
  const baselineFiltered = await filterFindingsByBaseline(repoPath, memFiltered.findings);
  const slopDiags = await detectAiSlopAndHallucinations({ repoPath, files, astNodes: nodes });
  for (const d of slopDiags) {
    const blast = blastLookup(d.file);
    baselineFiltered.findings.push({
      id: `slop-${crypto.createHash('sha1').update(`${d.ruleId}:${d.file}:${d.lineStart}`).digest('hex').slice(0, 10)}`,
      severity: d.severity,
      tier: mapSeverityToTier(d.severity),
      confidence: 0.9,
      category: d.category,
      title: `[AI Slop] ${d.ruleId}: ${d.message.slice(0, 80)}`,
      body: d.message,
      file: d.file,
      line_start: d.lineStart,
      line_end: d.lineEnd,
      source: 'ast',
      rule_id: d.ruleId,
      blast_radius: {
        risk_score: blast.riskScore,
        direct_callers: blast.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`),
        affected_tests: blast.affectedTests,
        impacted_files: blast.dependents
      },
      recommendation: d.suggestion ?? 'Resolve hallucinated import or stub.',
      evidence: d.snippet,
      status: 'open'
    });
  }

  // Stage 5: Chunked Independent Tool-Using Verifier Agent (Agent-2 Skeptic)
  // Always runs using reserved verification budget even if Discovery hit its soft ceiling.
  const stage5Start = Date.now();
  let postVerifyFindings = baselineFiltered.findings;
  let agent2VerifiedCount = 0;
  let agent2ContestedCount = 0;
  let agent2RefutedCount = 0;
  let verifierFailedBatches = 0;
  let verifierError: string | undefined;
  verifierClient?.budgeter.unlockReservedVerificationQuota();
  if (verifierClient?.isConfigured() && postVerifyFindings.length > 0) {
    stagesCompleted = 5;
    const isVerifierKeylessPollinations =
      verifierClient.config.provider === 'pollinations-free' && !verifierClient.config.apiKey?.trim();
    onProgress?.(90, '[Stage 5/7] Independent Tool-Using Verifier Agent validating all candidates...');
    const verifyRes = await runIndependentVerifierStage({
      aiClient: verifierClient,
      repoPath,
      nodes,
      edges: astEdgesForRepo,
      candidates: postVerifyFindings,
      batchSize: 25,
      useAgentTools: !isVerifierKeylessPollinations,
      skipDeterministicAstOnRateLimit: isVerifierKeylessPollinations,
      signal,
      contextSummary: `Main-branch ${auditDepth} audit (${slices.length} slices, ${auditedAiFiles.size}/${eligibleAllFiles.length} AI-audited files)`,
      onDiagnosticTrace: pushTrace
    });
    postVerifyFindings = verifyRes.verifiedFindings;
    agent2VerifiedCount = verifyRes.verifiedCount;
    agent2ContestedCount = verifyRes.contestedCount;
    agent2RefutedCount = verifyRes.refutedCount;
    verifierFailedBatches = verifyRes.failedBatches;
    verifierError = verifyRes.verifierError;
    if (verifyRes.stoppedEarly && verifyRes.budgetWarning) {
      budgetStoppedEarly = true;
      budgetWarning = verifyRes.budgetWarning;
    }
    phasesExecuted++;
  }
  stageTimings.push({
    stage: 5,
    name: 'Independent Adversarial Verifier Agent',
    durationMs: Date.now() - stage5Start,
    itemsProcessed: agent2VerifiedCount + agent2ContestedCount + agent2RefutedCount
  });

  // Stage 6: Sibling Bug Variant Hunter (`Variant Clone Detected`)
  const stage6Start = Date.now();
  let variantsFound = 0;
  if (postVerifyFindings.length > 0) {
    stagesCompleted = 6;
    onProgress?.(94, '[Stage 6/7] Hunting sibling Bug Variant clones across repository...');
    const variantRes = await runBugVariantHunter({
      repoPath,
      files,
      confirmedFindings: postVerifyFindings,
      db,
      repoId,
      blastLookup
    });
    if (variantRes.variants.length > 0) {
      variantsFound = variantRes.variants.length;
      postVerifyFindings = [...postVerifyFindings, ...variantRes.variants];
    }
    phasesExecuted++;
  }
  stageTimings.push({
    stage: 6,
    name: 'Bug Variant Hunter & Calibration',
    durationMs: Date.now() - stage6Start,
    itemsProcessed: variantsFound
  });

  // Stage 7: Unified Test Suite Risk Map, Reachability & Git Archeology Finalizer
  const stage7Start = Date.now();
  stagesCompleted = 7;
  if (effectiveMode === 'comprehensive' || isDeepAuditDepth(auditDepth)) {
    onProgress?.(96, '[Stage 7/7] Test Suite Risk Map, Reachability & Archeology Finalizer...');
    const tsRes = await runTestSuiteAudit({
      repoPath,
      files,
      nodes,
      edges: astEdgesForRepo,
      executeTests: options.executeTests ?? false,
      aiClient
    });
    postVerifyFindings = [...postVerifyFindings, ...tsRes.findings];
    phasesExecuted++;
  } else {
    onProgress?.(97, '[Stage 7/7] Computing Exploit Reachability & Git Archeology...');
  }

  const activeCompliancePacks =
    options.compliancePacks ?? db.getSetting<CompliancePackId[]>('audit.compliancePacks', []) ?? [];
  if (activeCompliancePacks.length > 0) {
    const compFindings = await runCompliancePackChecks(repoPath, files, activeCompliancePacks);
    if (compFindings.length > 0) {
      postVerifyFindings = [...postVerifyFindings, ...compFindings];
    }
  }

  const reachAnnotated = annotateFindingsReachability(postVerifyFindings, nodes, astEdgesForRepo);
  const coveragePrioritized = await applyCoverageWeightedPriority(repoPath, reachAnnotated);
  const taggedCompliance =
    activeCompliancePacks.length > 0
      ? applyCompliancePackTags(coveragePrioritized.findings, activeCompliancePacks)
      : coveragePrioritized.findings;
  const archeologyEnriched = isGit ? await enrichFindingsArcheology(repoPath, taggedCompliance) : taggedCompliance;
  // Final canonical dedup pass so late findings from Stage 6/7/compliance never double-count
  const { findings: dedupedFinal, deduplicatedCount: finalDedupCount } = deduplicateCanonicalFindings(archeologyEnriched);
  const validated = dedupedFinal.map((f) => ({
    ...f,
    verificationStatus: classifyFindingVerificationStatus(f)
  }));
  phasesExecuted++;
  stageTimings.push({
    stage: 7,
    name: 'Test Risk, Reachability & Archeology Finalizer',
    durationMs: Date.now() - stage7Start,
    itemsProcessed: validated.length
  });

  if (isGit) {
    const sha = await git.getHeadSha();
    db.updateRepoIndexedSha(repoId, sha);
  }

  const elapsedMs = Math.max(1, Date.now() - pipelineStartedAt);
  const filesPerMin = Number(((files.length / elapsedMs) * 60_000).toFixed(1));
  const linesPerSec = totalLinesScanned > 0 ? Number(((totalLinesScanned / elapsedMs) * 1000).toFixed(1)) : undefined;
  const actualTokensUsed = aiClient?.budgeter.getUsedTokens() ?? 0;
  const isDiscoveryAiConfigured = Boolean((options.aiClientsByStage?.discovery ?? aiClient)?.isConfigured());
  const isVerifierAiConfigured = Boolean((options.aiClientsByStage?.verifier ?? aiClient)?.isConfigured());
  const hasPartialCoverage =
    isDiscoveryAiConfigured &&
    eligibleAllFiles.length > 0 &&
    (auditedAiFiles.size < eligibleAllFiles.length || totalBatchesFailed > 0 || slicesPartial > 0 || budgetStoppedEarly);
  const isCircuitOrVerifierDegraded =
    (isDiscoveryAiConfigured && eligibleAllFiles.length > 0 && auditedAiFiles.size === 0 && Boolean(lastAiError)) ||
    verifierFailedBatches > 0;
  const scanStatus: 'complete' | 'partial' | 'degraded' = isCircuitOrVerifierDegraded
    ? 'degraded'
    : hasPartialCoverage
      ? 'partial'
      : 'complete';

  const aiVerifiedCount = validated.filter((f) => f.verificationStatus === 'ai_verified').length;
  const staticVerifiedCount = validated.filter((f) => f.verificationStatus === 'static_verified').length;
  const unverifiedCount = validated.filter((f) => f.verificationStatus === 'unverified' || f.verificationStatus === 'contested').length;
  const executiveHealthScore = computeExecutiveHealthScore(validated, seoScore, geoScore);

  const partialCoverageWarning = hasPartialCoverage
    ? `Partial AI coverage: audited ${auditedAiFiles.size}/${eligibleAllFiles.length} code files (${slicesPartial} partial slice(s), ${totalBatchesFailed} failed batch(es))${lastAiError ? ` — ${lastAiError.slice(0, 140)}` : ''}. Resume scan to complete remaining slices.`
    : verifierFailedBatches > 0
      ? `Verifier warning: ${verifierFailedBatches} verification batch(es) failed${verifierError ? ` (${verifierError.slice(0, 120)})` : ''}.`
      : undefined;
  if (partialCoverageWarning) {
    getFlightRecorder().record({
      level: 'warn',
      source: 'scan',
      event: 'scan.partial_coverage',
      message: partialCoverageWarning,
      detail: {
        auditedAiFiles: auditedAiFiles.size,
        eligibleAllFiles: eligibleAllFiles.length,
        slicesPartial,
        totalBatchesFailed,
        verifierFailedBatches,
        scanStatus
      }
    });
  }
  const aiWarningNotice =
    isDiscoveryAiConfigured && eligibleAllFiles.length > 0 && auditedAiFiles.size === 0 && lastAiError
      ? `AI Warning: 0/${eligibleAllFiles.length} files audited by AI — ${lastAiError.slice(0, 200)}`
      : partialCoverageWarning ?? '';
  const summaryIssueLine =
    scanStatus === 'complete' && (!isVerifierAiConfigured || aiVerifiedCount > 0)
      ? `Found ${validated.length} issue(s) (${aiVerifiedCount} AI-verified, ${staticVerifiedCount} high-signal static, ${unverifiedCount} advisory/heuristic).`
      : `Found ${validated.length} issue(s) [${scanStatus.toUpperCase()}] (${aiVerifiedCount} AI-verified, ${staticVerifiedCount} high-signal static, ${unverifiedCount} unverified heuristic).`;
  const summary = [
    `7-Stage ${isDeepAuditDepth(auditDepth) ? 'Deep Multi-Pass' : normalizeAuditDepth(auditDepth)} audit across ${slices.length} slices (${slicesAudited} completed, ${slicesPartial} partial, ${slicesCached} cached; ${auditedAiFiles.size}/${eligibleAllFiles.length} code, ${testFilesCount} tests, ${nonCodeFilesCount} non-code, ${skippedBuildVendor} skipped build/vendor, ${finalDedupCount} deduplicated, ${actualTokensUsed.toLocaleString()} tokens, ${(elapsedMs / 1000).toFixed(1)}s).`,
    `Detected stack: ${detectedFramework.label}.`,
    `Stage 5 Verifier: ${agent2VerifiedCount} confirmed, ${agent2RefutedCount} refuted${verifierFailedBatches > 0 ? ` (${verifierFailedBatches} batch error)` : ''}. Stage 6 Variants: ${variantsFound}.`,
    summaryIssueLine,
    aiWarningNotice,
    budgetWarning ? `Budget Notice: ${budgetWarning}` : ''
  ]
    .filter(Boolean)
    .join(' ');
  const output = buildValidatedReviewOutput(summary, validated, [], {
    ...(seoScore !== undefined ? { seoScore } : {}),
    ...(geoScore !== undefined ? { geoScore } : {}),
    pipelineMetrics: {
      stagesCompleted,
      stagesTotal: 7,
      scanStatus,
      filesAuditedByAi: auditedAiFiles.size,
      totalEligibleFiles: eligibleAllFiles.length,
      filesSkippedBuildVendor: skippedBuildVendor,
      deduplicatedCount: finalDedupCount,
      aiVerifiedCount,
      staticVerifiedCount,
      unverifiedCount,
      frameworkDetected: detectedFramework.label,
      executiveHealthScore,
      actualTokensUsed,
      agent2VerifiedCount,
      agent2RefutedCount,
      agent2ContestedCount,
      auditDepth,
      chunksProcessed,
      totalChunks,
      variantsFound,
      resumedFromCheckpoint,
      phasesExecuted,
      elapsedMs,
      totalLinesScanned,
      filesPerMin,
      ...(linesPerSec !== undefined ? { linesPerSec } : {}),
      slicesTotal: slices.length,
      slicesPartial,
      verifierFailedBatches,
      testFilesCount,
      nonCodeFilesCount,
      ...(verifierError ? { verifierError: verifierError.slice(0, 240) } : {}),
      ...(partialCoverageWarning ? { partialCoverageWarning } : {}),
      stageTimings,
      diagnosticTraces,
      ...(budgetStoppedEarly ? { budgetStoppedEarly: true } : {}),
      ...(budgetWarning ? { budgetWarning } : {}),
      ...(lastAiError ? { lastAiError: lastAiError.slice(0, 260) } : {})
    }
  });
  onProgress?.(100, 'Main-branch audit complete.');

  return {
    output,
    slicesTotal: slices.length,
    slicesAudited,
    slicesCached
  };
}

async function detectSqlToTypeScriptDrift(
  repoPath: string,
  nodes: AstNodeRecord[]
): Promise<ReviewFinding[]> {
  const findings: ReviewFinding[] = [];
  const sqlTables = nodes.filter((n) => n.kind === 'sql_table');
  if (sqlTables.length === 0) return findings;

  const tsInterfaces = nodes.filter((n) => n.kind === 'interface' && n.language === 'typescript');
  for (const tbl of sqlTables) {
    const sqlText = await fs.readFile(path.join(repoPath, tbl.file), 'utf8').catch(() => '');
    const tableBlockMatch = new RegExp(
      `CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["\`\\[]?${tbl.name.replace('.', '\\.')}["\`\\]]?\\s*\\(([\\s\\S]*?)\\);`,
      'i'
    ).exec(sqlText);
    if (!tableBlockMatch?.[1]) continue;

    const sqlColumns = tableBlockMatch[1]
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !/^(PRIMARY|FOREIGN|CONSTRAINT|UNIQUE|CHECK|--)/i.test(l))
      .map((l) => l.split(/\s+/)[0]?.replace(/["`,]/g, ''))
      .filter((c): c is string => Boolean(c && /^[A-Za-z_][A-Za-z0-9_]*$/.test(c)));

    const matchingIface = tsInterfaces.find(
      (i) => i.name.toLowerCase() === tbl.name.toLowerCase().replace(/s$/, '') || i.name.toLowerCase() === tbl.name.toLowerCase()
    );
    if (!matchingIface) continue;

    const tsText = await fs.readFile(path.join(repoPath, matchingIface.file), 'utf8').catch(() => '');
    const tsLines = tsText.split(/\r?\n/).slice(matchingIface.lineStart - 1, matchingIface.lineEnd).join('\n');

    const missingInTs = sqlColumns.filter((col) => {
      const camel = col.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase());
      return !tsLines.includes(col) && !tsLines.includes(camel);
    });

    if (missingInTs.length > 0) {
      findings.push({
        id: `drift-${crypto.createHash('sha1').update(`${tbl.name}:${matchingIface.file}`).digest('hex').slice(0, 10)}`,
        severity: 'medium',
        tier: mapSeverityToTier('medium'),
        confidence: 0.84,
        category: 'migration-drift',
        title: `SQL table "${tbl.name}" vs TypeScript interface "${matchingIface.name}" schema drift`,
        body: `SQL columns [${missingInTs.join(', ')}] declared in \`${tbl.file}\` are missing from TypeScript interface \`${matchingIface.name}\` in \`${matchingIface.file}\`.`,
        file: matchingIface.file,
        line_start: matchingIface.lineStart,
        line_end: matchingIface.lineEnd,
        symbol: matchingIface.name,
        source: 'ast',
        blast_radius: {
          risk_score: 55,
          direct_callers: [],
          affected_tests: [],
          impacted_files: [tbl.file]
        },
        recommendation: `Align TypeScript interface \`${matchingIface.name}\` with SQL migration columns: ${missingInTs.join(', ')}.`,
        status: 'open'
      });
    }
  }
  return findings;
}

async function detectUnguardedRoutes(
  repoPath: string,
  nodes: AstNodeRecord[]
): Promise<ReviewFinding[]> {
  const findings: ReviewFinding[] = [];
  const routes = nodes.filter((n) => n.kind === 'route');

  for (const r of routes) {
    if (!/(POST|PUT|PATCH|DELETE)/i.test(r.name)) continue;
    if (/\/(health|login|signin|signup|register|webhook|public)/i.test(r.name)) continue;

    const content = await fs.readFile(path.join(repoPath, r.file), 'utf8').catch(() => '');
    const lines = content.split(/\r?\n/);
    const handlerWindow = lines.slice(Math.max(0, r.lineStart - 3), Math.min(lines.length, r.lineEnd + 15)).join('\n');

    const hasAuthCheck = /(auth|authenticate|requireAuth|verifyJwt|verifySession|req\.user|session|apiKey|token|bearer)/i.test(
      handlerWindow
    );
    if (!hasAuthCheck) {
      findings.push({
        id: `route-auth-${crypto.createHash('sha1').update(`${r.file}:${r.lineStart}:${r.name}`).digest('hex').slice(0, 10)}`,
        severity: 'high',
        tier: mapSeverityToTier('high'),
        confidence: 0.78,
        category: 'auth',
        title: `Mutating route "${r.name}" appears to lack an explicit auth/session guard`,
        body: `Route \`${r.name}\` in \`${r.file}:${r.lineStart}\` performs a state-changing HTTP method without a visible authentication middleware or session check in its handler scope.`,
        file: r.file,
        line_start: r.lineStart,
        line_end: r.lineEnd,
        symbol: r.name,
        source: 'ast',
        blast_radius: {
          risk_score: 75,
          direct_callers: [],
          affected_tests: [],
          impacted_files: []
        },
        recommendation: 'Attach authentication/RBAC middleware or verify the caller session before mutating state.',
        status: 'open'
      });
    }
  }
  return findings;
}
