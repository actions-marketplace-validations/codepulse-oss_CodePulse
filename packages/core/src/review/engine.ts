import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { TokenBudgetExceededError, type ByokAiClient } from '../ai/provider.js';
import type { CodePulseDatabase } from '../db/database.js';
import { GitAdapter, type DiffFile } from '../git/git-adapter.js';
import { TreeSitterGraphIndexer } from '../graph/tree-sitter-indexer.js';
import { resolveSemanticCallEdges } from '../graph/semantic-resolver.js';
import { computeGraphDelta } from '../graph/graph-delta.js';
import { evaluateConstitutionRules } from '../constitution/constitution-compiler.js';
import { filterDiagnosticsToDiff } from '../sast/normalizer.js';
import { scanDependenciesWithOsv } from '../sast/osv-scanner.js';
import { runSastSuite } from '../sast/runner.js';
import { runCrossLayerDriftRadar } from '../audit/cross-layer-radar.js';
import { applyCompliancePackTags, runCompliancePackChecks, type CompliancePackId } from '../audit/compliance.js';
import { runExtendedDetectors } from '../audit/extended-detectors.js';
import { annotateFindingsReachability } from '../audit/reachability.js';
import { detectAiSlopAndHallucinations } from '../audit/slop-detector.js';
import { filterFindingsByBaseline } from '../audit/baseline.js';
import { enrichFindingsArcheology } from '../audit/archeology.js';
import { scanSeoAndGeo } from '../audit/seo-geo-scanner.js';
import { runSqlAndRlsAudit } from '../audit/sql-rls-auditor.js';
import { runDataIntegrityScanner } from '../audit/data-integrity-scanner.js';
import { runCrossFileTaintTracker } from '../audit/taint-tracker.js';
import { runLlmSecurityScanner } from '../audit/llm-security-scanner.js';
import { runLogicRaceIdorScanner } from '../audit/logic-race-idor-scanner.js';
import { runBugVariantHunter } from '../audit/variant-hunter.js';
import { runArchitectureAndI18nAudit } from '../audit/architecture-i18n-auditor.js';
import { runMigrationReplayAudit } from '../audit/migration-replay.js';
import { runEnvConfigParityAudit } from '../audit/env-parity.js';
import { runDeepIacScanner } from '../audit/iac-scanner.js';
import { analyzeDeadCodeAndUnusedDeps } from '../audit/dead-code-analyzer.js';
import { analyzeBehavioralDiff } from '../audit/behavioral-diff.js';
import { runUniversalDomainScanners } from '../audit/universal-domain-scanners.js';
import { analyzeDiffCoverage } from '../testing/coverage-analyzer.js';
import { runTestSuiteAudit } from '../testing/test-suite-runner.js';
import { filterFindingsByMemory } from './memory.js';
import {
  alignBudgetForScanMode,
  executeAgentReadOnlyTool,
  extractJsonObjectSafe,
  isEligibleAiSourceFile,
  runGlobalCrossModuleSynthesisPass,
  runIndependentVerifierStage,
  type AgentToolCall
} from './pipeline-stages.js';
import {
  mapSeverityToTier,
  type AstEdgeRecord,
  type AstNodeRecord,
  isDeepAuditDepth,
  type AuditDepth,
  type BlastRadiusQueryResult,
  type FindingCategory,
  type FindingSeverity,
  type NormalizedDiagnostic,
  type ReviewFinding,
  type ReviewMode,
  type ReviewOutput,
  type ReviewTarget
} from '../types/review.js';
import {
  IGNORED_WALK_DIRS,
  MAX_SCAN_MINIFIED_LINE_CHARS,
  MAX_SCAN_TEXT_FILE_BYTES,
  isIgnoredAssetFile,
  maskSecrets,
  readTextLinesStreaming,
  resolveSafeDirectory,
  safeResolveInside,
  toPosixPath,
  yieldEventLoop
} from '../utils/platform.js';
import { buildReviewBundles, type ReviewBundle } from './bundler.js';
import { buildValidatedReviewOutput, validateAndFilterFindings } from './validator.js';

export interface ReviewProgressEvent {
  timestamp: string;
  jobId?: string;
  lane: string;
  stage: string;
  progress: number;
  message: string;
}

export interface ReviewRunRequest {
  repoId: string;
  repoPath: string;
  target: ReviewTarget;
  mode: ReviewMode;
  auditDepth?: AuditDepth;
  executeTests?: boolean;
  baseRef?: string;
  headRef?: string;
  prNumber?: number;
  prScope?: 'auto_incremental' | 'full_pr' | 'single_commit';
  targetCommitSha?: string;
  onDeepenNeeded?: (missingSha: string) => Promise<void>;
  directoryPath?: string;
  enableExternalSast?: boolean;
  enableOsv?: boolean;
  minSeverity?: FindingSeverity;
  explicitUserCap?: number;
  aiClient?: ByokAiClient;
  aiClientsByStage?: {
    discovery?: ByokAiClient;
    verifier?: ByokAiClient;
    autofix?: ByokAiClient;
  };
  concurrency?: number;
  signal?: AbortSignal;
  onEvent?: (event: ReviewProgressEvent) => void;
}

interface AiRawFinding {
  severity: FindingSeverity;
  confidence: number;
  category: FindingCategory;
  title: string;
  body: string;
  file: string;
  line_start: number;
  line_end: number;
  symbol?: string;
  recommendation: string;
  patch_suggestion?: string;
  evidence?: string;
}

interface DebateReviewOutput {
  agreed: Array<AiRawFinding & { reviewer_argument: string; skeptic_argument: string; resolution_note: string }>;
  contested: Array<AiRawFinding & { reviewer_argument: string; skeptic_argument: string; resolution_note: string }>;
  refuted_count?: number;
}

function extractJsonObject<T>(text: string): T | null {
  const cleaned = text.trim().replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/i, '').trim();
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    const start = cleaned.indexOf('{');
    const end = cleaned.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(cleaned.slice(start, end + 1)) as T;
      } catch {
        return null;
      }
    }
    return null;
  }
}

export class CodePulseReviewEngine {
  private readonly indexer: TreeSitterGraphIndexer;

  constructor(private readonly db: CodePulseDatabase) {
    this.indexer = new TreeSitterGraphIndexer(db);
  }

  private emit(req: ReviewRunRequest, lane: string, stage: string, progress: number, message: string): void {
    req.onEvent?.({
      timestamp: new Date().toISOString(),
      lane,
      stage,
      progress,
      message
    });
  }

  private async runDetectorGuarded<T>(
    req: ReviewRunRequest,
    detectorName: string,
    fn: () => Promise<T>,
    fallback: T,
    timeoutMs = 25_000
  ): Promise<T> {
    if (req.signal?.aborted) {
      throw new DOMException('Review aborted', 'AbortError');
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Detector "${detectorName}" timed out after ${timeoutMs}ms`)), timeoutMs);
      });
      const res = await Promise.race([fn(), timeoutPromise]);
      await yieldEventLoop();
      return res;
    } catch (err) {
      if (req.signal?.aborted || (err as Error)?.name === 'AbortError') {
        throw err;
      }
      this.emit(
        req,
        'audit',
        'detector_warning',
        50,
        `Detector ${detectorName} isolated after error: ${(err as Error)?.message || String(err)}`
      );
      return fallback;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Execute the full Hybrid Deterministic + AST Blast-Radius + Multi-Pass AI + Position-Drift Review pipeline.
   */
  async runReview(req: ReviewRunRequest): Promise<ReviewOutput> {
    if (req.mode === 'test-suite') {
      const git = new GitAdapter(req.repoPath);
      const isGit = await git.isGitRepo();
      this.emit(req, 'testing', 'index_graph', 10, 'Indexing AST graph for Test Suite risk analysis...');
      await this.indexer.indexRepository(req.repoId, req.repoPath, undefined, req.signal);
      const nodes = this.db.getAstNodesForRepo(req.repoId);
      const edges = this.db.getAstEdgesForRepo(req.repoId);
      const files = isGit ? await git.listTrackedFiles() : Array.from(new Set(nodes.map((n) => n.file)));
      const res = await runTestSuiteAudit({
        repoPath: req.repoPath,
        files,
        nodes,
        edges,
        executeTests: req.executeTests ?? true,
        generateTopScaffolds: true,
        aiClient: req.aiClient,
        onProgress: (p, msg) => this.emit(req, 'testing', 'test_suite', p, msg)
      });
      return res.outputSummary;
    }

    if (req.mode === 'seo-geo') {
      this.emit(req, 'seo-geo', 'seo_geo_scan', 15, 'Running Technical SEO & GEO AI Search Visibility audit...');
      const seoRes = await scanSeoAndGeo({
        repoPath: req.repoPath,
        aiClient: req.aiClient,
        onProgress: (p, msg) => this.emit(req, 'seo-geo', 'seo_geo_scan', p, msg)
      });
      const memFiltered = await filterFindingsByMemory(req.repoPath, seoRes.findings);
      const summary = [
        `Audited ${seoRes.checkedFiles} web file(s) for Technical SEO & GEO AI Search Visibility.`,
        `SEO Score: ${seoRes.seoScore}/100 · GEO Visibility Score: ${seoRes.geoScore}/100.`,
        `Findings: ${memFiltered.findings.length} open (${memFiltered.suppressedCount} muted by team memory).`
      ].join(' ');
      this.emit(req, 'core', 'completed', 100, 'SEO & GEO audit complete.');
      return buildValidatedReviewOutput(summary, memFiltered.findings, [], {
        seoScore: seoRes.seoScore,
        geoScore: seoRes.geoScore
      });
    }

    const git = new GitAdapter(req.repoPath);
    const isGit = await git.isGitRepo();

    this.emit(req, 'core', 'collect_diff', 10, `Collecting changes for target "${req.target}"...`);
    let prScopeMeta: {
      effectiveScope?: 'incremental_delta' | 'full_pr' | 'single_commit';
      effectiveHeadSha?: string | null;
      scopeNote?: string;
    } = {};
    const diffFiles = await this.collectTargetDiff(req, git, isGit, (meta) => {
      prScopeMeta = meta;
    });

    if (diffFiles.length === 0) {
      return buildValidatedReviewOutput(
        prScopeMeta.scopeNote
          ? `${prScopeMeta.scopeNote} No modified or target files found to review.`
          : 'No modified or target files found to review.',
        [],
        ['Make changes or specify a valid branch/directory target to scan.'],
        {
          pipelineMetrics: {
            stagesCompleted: 1,
            filesAuditedByAi: 0,
            totalEligibleFiles: 0,
            actualTokensUsed: 0,
            agent2VerifiedCount: 0,
            agent2RefutedCount: 0,
            ...(prScopeMeta.effectiveScope ? { prEffectiveScope: prScopeMeta.effectiveScope } : {}),
            ...(prScopeMeta.scopeNote ? { prScopeNote: prScopeMeta.scopeNote } : {})
          }
        }
      );
    }

    const changedPaths = diffFiles.map((f) => toPosixPath(f.newPath));

    // 1. Incremental Tree-sitter AST Graph Update & Semantic Resolution + Graph Delta
    const isWholeRepoScope = req.target === 'directory' || req.target === 'main_full';
    const beforeNodes = this.db.getAstNodesForRepo(req.repoId);
    const beforeEdges = this.db.getAstEdgesForRepo(req.repoId);
    this.emit(req, 'ast', 'index_graph', 25, `Updating Tree-sitter AST graph for ${changedPaths.length} file(s)...`);
    await this.indexer.indexRepository(req.repoId, req.repoPath, undefined, req.signal);
    if (req.signal?.aborted) throw new DOMException('Review aborted', 'AbortError');
    const nodes = this.db.getAstNodesForRepo(req.repoId);
    const rawEdges = this.db.getAstEdgesForRepo(req.repoId);
    const semRes = await resolveSemanticCallEdges({ repoId: req.repoId, repoPath: req.repoPath, nodes, edges: rawEdges }).catch(() => ({
      edges: rawEdges,
      resolvedTargetCount: 0
    }));
    const edges = semRes.edges;

    const graphDelta =
      beforeNodes.length > 0 && !isWholeRepoScope
        ? computeGraphDelta({
            changedFiles: changedPaths,
            beforeNodes,
            beforeEdges,
            afterNodes: nodes,
            afterEdges: edges
          })
        : {
            brokenCallers: [],
            newlyExposedRoutes: [],
            newCrossFileEdgesCount: 0,
            impactedUneditedFiles: [] as string[],
            findings: []
          };

    const blastByFile = new Map<string, BlastRadiusQueryResult>();
    for (const file of changedPaths) {
      blastByFile.set(file, this.indexer.queryBlastRadius(req.repoId, [file]));
    }

    // 2. Deterministic SAST + Secret + Linter Suite
    this.emit(req, 'security', 'sast_scan', 40, 'Running deterministic SAST & secret checks...');
    const sastRes = await runSastSuite({
      repoPath: req.repoPath,
      files: changedPaths,
      enableExternalTools: req.enableExternalSast ?? true,
      signal: req.signal
    });

    const filteredDiags =
      !isWholeRepoScope &&
      (req.target === 'local_uncommitted' || req.target === 'branch_diff' || req.target === 'pr')
        ? filterDiagnosticsToDiff(sastRes.diagnostics, diffFiles, 'diff_context')
        : sastRes.diagnostics;

    const candidates: ReviewFinding[] = [
      ...filteredDiags.map((d) => this.diagnosticToFinding(d, blastByFile.get(d.file))),
      ...graphDelta.findings
    ];

    const blastFn = (f: string) =>
      blastByFile.get(toPosixPath(f)) ?? this.indexer.queryBlastRadius(req.repoId, [toPosixPath(f)]);

    // 2.0 Behavioral Diff Analysis (detects auth/CSRF guard removals & summarizes side-effect deltas for AI context)
    const behavioral = !isWholeRepoScope ? analyzeBehavioralDiff(diffFiles) : null;
    if (behavioral) {
      for (const pf of behavioral.perFile) {
        if (!pf.guardRemoved) continue;
        if (/(?:^|\/)(?:__tests__|tests?|e2e|fixtures?)\/|(?:\.test\.|\.spec\.)/i.test(pf.file)) continue;
        const df = diffFiles.find((d) => toPosixPath(d.newPath) === pf.file);
        const anchorLine = df?.hunks[0]?.addedLines[0] ?? df?.hunks[0]?.newStart ?? 1;
        const blast = blastFn(pf.file);
        candidates.push({
          id: `beh-${crypto.createHash('sha1').update(`CP-BEHAVIOR-GUARD-REMOVED:${pf.file}:${anchorLine}`).digest('hex').slice(0, 10)}`,
          severity: 'high',
          tier: mapSeverityToTier('high'),
          confidence: 0.9,
          category: 'auth',
          title: `Authorization / CSRF guard removed in \`${pf.file}\` without replacement`,
          body: pf.deltas.join(' '),
          file: pf.file,
          line_start: Math.max(1, anchorLine),
          line_end: Math.max(1, anchorLine),
          source: 'ast',
          rule_id: 'CP-BEHAVIOR-GUARD-REMOVED',
          cwe: 'CWE-862',
          corroborated_by: ['behavioral-diff'],
          blast_radius: {
            risk_score: Math.max(65, blast?.riskScore ?? 65),
            direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
            affected_tests: blast?.affectedTests ?? [],
            impacted_files: blast?.dependents ?? []
          },
          recommendation:
            'Confirm whether removing this authentication, RBAC, or CSRF guard was intentional; restore the guard or enforce equivalent middleware upstream.',
          status: 'open'
        });
      }
    }

    // 2a. Deterministic Repo Constitution Enforcement (0ms / 0 tokens)
    const constRes = await this.runDetectorGuarded(
      req,
      'constitution',
      () => evaluateConstitutionRules({ repoPath: req.repoPath, files: changedPaths }),
      { findings: [], evaluatedRules: 0, elapsedMs: 0 }
    );
    candidates.push(...constRes.findings);

    // 2b. Extended 7-Family Detectors (A11y, Dead Code, Perf/N+1, Env, Reliability, i18n, Docker/CI)
    if (req.mode !== 'fast') {
      this.emit(req, 'audit', 'extended_detectors', 48, 'Running extended detectors (A11y, Perf/N+1, Reliability, Env, CI)...');
      const allTrackedOrChanged =
        req.mode === 'comprehensive' && isWholeRepoScope && isGit
          ? Array.from(new Set([...changedPaths, ...(await git.listTrackedFiles()).filter(isEligibleAiSourceFile)]))
          : changedPaths;
      const extDiags = await this.runDetectorGuarded(
        req,
        'extended-detectors',
        () =>
          runExtendedDetectors({
            repoPath: req.repoPath,
            files: allTrackedOrChanged,
            unlimited: req.mode === 'comprehensive' || isDeepAuditDepth(req.auditDepth),
            signal: req.signal
          }),
        [],
        40_000
      );
      for (const d of extDiags) {
        candidates.push(this.diagnosticToFinding(d, blastByFile.get(d.file)));
      }
    }

    // 2c. Zero-Token OSV 13-Lockfile CVE + License Scan & Fault-Isolated Deterministic Domain Suite
    const manifestChanged = changedPaths.some((f) =>
      /(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements\.txt|poetry\.lock|Pipfile\.lock|pyproject\.toml|Cargo\.toml|Cargo\.lock|go\.mod|go\.sum|pom\.xml|build\.gradle(?:\.kts)?|Gemfile\.lock|composer\.lock|packages\.lock\.json|\.csproj)$/i.test(
        f
      )
    );
    if (req.enableOsv !== false && (manifestChanged || req.mode !== 'fast')) {
      const osv = await this.runDetectorGuarded(
        req,
        'osv-scanner',
        () => scanDependenciesWithOsv({ repoPath: req.repoPath, db: this.db }),
        { diagnostics: [], checkedCount: 0, offlineFallback: true },
        30_000
      );
      for (const d of osv.diagnostics) {
        candidates.push(this.diagnosticToFinding(d, blastByFile.get(d.file)));
      }
    }

    if (req.mode === 'fast') {
      // Fast Gate still runs zero-token high-signal IaC, SQL/RLS, Race/IDOR, and Universal Domain checks on changed files
      const fastSettled = await Promise.allSettled([
        this.runDetectorGuarded(req, 'iac-scanner', () => runDeepIacScanner(req.repoPath, changedPaths), {
          findings: [],
          diagnostics: [],
          scannedFiles: []
        }),
        this.runDetectorGuarded(
          req,
          'sql-rls',
          () => runSqlAndRlsAudit({ repoPath: req.repoPath, files: changedPaths, astNodes: nodes, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'logic-race-idor',
          () => runLogicRaceIdorScanner({ repoPath: req.repoPath, files: changedPaths, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'universal-domain',
          () =>
            runUniversalDomainScanners({
              repoPath: req.repoPath,
              files: changedPaths,
              blastLookup: blastFn,
              signal: req.signal
            }),
          []
        )
      ]);
      for (const item of fastSettled) {
        if (item.status === 'fulfilled') {
          if (Array.isArray(item.value)) candidates.push(...item.value);
          else candidates.push(...item.value.findings);
        }
      }
    } else {
      // Unified Fault-Isolated Deterministic Suite across ALL deep/PR modes (debate, ultrareview, adversarial, security, deep, comprehensive)
      this.emit(req, 'audit', 'domain_scanners', 52, 'Running fault-isolated multi-domain deterministic analyzers...');
      const allMigrationCandidates = Array.from(new Set([...changedPaths, ...nodes.map((n) => n.file)]));
      const settled = await Promise.allSettled([
        this.runDetectorGuarded(req, 'cross-layer-radar', () => runCrossLayerDriftRadar(req.repoPath, nodes), []),
        this.runDetectorGuarded(req, 'iac-scanner', () => runDeepIacScanner(req.repoPath, changedPaths), {
          findings: [],
          diagnostics: [],
          scannedFiles: []
        }),
        this.runDetectorGuarded(
          req,
          'sql-rls',
          () => runSqlAndRlsAudit({ repoPath: req.repoPath, files: changedPaths, astNodes: nodes, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'data-integrity',
          () => runDataIntegrityScanner({ repoPath: req.repoPath, files: changedPaths, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'taint-tracker',
          () => runCrossFileTaintTracker({ repoPath: req.repoPath, files: changedPaths, nodes, edges, blastLookup: blastFn }),
          [],
          35_000
        ),
        this.runDetectorGuarded(
          req,
          'llm-security',
          () => runLlmSecurityScanner({ repoPath: req.repoPath, files: changedPaths, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'logic-race-idor',
          () => runLogicRaceIdorScanner({ repoPath: req.repoPath, files: changedPaths, blastLookup: blastFn }),
          []
        ),
        this.runDetectorGuarded(
          req,
          'arch-i18n',
          () => runArchitectureAndI18nAudit({ repoPath: req.repoPath, files: changedPaths, nodes, edges }),
          { findings: [], metrics: [], splitPlans: [] }
        ),
        this.runDetectorGuarded(
          req,
          'migration-replay',
          () => runMigrationReplayAudit({ repoPath: req.repoPath, files: allMigrationCandidates }),
          { findings: [], migrationsReplayed: 0, tables: {} }
        ),
        this.runDetectorGuarded(
          req,
          'env-parity',
          () => runEnvConfigParityAudit({ repoPath: req.repoPath, files: changedPaths }),
          { findings: [], usedVarsCount: 0, documentedVarsCount: 0, undocumentedVars: [], publicSecretExposures: [] }
        ),
        this.runDetectorGuarded(
          req,
          'universal-domain',
          () =>
            runUniversalDomainScanners({
              repoPath: req.repoPath,
              files: changedPaths,
              blastLookup: blastFn,
              signal: req.signal
            }),
          [],
          35_000
        )
      ]);
      for (const s of settled) {
        if (s.status !== 'fulfilled') continue;
        const val = s.value;
        if (Array.isArray(val)) {
          candidates.push(...val);
        } else if (val && Array.isArray(val.findings)) {
          candidates.push(...val.findings);
        }
      }

      if (isWholeRepoScope && (req.mode === 'comprehensive' || isDeepAuditDepth(req.auditDepth))) {
        const deadRes = await this.runDetectorGuarded(
          req,
          'dead-code',
          () => analyzeDeadCodeAndUnusedDeps(req.repoPath, nodes, edges),
          null,
          35_000
        );
        if (deadRes?.findings?.length) {
          candidates.push(...deadRes.findings);
        }
      }
    }

    // 2d. AI Hallucination & Slop Detector (`CP-SLOP-*`)
    const slopDiags = await this.runDetectorGuarded(
      req,
      'slop-detector',
      () =>
        detectAiSlopAndHallucinations({
          repoPath: req.repoPath,
          files: changedPaths,
          astNodes: nodes
        }),
      []
    );
    for (const d of slopDiags) {
      candidates.push(this.diagnosticToFinding(d, blastByFile.get(d.file)));
    }

    // 2e. Technical SEO & GEO AI Search Visibility Audit (Full in comprehensive whole-repo + PR Web/SEO Regression Shield on touched web files)
    let seoScore: number | undefined;
    let geoScore: number | undefined;
    const touchesWebOrSeoFiles = changedPaths.some((f) =>
      /(?:^|\/)(?:app|pages|routes|src\/pages|src\/app|src\/routes|public)\/.*\.(?:tsx|jsx|vue|svelte|astro|html)$|(?:^|\/)(?:robots\.(?:txt|ts|js)|sitemap\.(?:xml|ts|js)|llms(?:-full)?\.txt|manifest\.(?:webmanifest|json)|next\.config\.[A-Za-z]+|nuxt\.config\.[A-Za-z]+|astro\.config\.[A-Za-z]+)$/i.test(
        f
      )
    );
    if (req.mode === 'comprehensive' && isWholeRepoScope) {
      const seoFiles = isGit ? await git.listTrackedFiles() : changedPaths;
      const seoRes = await this.runDetectorGuarded(
        req,
        'seo-geo',
        () =>
          scanSeoAndGeo({
            repoPath: req.repoPath,
            files: seoFiles,
            aiClient: req.aiClient
          }),
        null,
        35_000
      );
      if (seoRes && seoRes.checkedFiles > 0) {
        candidates.push(...seoRes.findings);
        seoScore = seoRes.seoScore;
        geoScore = seoRes.geoScore;
      }
    } else if (!isWholeRepoScope && req.mode !== 'fast' && touchesWebOrSeoFiles) {
      const seoDeltaRes = await this.runDetectorGuarded(
        req,
        'seo-geo-pr-shield',
        () =>
          scanSeoAndGeo({
            repoPath: req.repoPath,
            files: changedPaths,
            changedOnly: true
          }),
        null,
        20_000
      );
      if (seoDeltaRes && seoDeltaRes.findings.length > 0) {
        candidates.push(...seoDeltaRes.findings);
      }
    }

    // 2f. Diff / Patch Test Coverage Analysis (LCOV / Istanbul / Cobertura / Go cover.out)
    const coverageRes = await this.runDetectorGuarded(
      req,
      'diff-coverage',
      () => analyzeDiffCoverage(req.repoPath, diffFiles),
      {
        findings: [],
        uncoveredByFile: [],
        summary: {
          detected: false,
          changedLinesTotal: 0,
          changedLinesCovered: 0,
          patchCoveragePercent: 100
        }
      }
    );
    if (coverageRes.findings.length > 0) {
      candidates.push(...coverageRes.findings);
    }

    // 3. Smart File Bundling & Concurrent Multi-Stage AI Pipeline
    const bundles = buildReviewBundles(diffFiles, nodes, edges);
    const eligibleDiffFiles = changedPaths.filter(isEligibleAiSourceFile);
    alignBudgetForScanMode(req.aiClient, {
      mode: req.mode,
      auditDepth: req.auditDepth,
      filesCount: Math.max(1, eligibleDiffFiles.length),
      explicitUserCap: req.explicitUserCap
    });

    if (req.signal?.aborted) throw new DOMException('Review aborted', 'AbortError');
    let stagesCompleted = 1;
    let filesAuditedByAi = 0;
    let budgetStoppedEarly = false;
    let budgetWarning: string | undefined;
    let lastAiError: string | undefined;
    let agent2VerifiedCount = 0;
    let agent2ContestedCount = 0;
    let agent2RefutedCount = 0;

    const discoveryClient = req.aiClientsByStage?.discovery ?? req.aiClient;
    const verifierClient = req.aiClientsByStage?.verifier ?? discoveryClient ?? req.aiClient;
    const discoveryReq = discoveryClient && discoveryClient !== req.aiClient ? { ...req, aiClient: discoveryClient } : req;

    if (discoveryClient?.isConfigured()) {
      stagesCompleted = 2;
      const stageMsg =
        req.mode === 'ultrareview' || req.mode === 'comprehensive'
          ? `Stage 2 Agentic Ultrareview across ${bundles.length} cohesive bundle(s)...`
          : `Stage 2 ${req.mode} AI review across ${bundles.length} cohesive bundle(s)...`;
      this.emit(req, 'ai', 'bundle_review', 60, stageMsg);
      const activeBundles = req.mode === 'fast' ? bundles.slice(0, 4) : bundles;
      const runRes = await this.runBundlesConcurrently(
        discoveryReq,
        activeBundles,
        filteredDiags,
        blastByFile,
        nodes,
        edges,
        behavioral?.summary
      );
      candidates.push(...runRes.findings);
      filesAuditedByAi = runRes.filesAuditedCount;
      budgetStoppedEarly = runRes.budgetStoppedEarly;
      budgetWarning = runRes.budgetWarning;
      lastAiError = runRes.lastAiError;

      // Stage 3: Global Cross-Module & Temporal Synthesis Pass (comprehensive / ultrareview / deep across multi-file scope)
      if (
        !budgetStoppedEarly &&
        (req.mode === 'comprehensive' || req.mode === 'ultrareview' || req.mode === 'deep') &&
        bundles.length > 0
      ) {
        stagesCompleted = 3;
        this.emit(req, 'ai', 'cross_module_synthesis', 76, 'Stage 3 Global Cross-Module & Temporal Synthesis...');
        const synth = await runGlobalCrossModuleSynthesisPass({
          aiClient: verifierClient ?? discoveryClient,
          repoId: req.repoId,
          repoPath: req.repoPath,
          repoName: path.basename(req.repoPath),
          nodes,
          edges,
          sliceSummaries: bundles.map((b) => ({
            name: b.name,
            domain: b.domain,
            fileCount: b.files.length,
            files: b.files.map((f) => f.newPath),
            riskScore: 60
          })),
          candidates,
          blastLookup: (file) => blastByFile.get(file) ?? this.indexer.queryBlastRadius(req.repoId, [file])
        });
        candidates.push(...synth.findings);
        if (synth.stoppedEarly && synth.budgetWarning) {
          budgetStoppedEarly = true;
          budgetWarning = synth.budgetWarning;
        }
      }
    } else {
      this.emit(req, 'ai', 'deterministic_only', 72, 'No AI key configured — using deterministic AST + SAST results.');
    }

    // 4. Deterministic Position-Drift Validation, Memory Suppression & Stage 4 Agent-2 Tool-Using Verification
    this.emit(req, 'validator', 'position_validation', 84, 'Validating file coordinates, exploit reachability, and baseline filters...');
    const restrictToChangedFiles = !isWholeRepoScope;
    const allowedDeltaFiles = new Set([...changedPaths, ...graphDelta.impactedUneditedFiles]);
    const { findings: validatedFindings, stats } = await validateAndFilterFindings(req.repoPath, candidates, {
      astNodes: nodes,
      minSeverity: req.minSeverity ?? 'low',
      ...(restrictToChangedFiles ? { validFiles: allowedDeltaFiles } : {})
    });
    const memFiltered = await filterFindingsByMemory(req.repoPath, validatedFindings);
    const baselineFiltered = await filterFindingsByBaseline(req.repoPath, memFiltered.findings);

    let postVerifyFindings = baselineFiltered.findings;
    if (
      verifierClient?.isConfigured() &&
      !budgetStoppedEarly &&
      postVerifyFindings.length > 0 &&
      (req.mode === 'adversarial' || req.mode === 'ultrareview' || req.mode === 'comprehensive')
    ) {
      stagesCompleted = Math.max(stagesCompleted, req.mode === 'comprehensive' || req.mode === 'ultrareview' ? 4 : 3);
      this.emit(req, 'validator', 'agent2_verifier', 91, 'Stage 4 Independent Agent-2 verifying findings with AST & git tools...');
      const verifyRes = await runIndependentVerifierStage({
        aiClient: verifierClient,
        repoPath: req.repoPath,
        nodes,
        edges,
        candidates: postVerifyFindings,
        contextSummary: `Mode: ${req.mode}, Files: ${changedPaths.slice(0, 15).join(', ')}`
      });
      postVerifyFindings = verifyRes.verifiedFindings;
      agent2VerifiedCount = verifyRes.verifiedCount;
      agent2ContestedCount = verifyRes.contestedCount;
      agent2RefutedCount = verifyRes.refutedCount;
      if (verifyRes.stoppedEarly && verifyRes.budgetWarning) {
        budgetStoppedEarly = true;
        budgetWarning = verifyRes.budgetWarning;
      }
    }

    // Stage 5: Deterministic Bug Variant Hunter (sweeps sibling files for structural clones of confirmed Critical/High bugs)
    if (
      req.mode !== 'fast' &&
      postVerifyFindings.some((f) => f.severity === 'critical' || f.severity === 'high')
    ) {
      this.emit(req, 'audit', 'variant_hunter', 95, 'Stage 5 Hunting structural sibling variants of confirmed high-impact bugs...');
      const variantPool = Array.from(new Set([...changedPaths, ...nodes.map((n) => toPosixPath(n.file))]));
      const variantRes = await this.runDetectorGuarded(
        req,
        'variant-hunter',
        () =>
          runBugVariantHunter({
            repoPath: req.repoPath,
            files: variantPool,
            confirmedFindings: postVerifyFindings,
            blastLookup: blastFn,
            maxVariants: isWholeRepoScope ? 15 : 6
          }),
        { variants: [], scannedFiles: 0 },
        20_000
      );
      if (variantRes.variants.length > 0) {
        stagesCompleted = Math.max(stagesCompleted, 5);
        for (const v of variantRes.variants) {
          v.corroborated_by = Array.from(new Set([...(v.corroborated_by ?? []), 'variant-hunter']));
          postVerifyFindings.push(v);
        }
      }
    }

    const activePacks = this.db.getSetting<CompliancePackId[]>('audit.compliancePacks', []) ?? [];
    if (activePacks.length > 0) {
      const compFindings = await runCompliancePackChecks(req.repoPath, changedPaths, activePacks);
      postVerifyFindings.push(...compFindings);
    }
    const reachabilityAnnotated = annotateFindingsReachability(postVerifyFindings, nodes, edges);
    const taggedFindings = applyCompliancePackTags(reachabilityAnnotated, activePacks);
    const findings = isGit ? await enrichFindingsArcheology(req.repoPath, taggedFindings) : taggedFindings;

    const actualTokensUsed =
      (discoveryClient?.budgeter.getUsedTokens() ?? 0) +
      (verifierClient && verifierClient.budgeter !== discoveryClient?.budgeter ? verifierClient.budgeter.getUsedTokens() : 0);
    const totalSuppressed = memFiltered.suppressedCount + baselineFiltered.suppressedCount;
    const totalEligible = Math.max(filesAuditedByAi, eligibleDiffFiles.length);
    const aiWarningLine =
      discoveryClient?.isConfigured() && totalEligible > 0 && filesAuditedByAi === 0 && lastAiError
        ? `AI Warning: 0/${totalEligible} files audited by AI — ${maskSecrets(lastAiError)}`
        : '';
    const summary = [
      prScopeMeta.scopeNote ? `[${prScopeMeta.scopeNote}]` : '',
      `Scanned ${changedPaths.length} file(s) across ${bundles.length} cohesive bundle(s) in \`${req.mode}\` mode.`,
      discoveryClient?.isConfigured()
        ? `AI audited ${filesAuditedByAi}/${totalEligible} eligible file(s) (${actualTokensUsed.toLocaleString()} tokens, Agent-2 verified: ${agent2VerifiedCount}, refuted: ${agent2RefutedCount}).`
        : '',
      aiWarningLine,
      coverageRes.summary.detected
        ? `Patch Coverage: ${coverageRes.summary.patchCoveragePercent}% (${coverageRes.summary.changedLinesCovered}/${coverageRes.summary.changedLinesTotal} lines).`
        : '',
      seoScore !== undefined ? `SEO ${seoScore}/100 · GEO ${geoScore}/100.` : '',
      `Tools: ${sastRes.toolsExecuted.join(', ')}.`,
      `Findings: ${findings.length} verified (${stats.droppedDrift} coordinate-drift dropped, ${stats.deduplicated} deduplicated, ${totalSuppressed} muted by memory/baseline).`,
      budgetWarning ? `Budget Notice: ${budgetWarning}` : ''
    ]
      .filter(Boolean)
      .join(' ');

    this.emit(
      req,
      'core',
      'completed',
      100,
      aiWarningLine ? `Completed with ${aiWarningLine}` : 'Review complete.'
    );
    return buildValidatedReviewOutput(summary, findings, [], {
      ...(seoScore !== undefined ? { seoScore } : {}),
      ...(geoScore !== undefined ? { geoScore } : {}),
      ...(coverageRes.summary.detected ? { coverageSummary: coverageRes.summary } : {}),
      pipelineMetrics: {
        stagesCompleted,
        filesAuditedByAi,
        totalEligibleFiles: totalEligible,
        actualTokensUsed,
        agent2VerifiedCount,
        agent2RefutedCount,
        agent2ContestedCount,
        ...(discoveryClient?.isConfigured() ? { discoveryModel: `${discoveryClient.config.provider}/${discoveryClient.config.model}` } : {}),
        ...(verifierClient?.isConfigured() ? { verifierModel: `${verifierClient.config.provider}/${verifierClient.config.model}` } : {}),
        ...(budgetStoppedEarly ? { budgetStoppedEarly: true } : {}),
        ...(budgetWarning ? { budgetWarning } : {}),
        ...(lastAiError ? { lastAiError: maskSecrets(lastAiError).slice(0, 260) } : {}),
        ...(prScopeMeta.effectiveScope ? { prEffectiveScope: prScopeMeta.effectiveScope } : {}),
        ...(prScopeMeta.scopeNote ? { prScopeNote: prScopeMeta.scopeNote } : {})
      }
    });
  }

  private async collectTargetDiff(
    req: ReviewRunRequest,
    git: GitAdapter,
    isGit: boolean,
    onPrScopeMeta?: (meta: {
      effectiveScope?: 'incremental_delta' | 'full_pr' | 'single_commit';
      effectiveHeadSha?: string | null;
      scopeNote?: string;
    }) => void
  ): Promise<DiffFile[]> {
    if (req.target === 'local_uncommitted' && isGit) {
      return git.getLocalUncommittedDiff();
    }
    if ((req.target === 'branch_diff' || req.target === 'pr') && isGit) {
      if (req.target === 'pr' || req.prScope || req.targetCommitSha) {
        const cp = req.prNumber ? this.db.getPrReviewCheckpoint(req.repoId, req.prNumber) : null;
        const smart = await git.resolveSmartPrDiff({
          prScope: req.prScope ?? 'full_pr',
          baseRef: req.baseRef,
          headRef: req.headRef ?? 'HEAD',
          lastReviewedHeadSha: cp?.lastReviewedHeadSha ?? null,
          targetCommitSha: req.targetCommitSha,
          onDeepenNeeded: req.onDeepenNeeded
        });
        onPrScopeMeta?.({
          effectiveScope: smart.effectiveScope,
          effectiveHeadSha: smart.effectiveHeadSha,
          scopeNote: smart.scopeNote
        });
        if (smart.scopeNote) {
          this.emit(req, 'git', 'pr_scope', 14, smart.scopeNote);
        }
        return smart.diffFiles;
      }
      return git.getBranchDiff(req.baseRef, req.headRef ?? 'HEAD');
    }

    // directory / main_full fallback: collect ALL eligible files in comprehensive mode without silent truncation
    const root = req.directoryPath ? safeResolveInside(req.repoPath, req.directoryPath) : req.repoPath;
    const files: DiffFile[] = [];
    const tracked = isGit && !req.directoryPath ? await git.listTrackedFiles() : await this.walkFiles(root, req.repoPath, req.signal);
    const nonAssetPaths = tracked.filter((rel) => {
      if (isIgnoredAssetFile(rel)) return false;
      const segments = toPosixPath(rel).split('/');
      return !segments.some((seg) => IGNORED_WALK_DIRS.has(seg));
    });
    const eligiblePaths = nonAssetPaths.filter((rel) => req.mode !== 'comprehensive' || isEligibleAiSourceFile(rel));
    const isUnlimited = req.mode === 'comprehensive' || isDeepAuditDepth(req.auditDepth);
    const pathsToLoad = isUnlimited ? eligiblePaths : eligiblePaths.slice(0, 800);

    for (let i = 0; i < pathsToLoad.length; i++) {
      if (req.signal?.aborted) throw new DOMException('Review aborted', 'AbortError');
      const rel = pathsToLoad[i]!;
      try {
        const abs = path.join(req.repoPath, rel);
        const stat = await fs.stat(abs);
        if (!stat.isFile()) continue;
        // Memory & event-loop guard against huge dumps or minified blobs even in comprehensive mode
        const sizeCap = isUnlimited ? MAX_SCAN_TEXT_FILE_BYTES : 2_000_000;
        if (stat.size > sizeCap) continue;
        const lines = await readTextLinesStreaming(abs, stat.size, {
          maxBytes: sizeCap,
          maxSingleLineChars: MAX_SCAN_MINIFIED_LINE_CHARS
        });
        if (!lines) continue;
        const added = lines.map((_, idx) => idx + 1);
        const rawDiff = lines.join('\n');
        files.push({
          oldPath: rel,
          newPath: rel,
          status: 'modified',
          hunks: [
            {
              oldStart: 1,
              oldCount: lines.length,
              newStart: 1,
              newCount: lines.length,
              header: `@@ -1,${lines.length} +1,${lines.length} @@`,
              addedLines: added,
              deletedLines: [],
              content: lines.map((l, idx) => `[L${idx + 1}] ${l}`).join('\n')
            }
          ],
          addedLineSet: new Set(added),
          rawDiff
        });
      } catch {
        // skip unreadable
      }
      if ((i + 1) % 8 === 0) {
        await yieldEventLoop();
      }
    }
    return files;
  }

  private async walkFiles(dir: string, base: string, signal?: AbortSignal): Promise<string[]> {
    if (signal?.aborted) throw new DOMException('Review aborted', 'AbortError');
    const out: string[] = [];
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!;
      if (IGNORED_WALK_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        out.push(...(await this.walkFiles(full, base, signal)));
      } else if (e.isFile()) {
        if (isIgnoredAssetFile(e.name)) continue;
        out.push(toPosixPath(path.relative(base, full)));
      }
      if ((i + 1) % 25 === 0) {
        await yieldEventLoop();
      }
    }
    return out;
  }

  private diagnosticToFinding(
    diag: NormalizedDiagnostic,
    blast?: BlastRadiusQueryResult
  ): ReviewFinding {
    return {
      id: `sast-${crypto.createHash('sha1').update(`${diag.ruleId}:${diag.file}:${diag.lineStart}:${diag.message}`).digest('hex').slice(0, 10)}`,
      severity: diag.severity,
      tier: mapSeverityToTier(diag.severity),
      confidence: 0.92,
      category: diag.category,
      title: `[${diag.tool}] ${diag.ruleId}: ${diag.message.slice(0, 90)}`,
      body: diag.message + (diag.snippet ? `\n\nEvidence:\n\`\`\`\n${diag.snippet}\n\`\`\`` : ''),
      file: diag.file,
      line_start: diag.lineStart,
      line_end: diag.lineEnd,
      source: 'sast',
      rule_id: diag.ruleId,
      cwe: diag.cwe,
      cveId: diag.cveId,
      epssScore: diag.epssScore,
      epssPercentile: diag.epssPercentile,
      cisaKev: diag.cisaKev,
      blast_radius: {
        risk_score: blast?.riskScore ?? 20,
        direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
        affected_tests: blast?.affectedTests ?? [],
        impacted_files: blast?.dependents ?? []
      },
      recommendation: diag.suggestion ?? 'Address the static analysis diagnostic.',
      evidence: diag.snippet,
      status: 'open'
    };
  }

  private async runBundlesConcurrently(
    req: ReviewRunRequest,
    bundles: ReviewBundle[],
    sastDiags: NormalizedDiagnostic[],
    blastByFile: Map<string, BlastRadiusQueryResult>,
    nodes: AstNodeRecord[],
    edges: AstEdgeRecord[],
    behavioralSummary?: string
  ): Promise<{
    findings: ReviewFinding[];
    filesAuditedCount: number;
    budgetStoppedEarly: boolean;
    budgetWarning?: string;
    lastAiError?: string;
  }> {
    const isFreePacedProvider =
      req.aiClient?.config.provider === 'pollinations-free' ||
      Boolean(req.aiClient?.config.paceIntervalMs && req.aiClient.config.paceIntervalMs > 0);
    const concurrency = isFreePacedProvider ? 1 : Math.max(1, Math.min(req.concurrency ?? 3, 5));
    const results: ReviewFinding[] = [];
    const auditedFiles = new Set<string>();
    let budgetStoppedEarly = false;
    let budgetWarning: string | undefined;
    let lastAiError: string | undefined;
    let cursor = 0;

    const worker = async () => {
      while (cursor < bundles.length && !budgetStoppedEarly) {
        if (req.signal?.aborted) {
          throw new DOMException('AI bundle review aborted', 'AbortError');
        }
        const bundle = bundles[cursor++]!;
        try {
          const bundleFindings = await this.reviewSingleBundle(
            req,
            bundle,
            sastDiags,
            blastByFile,
            nodes,
            edges,
            behavioralSummary
          );
          results.push(...bundleFindings);
          for (const bf of bundle.files) auditedFiles.add(toPosixPath(bf.newPath));
        } catch (err) {
          if (req.signal?.aborted || (err as Error)?.name === 'AbortError') throw err;
          if (err instanceof TokenBudgetExceededError) {
            budgetStoppedEarly = true;
            budgetWarning = err.message;
            this.emit(req, 'ai', 'budget_limit', 74, `Budget limit reached at bundle ${bundle.name}: ${err.message}`);
            break;
          }
          lastAiError = (err as Error)?.message || String(err);
          this.emit(req, 'ai', 'bundle_warning', 70, `Bundle ${bundle.name} AI pass skipped: ${lastAiError}`);
        }
      }
    };

    await Promise.all(Array.from({ length: Math.min(concurrency, bundles.length) }, () => worker()));
    return { findings: results, filesAuditedCount: auditedFiles.size, budgetStoppedEarly, budgetWarning, lastAiError };
  }

  private async reviewSingleBundle(
    req: ReviewRunRequest,
    bundle: ReviewBundle,
    sastDiags: NormalizedDiagnostic[],
    blastByFile: Map<string, BlastRadiusQueryResult>,
    nodes: AstNodeRecord[],
    edges: AstEdgeRecord[],
    behavioralSummary?: string
  ): Promise<ReviewFinding[]> {
    const ai = req.aiClient!;
    const bundleFiles = new Set(bundle.files.map((f) => toPosixPath(f.newPath)));
    const bundleSast = sastDiags.filter((d) => bundleFiles.has(d.file));

    const blastSummary = bundle.files.map((f) => {
      const b = blastByFile.get(toPosixPath(f.newPath));
      return {
        file: f.newPath,
        risk_score: b?.riskScore ?? 0,
        callers: b?.directCallers.slice(0, 6) ?? [],
        affected_tests: b?.affectedTests ?? []
      };
    });

    const isFreePublicEndpoint = ai.config.provider === 'pollinations-free';
    const unlimited = !isFreePublicEndpoint && (req.mode === 'comprehensive' || isDeepAuditDepth(req.auditDepth));
    const perFileCharCap = isFreePublicEndpoint ? 7_500 : 12_000;
    const diffContext = maskSecrets(
      bundle.files
        .map((f) => {
          const text = unlimited
            ? f.rawDiff
            : f.rawDiff.slice(0, perFileCharCap);
          return `### FILE: ${f.newPath} (${f.status})\n${text}`;
        })
        .join('\n\n')
    );

    const adversarialInstruction =
      req.mode === 'comprehensive'
        ? 'FULL SPECTRUM AUDIT MODE: Run both rigorous bug/security discovery and adversarial pressure-testing across architecture boundaries, auth/RBAC, concurrency, performance/N+1, reliability, environment config, accessibility, and data consistency.'
        : req.mode === 'adversarial'
          ? 'ADVERSARIAL PRESSURE-TEST MODE: Actively challenge architecture assumptions, auth/RBAC boundaries, concurrency/race conditions, financial/currency math precision, fail-open paths, and rollback safety.'
          : req.mode === 'security'
            ? 'SECURITY AUDIT MODE: Prioritize injection, auth bypass, SSRF, XSS, privilege escalation, secrets, and unsafe deserialization.'
            : 'Focus on real bugs, security, race conditions, null-safety, financial precision, and architectural regressions. Avoid style nitpicks.';

    // Persona A: Stage 2 Discovery Agent (with AST/history tool support in ultrareview & comprehensive)
    const personaAPrompt = `You are Persona A (Principal Code Reviewer & Bug Hunter).
${adversarialInstruction}
Verify every claim strictly against the provided diff and AST blast radius. Never invent files or line numbers.
Return ONLY valid JSON: { "findings": [ { "severity": "critical|high|medium|low", "confidence": 0.0-1.0, "category": "security|auth|logic|finance|concurrency|null-safety|performance|architecture|migration-drift|testing|accessibility|dead-code|env-config|reliability|i18n|iac-docker", "title": "...", "body": "...", "file": "exact/path", "line_start": 1, "line_end": 1, "symbol": "optionalSymbol", "recommendation": "...", "patch_suggestion": "optional diff", "evidence": "exact code snippet" } ] }`;

    const userContext =
      JSON.stringify({
        bundle: bundle.name,
        domain: bundle.domain,
        ...(behavioralSummary ? { behavioral_diff_summary: behavioralSummary } : {}),
        blast_radius: blastSummary,
        verified_sast_facts: bundleSast
      }) + `\n\nDIFFS:\n${diffContext}`;

    let rawFindings: AiRawFinding[] = [];
    if ((req.mode === 'ultrareview' || req.mode === 'comprehensive') && !isFreePublicEndpoint) {
      const hasElevatedRisk = blastSummary.some((b) => b.risk_score >= 30 || b.callers.length > 0);
      const transcript: string[] = [];
      for (let turn = 0; turn < 5; turn++) {
        const nudge =
          hasElevatedRisk && turn === 0
            ? 'For medium/high-risk symbols or callers above, first invoke read-only AST/history tools to inspect actual definitions, callers, SQL schemas, or recent commits before finalizing.'
            : '';
        const agentPrompt = `${personaAPrompt}
AGENTIC ULTRAREVIEW TURN ${turn + 1}/5:
${nudge}
- To run tools first, reply with: { "tool_calls": [ { "tool": "read_file_lines"|"get_symbol_definition"|"find_callers"|"inspect_db_schema"|"get_git_history", "file": "...", "line_start": 1, "line_end": 65, "symbol": "..." } ], "findings": [] }
- When ready to finalize, reply with { "findings": [...] }.`;
        const turnRes = await ai.complete({
          systemPrompt: agentPrompt,
          userPrompt: transcript.length > 0 ? `${userContext}\n\nPREVIOUS_TOOL_RESULTS:\n${transcript.join('\n')}` : userContext,
          temperature: 0.15,
          jsonMode: true,
          signal: req.signal,
          onRateLimitWait: (info) => this.emit(req, 'ai', 'rate_limit_wait', 65, info.message)
        });
        const turnObj = extractJsonObjectSafe<{
          tool_calls?: AgentToolCall[];
          findings?: AiRawFinding[];
        }>(turnRes.text);
        if (turnObj?.tool_calls && turnObj.tool_calls.length > 0 && turn < 4) {
          for (const tc of turnObj.tool_calls.slice(0, 3)) {
            const out = await executeAgentReadOnlyTool(req.repoPath, nodes, edges, tc);
            transcript.push(`TOOL(${tc.tool} ${tc.file || tc.symbol || ''}):\n${out.slice(0, 3500)}`);
          }
          continue;
        }
        rawFindings = Array.isArray(turnObj?.findings) ? turnObj.findings : [];
        break;
      }
    } else {
      const passA = await ai.complete({
        systemPrompt: personaAPrompt,
        userPrompt: userContext,
        temperature: 0.15,
        jsonMode: true,
        useFastModel: req.mode === 'fast',
        signal: req.signal,
        ...(req.mode === 'fast' ? { maxCooldownWaitMs: 5_000 } : {}),
        onRateLimitWait: (info) => this.emit(req, 'ai', 'rate_limit_wait', 65, info.message)
      });

      const parsedA = extractJsonObjectSafe<{ findings?: AiRawFinding[] }>(passA.text);
      rawFindings = Array.isArray(parsedA?.findings) ? parsedA.findings : [];
    }

    // Dual-Persona 2A + 2B Prosecutor-vs-Skeptic Debate in debate / adversarial / comprehensive modes
    if (
      rawFindings.length > 0 &&
      !isFreePublicEndpoint &&
      (req.mode === 'debate' || req.mode === 'adversarial' || req.mode === 'comprehensive')
    ) {
      try {
        const personaBPrompt = `You are Persona B (Principal Adversarial Skeptic & Prosecutor).
Challenge Persona A's candidate findings strictly against the actual diff and AST blast radius.
- Move pure hallucinations, style nitpicks, or already-guarded false positives out (omit them and increment "refuted_count").
- Place confirmed real bugs/vulnerabilities in "agreed" with concise "reviewer_argument", "skeptic_argument", and "resolution_note".
- Place plausible boundary risks that depend on external caller assumptions in "contested".
Return ONLY valid JSON: { "agreed": [ ... ], "contested": [ ... ], "refuted_count": 0 }`;
        const debateRes = await ai.complete({
          systemPrompt: personaBPrompt,
          userPrompt: `CANDIDATE_FINDINGS:\n${JSON.stringify(rawFindings)}\n\n${userContext}`,
          temperature: 0.1,
          jsonMode: true,
          signal: req.signal,
          onRateLimitWait: (info) => this.emit(req, 'ai', 'rate_limit_wait', 82, info.message)
        });
        const parsedDebate = extractJsonObject<DebateReviewOutput>(debateRes.text);
        if (parsedDebate && (Array.isArray(parsedDebate.agreed) || Array.isArray(parsedDebate.contested))) {
          const debatedFindings: ReviewFinding[] = [];
          for (const agreed of parsedDebate.agreed ?? []) {
            const f = this.toAiFinding(agreed, req.mode, blastByFile.get(toPosixPath(agreed.file)), {
              status: 'agreed',
              reviewer_argument: agreed.reviewer_argument,
              skeptic_argument: agreed.skeptic_argument,
              resolution_note: agreed.resolution_note
            });
            f.corroborated_by = Array.from(new Set([...(f.corroborated_by ?? ['ai-discovery']), 'persona-b-debate']));
            debatedFindings.push(f);
          }
          for (const contested of parsedDebate.contested ?? []) {
            const f = this.toAiFinding(contested, req.mode, blastByFile.get(toPosixPath(contested.file)), {
              status: 'contested',
              reviewer_argument: contested.reviewer_argument,
              skeptic_argument: contested.skeptic_argument,
              resolution_note: contested.resolution_note
            });
            debatedFindings.push(f);
          }
          return debatedFindings;
        }
      } catch (err) {
        if (req.signal?.aborted || (err as Error)?.name === 'AbortError' || err instanceof TokenBudgetExceededError) {
          throw err;
        }
        // Fall back cleanly to Persona A findings if Persona B JSON parse/call fails
      }
    }

    return rawFindings.map((item) =>
      this.toAiFinding(
        item,
        req.mode,
        blastByFile.get(toPosixPath(item.file)),
        req.mode === 'fast' ? { status: 'single_pass' } : undefined
      )
    );
  }

  private toAiFinding(
    item: AiRawFinding,
    mode: ReviewMode,
    blast: BlastRadiusQueryResult | undefined,
    debate: ReviewFinding['debate']
  ): ReviewFinding {
    const file = toPosixPath(item.file);
    return {
      id: `ai-${crypto.createHash('sha256').update(`${file}:${item.line_start}:${item.title}`).digest('hex').slice(0, 10)}`,
      severity: item.severity ?? 'medium',
      tier: mapSeverityToTier(item.severity ?? 'medium'),
      confidence: Math.max(0, Math.min(1, Number(item.confidence ?? 0.75))),
      category: item.category ?? 'logic',
      title: item.title,
      body: item.body,
      file,
      line_start: Math.max(1, Number(item.line_start ?? 1)),
      line_end: Math.max(1, Number(item.line_end ?? item.line_start ?? 1)),
      symbol: item.symbol,
      source:
        mode === 'debate'
          ? 'debate'
          : mode === 'adversarial'
            ? 'adversarial'
            : mode === 'ultrareview'
              ? 'ultrareview'
              : 'ai',
      blast_radius: {
        risk_score: blast?.riskScore ?? 25,
        direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
        affected_tests: blast?.affectedTests ?? [],
        impacted_files: blast?.dependents ?? []
      },
      recommendation: item.recommendation,
      patch_suggestion: item.patch_suggestion,
      evidence: item.evidence,
      debate,
      status: 'open'
    };
  }
}
