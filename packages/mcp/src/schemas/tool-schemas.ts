import { z } from 'zod';
import { convertZodToDraft7JsonSchema } from './schema-utils.js';

export type McpToolCategory =
  | 'scan'
  | 'audit'
  | 'autofix'
  | 'pr'
  | 'incidents'
  | 'constitution'
  | 'diagnostics';

export interface McpToolSpec {
  name: string;
  category: McpToolCategory;
  description: string;
  shape: Record<string, z.ZodTypeAny>;
}

const TARGET_ENUM = z.enum(['local_uncommitted', 'branch_diff', 'pr', 'main_full', 'directory']);
const MODE_ENUM = z.enum([
  'comprehensive',
  'ultrareview',
  'fast',
  'deep',
  'debate',
  'adversarial',
  'security',
  'docs',
  'seo-geo',
  'test-suite'
]);
const DEPTH_ENUM = z
  .enum(['quick', 'standard', 'deep', 'exhaustive_fortress'])
  .describe('Audit depth tier: quick, standard, or deep.');
const SEVERITY_ENUM = z.enum(['critical', 'high', 'medium', 'low']);

export const MCP_TOOL_LIST = [
  // --- scan ---
  {
    name: 'start_scan',
    category: 'scan',
    description:
      'Start an asynchronous CodePulse review/audit job and return its jobId. Supports multi-profile AI routing, test-suite execution, and optional PR review publishing.',
    shape: {
      target: TARGET_ENUM.default('local_uncommitted'),
      mode: MODE_ENUM.default('debate'),
      auditDepth: DEPTH_ENUM.optional(),
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      baseRef: z.string().optional(),
      headRef: z.string().optional(),
      prNumber: z.number().int().min(1).optional(),
      directoryPath: z.string().optional(),
      executeTests: z.boolean().optional(),
      profileId: z.string().optional(),
      discoveryProfileId: z.string().optional(),
      verifierProfileId: z.string().optional(),
      postToGithub: z.boolean().optional()
    }
  },
  {
    name: 'wait_for_scan',
    category: 'scan',
    description: 'Block cleanly until a CodePulse scan job finishes (no polling loops needed).',
    shape: {
      jobId: z.string().min(1),
      timeoutMs: z.number().int().min(1000).max(600_000).default(180_000)
    }
  },
  {
    name: 'get_scan_result',
    category: 'scan',
    description: 'Retrieve strict review-output.schema.json findings for a completed scan job.',
    shape: {
      jobId: z.string().min(1),
      minSeverity: SEVERITY_ENUM.optional(),
      onlyOpen: z.boolean().default(false)
    }
  },
  {
    name: 'revalidate_findings',
    category: 'scan',
    description:
      'Re-run deterministic SAST + AST blast radius + targeted verification after agent edits to promote fixed findings to verified_fixed.',
    shape: {
      target: TARGET_ENUM.default('local_uncommitted'),
      repoPath: z.string().optional(),
      baseScanId: z.string().optional(),
      findingIds: z.array(z.string()).optional(),
      baseRef: z.string().optional(),
      headRef: z.string().optional()
    }
  },
  {
    name: 'scan_main_branch',
    category: 'scan',
    description: 'Start an incremental whole-repository audit on the main branch using semantic feature slices.',
    shape: {
      repoPath: z.string().optional(),
      wait: z.boolean().default(true)
    }
  },
  {
    name: 'verify_runtime_and_tests',
    category: 'scan',
    description:
      'Run Ephemeral Runtime Verification Loop: optionally start dev server cleanly, audit Passive DAST + live URL, run Diff-Aware Selective Retest, and tear down cleanly.',
    shape: {
      repoPath: z.string().optional(),
      targetUrl: z.string().url().optional(),
      passiveDast: z.boolean().default(true),
      changedFiles: z.array(z.string()).optional()
    }
  },
  {
    name: 'list_jobs',
    category: 'scan',
    description: 'List recent CodePulse scan jobs filtered optionally by repoId or status.',
    shape: {
      repoId: z.string().optional(),
      status: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled']).optional(),
      limit: z.number().int().min(1).max(100).default(25)
    }
  },
  {
    name: 'get_job_status',
    category: 'scan',
    description: 'Fast live status, progress, active pipeline step, and verdict check for any scan jobId.',
    shape: {
      jobId: z.string().min(1)
    }
  },
  {
    name: 'cancel_job',
    category: 'scan',
    description: 'Cancel a queued or running CodePulse scan job cleanly.',
    shape: {
      jobId: z.string().min(1)
    }
  },
  {
    name: 'retry_job',
    category: 'scan',
    description: 'Re-enqueue an earlier or failed scan job with the same repository, target, and mode.',
    shape: {
      jobId: z.string().min(1)
    }
  },
  {
    name: 'compare_models_scan',
    category: 'scan',
    description: 'Run 2+ parallel scans comparing different AI Vault profiles against the same codebase/PR target.',
    shape: {
      profileIds: z.array(z.string().min(1)).min(2),
      verifierProfileId: z.string().optional(),
      target: TARGET_ENUM.default('local_uncommitted'),
      mode: MODE_ENUM.default('debate'),
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      baseRef: z.string().optional(),
      headRef: z.string().optional(),
      prNumber: z.number().int().min(1).optional()
    }
  },

  // --- audit ---
  {
    name: 'get_blast_radius',
    category: 'audit',
    description: 'Query direct callers, dependents, affected tests, and risk score for modified files/symbols.',
    shape: {
      files: z.array(z.string()).min(1),
      symbols: z.array(z.string()).optional(),
      repoPath: z.string().optional(),
      forceReindex: z.boolean().default(false)
    }
  },
  {
    name: 'run_sast',
    category: 'audit',
    description: 'Run deterministic built-in SAST + optional external Semgrep/Gitleaks/tsc diagnostics.',
    shape: {
      files: z.array(z.string()).optional(),
      repoPath: z.string().optional()
    }
  },
  {
    name: 'find_circular_deps',
    category: 'audit',
    description: 'Detect exact circular dependency cycles (A -> B -> C -> A) across the Tree-sitter AST import graph.',
    shape: {
      repoPath: z.string().optional()
    }
  },
  {
    name: 'detect_layer_violations',
    category: 'audit',
    description: 'Enforce `.codepulse.yml` architectural boundaries (and circular rules) across AST imports.',
    shape: {
      repoPath: z.string().optional()
    }
  },
  {
    name: 'get_symbol_call_hierarchy',
    category: 'audit',
    description: 'Trace callers and callees across up to 5 AST hops for any function, class, route, or method.',
    shape: {
      symbol: z.string().min(1),
      repoPath: z.string().optional(),
      maxDepth: z.number().int().min(1).max(6).default(3)
    }
  },
  {
    name: 'get_repo_pagerank_map',
    category: 'audit',
    description: 'Compute Aider-style weighted PageRank centrality RepoMap highlighting core entrypoints and top symbols.',
    shape: {
      repoPath: z.string().optional(),
      maxFiles: z.number().int().min(5).max(100).default(35),
      maxTokens: z.number().int().min(500).max(16000).default(4000)
    }
  },
  {
    name: 'find_hotspots',
    category: 'audit',
    description: 'Rank files & AST symbols combining Cyclomatic/Cognitive Complexity and 30-day git commit churn.',
    shape: {
      repoPath: z.string().optional(),
      limit: z.number().int().min(1).max(50).default(15)
    }
  },
  {
    name: 'get_compressed_context',
    category: 'audit',
    description:
      'Generate an ultra-compressed Smart Context Pack (Markdown or XML) ranked by AST connectivity for optimal LLM prompting.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      format: z.enum(['markdown', 'xml']).default('markdown')
    }
  },
  {
    name: 'get_seo_geo_vitals',
    category: 'audit',
    description:
      'Audit local repository source code for technical SEO, Generative Engine Optimization (GEO), schema markup, and llms.txt readiness.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      siteUrl: z.string().default('https://example.com')
    }
  },
  {
    name: 'get_security_trends',
    category: 'audit',
    description: 'Retrieve 30/90-day security velocity trends, Churn x Complexity hotspots, and signed team baseline status.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      days: z.number().int().min(7).max(365).default(90)
    }
  },
  {
    name: 'simulate_blast_radius',
    category: 'audit',
    description: 'Run a "What-If" breakage simulation across the cached AST call/import graph for any file or symbol.',
    shape: {
      file: z.string().min(1),
      symbol: z.string().optional(),
      repoPath: z.string().optional(),
      repoId: z.string().optional()
    }
  },
  {
    name: 'codepulse_cross_layer_audit',
    category: 'audit',
    description:
      'Run Cross-Layer Contract Drift Radar (DB Schema <-> Backend API <-> Frontend Fetch) and Policy-vs-Code Oracle contradiction detection across single or multi-repo boundaries.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      linkedRepoPaths: z.array(z.string()).optional()
    }
  },

  // --- autofix ---
  {
    name: 'generate_docs',
    category: 'autofix',
    description: 'Generate ARCHITECTURE.md, API endpoint catalog, Database ERD, and RBAC matrix from AST graph.',
    shape: {
      repoPath: z.string().optional(),
      outputDir: z.string().optional()
    }
  },
  {
    name: 'propose_autofix',
    category: 'autofix',
    description: 'Opt-in controlled auto-fix in an isolated git worktree (marks finding uncertain until revalidated).',
    shape: {
      findingId: z.string().min(1),
      repoPath: z.string().optional(),
      optIn: z.boolean().default(false)
    }
  },
  {
    name: 'generate_unit_tests',
    category: 'autofix',
    description: 'Generate runnable unit tests (Vitest, Jest, node:test, pytest, or Go test) for a file or finding.',
    shape: {
      repoPath: z.string().optional(),
      targetFile: z.string().min(1),
      findingId: z.string().optional(),
      writeToDisk: z.boolean().default(false)
    }
  },
  {
    name: 'generate_sbom',
    category: 'autofix',
    description: 'Generate a CycloneDX v1.5 or SPDX v2.3 Software Bill of Materials from repository lockfiles.',
    shape: {
      repoPath: z.string().optional(),
      format: z.enum(['cyclonedx', 'spdx']).default('cyclonedx')
    }
  },
  {
    name: 'run_terminal_command',
    category: 'autofix',
    description:
      'Execute a strictly allowlisted non-interactive developer command inside the locked repository root.',
    shape: {
      command: z.string().min(1),
      repoPath: z.string().optional(),
      repoId: z.string().optional()
    }
  },
  {
    name: 'prove_finding_and_fix',
    category: 'autofix',
    description:
      'Run Red -> Green Adversarial Worktree Proof: confirm bug reproduction test fails (RED), apply coordinated single/multi-file patch, and prove tests pass (GREEN).',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      findingId: z.string().min(1),
      customPatchByFile: z.record(z.string(), z.string()).optional(),
      reproTestPath: z.string().optional(),
      reproTestContent: z.string().optional(),
      testCommand: z.array(z.string()).optional()
    }
  },
  {
    name: 'codepulse_replay_migration',
    category: 'autofix',
    description:
      'Replay SQL/Prisma/Drizzle migrations against ephemeral WASM Postgres (PGlite) and audit RLS policies, DDL table locks, foreign-key safety, and rolling-deploy compatibility.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      files: z.array(z.string()).optional(),
      enablePglite: z.boolean().default(true),
      baseRef: z.string().optional()
    }
  },

  // --- pr ---
  {
    name: 'export_markdown',
    category: 'pr',
    description: 'Safely export a completed job review report as Markdown (.md) inside exportDir.',
    shape: {
      jobId: z.string().min(1),
      exportDir: z.string().min(1),
      filename: z.string().optional()
    }
  },
  {
    name: 'list_repos',
    category: 'pr',
    description: 'List all connected CodePulse repositories (local workspaces and GitHub/GitLab/Bitbucket/Azure/Gitea repos).',
    shape: {}
  },
  {
    name: 'connect_repo',
    category: 'pr',
    description: 'Connect a local repository directory and/or GitHub owner/repo metadata into CodePulse.',
    shape: {
      name: z.string().optional(),
      localPath: z.string().optional(),
      githubOwner: z.string().optional(),
      githubRepo: z.string().optional(),
      defaultBranch: z.string().default('main'),
      sourceType: z.enum(['local', 'github', 'gitlab', 'bitbucket', 'azure-devops', 'gitea', 'generic-git']).optional(),
      autofixEnabled: z.boolean().default(false)
    }
  },
  {
    name: 'remove_repo',
    category: 'pr',
    description: 'Disconnect and remove a repository by repoId from CodePulse local state.',
    shape: {
      repoId: z.string().min(1)
    }
  },
  {
    name: 'list_pull_requests',
    category: 'pr',
    description: 'List open GitHub Pull Requests for a connected repoId or owner/repo.',
    shape: {
      repoId: z.string().optional(),
      owner: z.string().optional(),
      repo: z.string().optional()
    }
  },
  {
    name: 'post_pr_review',
    category: 'pr',
    description:
      'Publish a CodePulse review summary and inline comments onto a GitHub Pull Request (requires explicit humanConfirmed or completed jobId).',
    shape: {
      repoId: z.string().optional(),
      owner: z.string().optional(),
      repo: z.string().optional(),
      prNumber: z.number().int().min(1),
      jobId: z.string().optional(),
      summaryMarkdown: z.string().optional(),
      inlineComments: z.array(z.object({ path: z.string(), line: z.number().int().min(1), body: z.string() })).optional(),
      humanConfirmed: z.boolean().default(false)
    }
  },
  {
    name: 'create_fix_pr',
    category: 'pr',
    description: 'Fork/branch verified fixes and open a GitHub Pull Request cleanly (requires explicit humanConfirmed=true).',
    shape: {
      repoId: z.string().optional(),
      repoPath: z.string().optional(),
      owner: z.string().optional(),
      repo: z.string().optional(),
      defaultBranch: z.string().default('main'),
      branchName: z.string().optional(),
      selectedFiles: z.array(z.string()).min(1),
      prTitle: z.string().min(3),
      prBody: z.string().min(3),
      commitMessage: z.string().optional(),
      humanConfirmed: z.boolean()
    }
  },
  {
    name: 'draft_pr_feedback',
    category: 'pr',
    description: 'Generate an editable Pull Request review summary and inline comments draft without posting externally.',
    shape: {
      repoId: z.string().optional(),
      jobId: z.string().optional(),
      prNumber: z.number().int().min(1).optional(),
      findingIds: z.array(z.string()).optional()
    }
  },
  {
    name: 'export_sarif',
    category: 'pr',
    description: 'Export a completed scan job into a GitHub Security compatible SARIF v2.1.0 JSON report.',
    shape: {
      jobId: z.string().min(1)
    }
  },
  {
    name: 'export_pr_receipt',
    category: 'pr',
    description: 'Generate a verifiable cryptographic PR Guarantee Receipt (SHA-256 digest + severity counts + gate status) for a completed job.',
    shape: {
      jobId: z.string().min(1)
    }
  },
  {
    name: 'analyze_behavioral_diff',
    category: 'pr',
    description:
      'Generate plain-English behavioral delta analysis (removed auth/CSRF guards, new side effects, complexity jumps, required DTO changes) across uncommitted or branch diff.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      baseRef: z.string().optional()
    }
  },
  {
    name: 'run_pre_pr_check',
    category: 'pr',
    description:
      'Run complete pre-push flight check: Behavioral Diff + Graph Delta + Selective Tests + Constitution Rules + Env Parity + Slopsquatting Shield + PR Split advisor.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      baseRef: z.string().optional(),
      runSelectiveTests: z.boolean().optional()
    }
  },

  // --- incidents ---
  {
    name: 'list_ai_profiles',
    category: 'incidents',
    description: 'List saved AI Vault model profiles (sanitized metadata only — API keys are strictly masked and never returned).',
    shape: {}
  },
  {
    name: 'switch_ai_profile',
    category: 'incidents',
    description: 'Switch the active AI Vault profile (or override global provider/model) without exposing keys.',
    shape: {
      profileId: z.string().min(1)
    }
  },
  {
    name: 'get_settings',
    category: 'incidents',
    description: 'Read current non-secret CodePulse workspace settings (language, theme, scan rules, diff prefs, concurrency).',
    shape: {}
  },
  {
    name: 'update_settings',
    category: 'incidents',
    description: 'Update non-secret CodePulse settings (language, theme, privacyFirewall, concurrency, maxFileKb, autoScanOpenPrsOnPoll, etc.).',
    shape: {
      language: z.enum(['en', 'es', 'ar', 'fr', 'de', 'zh', 'ja', 'pt', 'ko']).optional(),
      theme: z.string().optional(),
      concurrency: z.number().int().min(1).max(8).optional(),
      privacyFirewall: z.boolean().optional(),
      airGapMode: z.boolean().optional(),
      maxFileKb: z.number().int().min(64).max(10240).optional(),
      autoScanOpenPrsOnPoll: z.boolean().optional(),
      enableOsv: z.boolean().optional(),
      enableRadar: z.boolean().optional(),
      includeSeoGeo: z.boolean().optional()
    }
  },
  {
    name: 'update_finding_status',
    category: 'incidents',
    description: 'Update a finding status (e.g. open, dismissed, verified_fixed) and optionally record dismissal into `.codepulse/memory.json`.',
    shape: {
      findingId: z.string().min(1),
      status: z.enum(['open', 'uncertain', 'verified_fixed', 'still_open', 'dismissed']),
      reason: z.string().optional()
    }
  },
  {
    name: 'codepulse_correlate_incident',
    category: 'incidents',
    description:
      'Correlate V8/Node/Sentry/OTel stack traces with `.js.map` source maps, git blame commit authors, and historical `revert:`/`hotfix:` regressions.',
    shape: {
      traceOrPayload: z.string().min(5),
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      includeHistory: z.boolean().default(true)
    }
  },

  // --- constitution ---
  {
    name: 'get_rules',
    category: 'constitution',
    description: 'Read repository `.codepulse.yml` rules, output/export rules, and `.codepulseignore` patterns.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional()
    }
  },
  {
    name: 'update_rules',
    category: 'constitution',
    description: 'Safely update `.codepulse.yml` rules or per-repo output/comment settings.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      codepulseYml: z.string().optional(),
      outputRule: z
        .object({
          exportDir: z.string().optional(),
          autoSave: z.boolean().optional(),
          postGithubComments: z.boolean().optional(),
          commentPolicy: z.enum(['fresh_per_commit', 'update_summary']).optional(),
          minSeverity: SEVERITY_ENUM.optional()
        })
        .optional()
    }
  },
  {
    name: 'preflight_edit_guard',
    category: 'constitution',
    description:
      'Pre-Edit AI Guardrail (<50ms warm): inspect callers, tests, coupled contracts, wheel-reinvention duplicate helpers, and Constitution rules BEFORE editing a file.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      targetFile: z.string().min(1),
      symbolName: z.string().optional(),
      intentSummary: z.string().optional()
    }
  },
  {
    name: 'verify_agent_patch',
    category: 'constitution',
    description:
      'Post-write fast incremental verification (<150ms): runs Graph Delta broken-caller detection, Repo Constitution rules, AST security queries, and secret scan on changed files.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      changedFiles: z.array(z.string()).min(1)
    }
  },
  {
    name: 'sync_repo_constitution',
    category: 'constitution',
    description:
      'Compile AGENTS.md, CLAUDE.md, .cursorrules & .agents/*.md into `.codepulse/constitution.yml` for 0ms/0-token deterministic rule enforcement.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional()
    }
  },
  {
    name: 'get_module_brain',
    category: 'constitution',
    description:
      'Query persistent SQLite FTS5 Project Brain for architectural decisions (ADRs), rejected review patterns, conventions, and defect history.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      query: z.string().optional(),
      modulePath: z.string().optional(),
      limit: z.number().int().min(1).max(40).optional()
    }
  },
  {
    name: 'record_architecture_decision',
    category: 'constitution',
    description:
      'Store an Architectural Decision Record (ADR), review feedback learning, or convention into the persistent SQLite FTS5 Project Brain.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      kind: z.enum(['decision', 'review_learning', 'bug_history', 'convention']).default('decision'),
      modulePath: z.string().optional(),
      title: z.string().min(1),
      body: z.string().min(1),
      tags: z.array(z.string()).optional(),
      outcome: z.enum(['accepted', 'rejected', 'fixed']).optional()
    }
  },
  {
    name: 'codepulse_check_constitution',
    category: 'constitution',
    description:
      'Deterministically evaluate `.codepulse/constitution.yml` rules across specified or repository files with optional instruction sync.',
    shape: {
      repoPath: z.string().optional(),
      repoId: z.string().optional(),
      files: z.array(z.string()).optional(),
      syncFirst: z.boolean().default(false)
    }
  },

  // --- diagnostics ---
  {
    name: 'codepulse_export_diagnostics',
    category: 'diagnostics',
    description:
      'Export a strictly secret-redacted Flight Recorder & crash diagnostic ZIP bundle and structured JSON summary.',
    shape: {
      exportDir: z.string().optional(),
      filename: z.string().optional(),
      limit: z.number().int().min(1).max(500).default(100),
      writeZip: z.boolean().default(true)
    }
  },
  // --- security harness (Layer 1-4) ---
  {
    name: 'codepulse_attack_surface',
    category: 'audit',
    description: 'Extract the white-box HTTP/REST/GraphQL/WS/RPC/Webhook/Cron Attack Surface Map with Auth, BOLA ownership, Rate Limit, and sensitive sink matrix.',
    shape: {
      repoPath: z.string().optional(),
      files: z.array(z.string()).optional()
    }
  },
  {
    name: 'codepulse_trace_taint',
    category: 'audit',
    description: 'Trace cross-file multi-hop tainted data flows from HTTP sources into SQL/shell/eval/SSRF/FS sinks plus GDPR/PDPL RoPA PII edges.',
    shape: {
      repoPath: z.string().optional(),
      files: z.array(z.string()).optional()
    }
  },
  {
    name: 'codepulse_audit_mcp_configs',
    category: 'audit',
    description: 'Scan mcp.json, .cursor/mcp.json, claude_desktop_config.json, SKILL.md, AGENTS.md, and tool JSON schemas for poisoning, zero-width smuggling, shadowing, and excessive agency.',
    shape: {
      repoPath: z.string().optional(),
      files: z.array(z.string()).optional()
    }
  },
  {
    name: 'codepulse_run_active_proof',
    category: 'audit',
    description: 'Run scope-locked, fail-closed non-destructive canary proofs (BOLA/IDOR, bounded TOCTOU burst, reflected XSS canary, open redirect, JWT alg:none).',
    shape: {
      targetUrl: z.string().url(),
      authorized: z.boolean().default(false),
      allowedHosts: z.array(z.string()).optional(),
      canaryQueryParam: z.string().optional(),
      jwtProtectedPath: z.string().optional(),
      racePath: z.string().optional(),
      userAToken: z.string().optional(),
      userBResourcePath: z.string().optional()
    }
  },
  {
    name: 'codepulse_llm_redteam_probe',
    category: 'audit',
    description: 'Run benign synthetic canary red-team probes against a local or explicitly authorized AI endpoint (indirect prompt injection, system prompt extraction, JSON jailbreak, excessive agency, PII echo).',
    shape: {
      targetUrl: z.string().url().optional(),
      authorized: z.boolean().default(false)
    }
  },
  {
    name: 'codepulse_engines_status',
    category: 'diagnostics',
    description: 'Inspect optional external security engine bridges (opengrep, semgrep, gitleaks, trufflehog, trivy, osv-scanner, checkov, nuclei, katana, joern) and CVE-2026-33634 safety status.',
    shape: {}
  }
] as const satisfies readonly McpToolSpec[];

export type McpToolName = (typeof MCP_TOOL_LIST)[number]['name'];

export const MCP_TOOL_SPECS = Object.fromEntries(MCP_TOOL_LIST.map((t) => [t.name, t])) as Record<
  McpToolName,
  McpToolSpec
>;

export const CODEPULSE_MCP_TOOL_COUNT = MCP_TOOL_LIST.length;

/** Generate Draft-07 JSON Schemas for every CodePulse MCP tool using `zod-to-json-schema`. */
export function getAllMcpToolJsonSchemas(): Record<string, Record<string, unknown>> {
  const out: Record<string, Record<string, unknown>> = {};
  for (const spec of MCP_TOOL_LIST) {
    out[spec.name] = {
      title: spec.name,
      description: spec.description,
      ...convertZodToDraft7JsonSchema(z.object(spec.shape), spec.name)
    };
  }
  return out;
}

const ArchitectureRuleZodSchema = z.object({
  name: z.string().min(1).optional(),
  type: z.enum(['forbidden', 'orphan', 'reachable', 'moreUnstable', 'viaOnly', 'circular']).optional(),
  from: z.string().min(1),
  to: z.string().min(1).optional(),
  via: z.string().optional(),
  viaNot: z.string().optional(),
  message: z.string().optional()
});

/** Zod schema matching `parseCodePulseYamlConfig` in `packages/core/src/config/codepulse-config.ts`. */
export const CodePulseConfigZodSchema = z
  .object({
    privacy_firewall: z.boolean().default(true).describe('Scrub detected secrets/PII locally before external AI prompts.'),
    attribution: z
      .object({
        enabled: z.boolean().default(true),
        show_token_savings: z.boolean().default(true),
        repo_url: z.string().url().optional()
      })
      .optional(),
    architecture: z
      .object({
        forbidCircular: z.boolean().optional(),
        forbid_circular: z.boolean().optional(),
        rules: z.array(ArchitectureRuleZodSchema).optional()
      })
      .optional(),
    pr_review: z
      .object({
        inlineLimit: z.number().int().min(1).max(50).optional(),
        inline_limit: z.number().int().min(1).max(50).optional(),
        maxInlineComments: z.number().int().min(1).max(50).optional(),
        incremental: z.boolean().optional(),
        review_noise: z.enum(['quiet', 'standard']).optional(),
        reviewNoise: z.enum(['quiet', 'standard']).optional()
      })
      .optional(),
    prReview: z
      .object({
        inlineLimit: z.number().int().min(1).max(50).optional(),
        incremental: z.boolean().optional(),
        reviewNoise: z.enum(['quiet', 'standard']).optional()
      })
      .optional(),
    riskFormula: z.string().optional(),
    risk_formula: z.string().optional()
  })
  .describe('Repository configuration schema for `.codepulse.yml`.');

/** Generate Draft-07 JSON Schema written to `.codepulse.schema.json`. */
export function generateCodePulseConfigJsonSchema(): Record<string, unknown> {
  return {
    title: 'CodePulse Repository Configuration (.codepulse.yml)',
    ...convertZodToDraft7JsonSchema(CodePulseConfigZodSchema, 'CodePulseConfig')
  };
}
