import fs from 'node:fs/promises';
import path from 'node:path';
import {
  buildStandaloneHtmlReport,
  generatePrGuaranteeReceipt
} from '../packages/core/dist/index.js';

const ROOT = process.cwd();

async function main() {
  const sampleFindings = [
    {
      id: 'sample-sql-rpc-01',
      severity: 'critical',
      tier: 'Blocker / Critical',
      confidence: 0.96,
      category: 'security',
      title: '[CP-SQL-RPC-001] Privilege-escalation risk in SECURITY DEFINER RPC "public.grant_tenant_role"',
      body: 'PostgreSQL SECURITY DEFINER RPC omits `SET search_path`, trusts caller `p_user_id` parameter instead of `auth.uid()`, and executes `GRANT EXECUTE TO authenticated`.',
      file: 'supabase/migrations/20261201_roles_rpc.sql',
      line_start: 14,
      line_end: 29,
      symbol: 'grant_tenant_role',
      source: 'sast',
      rule_id: 'CP-SQL-RPC-001',
      cwe: 'CWE-863',
      reachability: 'external_reachable',
      call_path: [
        'apps/api/routes/team.ts:44 (POST /api/team/role)',
        'supabase/migrations/20261201_roles_rpc.sql:14 (SECURITY DEFINER RPC)'
      ],
      compliance_tags: ['SOC2-CC6.1', 'OWASP-A01'],
      blast_radius: {
        risk_score: 94,
        direct_callers: ['apps/api/routes/team.ts:44 (assignRoleHandler)'],
        affected_tests: ['apps/api/__tests__/team-rbac.test.ts'],
        impacted_files: ['apps/api/routes/team.ts', 'apps/web/src/admin/members.ts']
      },
      recommendation: 'Pin `SET search_path = pg_catalog, public` and enforce caller verification using `auth.uid()`.',
      evidence: '✓ Verified by Independent Verifier: SECURITY DEFINER invoked directly via Supabase PostgREST without auth.uid() guard.',
      debate: {
        status: 'agreed',
        reviewer_argument: 'Caller controls p_user_id with authenticated grant.',
        skeptic_argument: 'Verified apps/api/routes/team.ts forwards token directly to RPC.',
        resolution_note: '✓ Verified by Independent Verifier: Confirmed exploitable cross-tenant escalation.'
      },
      status: 'open'
    },
    {
      id: 'sample-taint-02',
      severity: 'critical',
      tier: 'Blocker / Critical',
      confidence: 0.91,
      category: 'security',
      title: '[CP-TAINT-CWE-78] Cross-file tainted flow into exportArchive()',
      body: 'Untrusted query input flows from `apps/api/routes/export.ts:28` into shell sink `execSync` in `apps/api/lib/archive.ts:19`.',
      file: 'apps/api/lib/archive.ts',
      line_start: 19,
      line_end: 24,
      symbol: 'exportArchive',
      source: 'ast',
      rule_id: 'CP-TAINT-CWE-78',
      cwe: 'CWE-78',
      reachability: 'external_reachable',
      call_path: [
        'apps/api/routes/export.ts:28 (req.query.format)',
        'apps/api/routes/export.ts:31 -> calls exportArchive()',
        'apps/api/lib/archive.ts:19 (Command Execution Sink)'
      ],
      blast_radius: {
        risk_score: 91,
        direct_callers: ['apps/api/routes/export.ts:31 (handleExport)'],
        affected_tests: [],
        impacted_files: ['apps/api/routes/export.ts']
      },
      recommendation: 'Replace `execSync` with `execFile(bin, [sanitizedFormat], { shell: false })` validated against strict enum allowlist.',
      status: 'open'
    },
    {
      id: 'sample-di-03',
      severity: 'high',
      tier: 'Important / Major',
      confidence: 0.89,
      category: 'finance',
      title: '[CP-DATA-AGG-LIMIT] Client-side aggregation runs over query truncated by .limit(100)',
      body: 'Monthly payout reconciliation sums invoices capped at 100 rows in JS (`reduce`), silently under-reporting revenue totals above 100 entries.',
      file: 'src/billing/payout-reconcile.ts',
      line_start: 62,
      line_end: 74,
      symbol: 'computeMonthlyPayouts',
      source: 'sast',
      rule_id: 'CP-DATA-AGG-LIMIT',
      cwe: 'CWE-682',
      blast_radius: {
        risk_score: 82,
        direct_callers: ['src/cron/nightly-ledger.ts:18 (runLedgerJob)'],
        affected_tests: ['src/billing/__tests__/payout.test.ts'],
        impacted_files: ['src/cron/nightly-ledger.ts']
      },
      recommendation: 'Compute totals via PostgreSQL `SUM(amount_cents)` or paginate through every cursor page.',
      status: 'open'
    },
    {
      id: 'sample-llm-04',
      severity: 'high',
      tier: 'Important / Major',
      confidence: 0.88,
      category: 'llm-security',
      title: '[CP-LLM-01] Prompt Injection: Unsanitized user input interpolated into system prompt',
      body: 'User prompt parameter interpolated directly inside LLM system role template string.',
      file: 'src/ai/copilot-router.ts',
      line_start: 37,
      line_end: 42,
      symbol: 'buildCopilotMessages',
      source: 'sast',
      rule_id: 'CP-LLM-01',
      cwe: 'CWE-74',
      compliance_tags: ['OWASP-LLM01-2025'],
      blast_radius: { risk_score: 76, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Separate static system instructions from user-controlled turns cleanly.',
      status: 'open'
    },
    {
      id: 'sample-arch-05',
      severity: 'medium',
      tier: 'Minor',
      confidence: 0.92,
      category: 'architecture',
      title: '[CP-ARCH-SPLIT] Monolithic module coupling hotspot in legacy-controller.ts (I=0.812)',
      body: '1,180 lines, Ca=3, Ce=13, Instability I=0.812. Concrete Auto-Split Plan: legacy-controller-routes.ts, legacy-controller-persistence.ts.',
      file: 'src/api/legacy-controller.ts',
      line_start: 1,
      line_end: 20,
      source: 'ast',
      rule_id: 'CP-ARCH-SPLIT',
      cwe: 'CWE-1061',
      architectureSplitPlan: {
        reason: 'Monolithic module concentration (1,180 lines, Ca=3, Ce=13, Instability I=0.812).',
        instabilityScore: 0.812,
        ca: 3,
        ce: 13,
        suggestedModules: [
          { targetFile: 'src/api/legacy-controller-routes.ts', symbols: ['handleCreate', 'handleList'], rationale: 'Isolate HTTP transport layer.' },
          { targetFile: 'src/api/legacy-controller-persistence.ts', symbols: ['saveRecord', 'queryTenantRows'], rationale: 'Decouple SQL queries.' }
        ]
      },
      blast_radius: { risk_score: 71, direct_callers: ['src/app.ts'], affected_tests: [], impacted_files: ['src/app.ts'] },
      recommendation: 'Execute Auto-Split Plan into dedicated route and persistence submodules.',
      status: 'open'
    },
    {
      id: 'sample-dast-06',
      severity: 'medium',
      tier: 'Minor',
      confidence: 0.9,
      category: 'security',
      title: '[CP-DAST-CLIENT-LIB] Outdated client JS dependency: jQuery v3.4.1 (< 3.5.0)',
      body: 'Passive HTML check detected jQuery v3.4.1 (CVE-2020-11022 / CVE-2020-11023 DOM XSS).',
      file: 'https://demo.codepulse.example/',
      line_start: 1,
      line_end: 1,
      source: 'sast',
      rule_id: 'CP-DAST-CLIENT-LIB',
      cwe: 'CWE-1104',
      blast_radius: { risk_score: 54, direct_callers: [], affected_tests: [], impacted_files: [] },
      recommendation: 'Upgrade jQuery >= 3.7.1 with Subresource Integrity hash.',
      status: 'open'
    }
  ];

  const receipt = generatePrGuaranteeReceipt({
    repoName: 'acme-cloud-commerce',
    headRef: 'feat/checkout-hardening',
    baseRef: 'main',
    output: {
      verdict: 'needs-attention',
      summary: 'CodePulse v3.4.0 Multi-Pass Deep Audit — 18 unified checks executed across 412 files.',
      merge_gate: { passed: false, blockers_count: 2, high_count: 2, reason: '2 critical verified findings open.' },
      findings: sampleFindings,
      next_steps: [
        'Patch SECURITY DEFINER RPC in supabase/migrations/20261201_roles_rpc.sql',
        'Replace execSync with execFile(shell: false) in apps/api/lib/archive.ts',
        'Run Selective Retest + Verify Runtime Loop before merge'
      ],
      patchCoveragePercent: 86.4
    },
    selectiveTestsPassed: true,
    passiveDastChecked: true
  });

  const html = buildStandaloneHtmlReport({
    kind: 'review',
    title: 'CodePulse v3.4.0 — Sample Deep Security & Architecture Audit',
    repoName: 'acme-cloud-commerce (Sample Live Report)',
    verdict: 'needs-attention',
    summary: `Deep Multi-Pass 18-Check Audit Summary · Merge Gate: BLOCKED (2 Critical, 2 High, 2 Medium verified) · Diff Coverage: 86.4% · Receipt ID: ${receipt.receiptId}`,
    pulseScore: 62,
    findings: sampleFindings
  });

  const outDir = path.join(ROOT, 'docs', 'sample-report');
  await fs.mkdir(outDir, { recursive: true });
  await fs.writeFile(path.join(outDir, 'index.html'), html, 'utf8');
  console.log(`Generated standalone sample report (${Math.round(html.length / 1024)} KB) at docs/sample-report/index.html`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
