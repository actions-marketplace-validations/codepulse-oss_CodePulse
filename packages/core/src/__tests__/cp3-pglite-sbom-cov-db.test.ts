import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  CodePulseDatabase,
  applyCoverageWeightedPriority,
  generateProjectSbom,
  normalizeSpdxLicense,
  runMigrationReplayAudit,
  runSupplyChainTyposquatAudit,
  validateSbomDocument
} from '../index.js';
import type { ReviewFinding } from '../types/review.js';

test('CP3 PGlite Migration Replay & Zero-Downtime Guard detect broken SQL, live RLS leaks, lock hazards & breaking renames', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp3-pglite-'));
  try {
    await fs.mkdir(path.join(dir, 'migrations'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'migrations', '001_init.sql'),
      `
CREATE TABLE users (id int primary key, email text);
CREATE TABLE invoices (
  id int primary key,
  user_id text,
  total_cents int,
  parent_id int REFERENCES users(id)
);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY invoices_open_all ON invoices FOR SELECT USING (true);
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'migrations', '002_rename_email.sql'),
      `
ALTER TABLE invoices RENAME COLUMN total_cents TO amount_cents;
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'migrations', '003_broken.sql'),
      `
CREATE TABLE broken_tbl (id int, PRIMARY KEY nonexistent_col);
`,
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'src', 'billing.ts'),
      'export async function fetchInvoices(db: any) { return db.from("invoices").select("id, total_cents"); }\n',
      'utf8'
    );

    const res = await runMigrationReplayAudit({
      repoPath: dir,
      files: [
        'migrations/001_init.sql',
        'migrations/002_rename_email.sql',
        'migrations/003_broken.sql',
        'src/billing.ts'
      ],
      enablePglite: true,
      previousCodeContents: [
        {
          file: 'src/billing.ts',
          content: 'export async function fetchInvoices(db: any) { return db.from("invoices").select("id, total_cents"); }\n'
        }
      ]
    });

    assert.equal(res.pgliteExecuted, true, 'Expected lazy PGlite WASM to execute SQL migrations');
    assert.ok(res.findings.some((f) => f.rule_id === 'CP-MIG-REPLAY-ERROR'), 'Expected PGlite syntax failure finding');
    assert.ok(res.findings.some((f) => f.rule_id === 'CP-MIG-RLS-LEAK'), 'Expected live PGlite RLS cross-tenant leak');
    assert.ok(res.findings.some((f) => f.rule_id === 'CP-MIG-LOCK-HAZARD'), 'Expected lock_timeout warning on ALTER TABLE');
    assert.ok(res.findings.some((f) => f.rule_id === 'CP-MIG-UNINDEXED-FK'), 'Expected unindexed foreign key warning');
    assert.ok(res.findings.some((f) => f.rule_id === 'CP-MIG-ZERO-DOWNTIME' && /Expand|ALTER TABLE/i.test(f.recommendation)), 'Expected Zero-Downtime Expand-and-Contract finding');

    // Clean tenant-isolated migration passes PGlite RLS probe with 0 RLS leaks
    const safeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp3-pglite-safe-'));
    try {
      await fs.writeFile(
        path.join(safeDir, '001_safe.sql'),
        `
CREATE TABLE accounts (id int primary key, user_id text);
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_accounts ON accounts FOR SELECT USING (user_id::text = auth.uid());
`,
        'utf8'
      );
      const safeRes = await runMigrationReplayAudit({
        repoPath: safeDir,
        files: ['001_safe.sql'],
        enablePglite: true
      });
      assert.equal(safeRes.pgliteExecuted, true);
      assert.equal(safeRes.findings.filter((f) => f.rule_id === 'CP-MIG-RLS-LEAK').length, 0);
    } finally {
      await fs.rm(safeDir, { recursive: true, force: true });
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP3 CycloneDX 1.5 SBOM + SPDX normalize + Supply Chain Typosquat (lodahs) + Coverage Risk Priority', async () => {
  assert.equal(normalizeSpdxLicense('mit'), 'MIT');
  assert.equal(normalizeSpdxLicense('Apache 2.0'), 'Apache-2.0');

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp3-sbom-cov-'));
  try {
    await fs.mkdir(path.join(dir, 'coverage'), { recursive: true });
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });

    await fs.writeFile(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'demo-app',
        license: 'MIT',
        dependencies: {
          lodahs: '*',
          express: '^4.19.2'
        }
      }),
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          'node_modules/lodash': { version: '4.17.21', license: 'mit' },
          'node_modules/@scope/gpl-tool': { version: '1.2.3', license: 'GPL-3.0-only' }
        }
      }),
      'utf8'
    );
    await fs.writeFile(
      path.join(dir, 'coverage', 'lcov.info'),
      `TN:
SF:${path.join(dir, 'src', 'untested.ts')}
DA:10,0
DA:11,0
end_of_record
SF:${path.join(dir, 'src', 'tested.ts')}
DA:5,14
end_of_record
`,
      'utf8'
    );

    const sbom = await generateProjectSbom({ repoPath: dir, repoName: 'demo-app', format: 'cyclonedx' });
    assert.equal(sbom.componentCount, 2);
    assert.equal(sbom.components[0]?.license, 'MIT');
    assert.equal(sbom.licenseConflicts.length, 1);
    const val = validateSbomDocument(sbom.document, 'cyclonedx');
    assert.equal(val.valid, true, `CycloneDX schema validation errors: ${val.errors.join(', ')}`);

    const supplyHits = await runSupplyChainTyposquatAudit({
      repoPath: dir,
      files: ['package.json']
    });
    assert.ok(supplyHits.some((f) => f.rule_id === 'CP-SUPPLY-TYPOSQUAT' && f.title.includes('lodahs') && f.title.includes('lodash')));
    assert.ok(supplyHits.some((f) => f.rule_id === 'CP-SUPPLY-UNPINNED-SPEC' && f.title.includes('lodahs')));

    const baseFindings: ReviewFinding[] = [
      {
        id: 'f-tested',
        severity: 'high',
        confidence: 0.9,
        category: 'security',
        title: 'Tested finding',
        body: 'In tested code.',
        file: 'src/tested.ts',
        line_start: 5,
        line_end: 5,
        source: 'sast',
        blast_radius: { risk_score: 70, direct_callers: [], affected_tests: [], impacted_files: [] },
        recommendation: 'Fix.',
        status: 'open'
      },
      {
        id: 'f-untested',
        severity: 'medium',
        confidence: 0.9,
        category: 'security',
        title: 'Untested reachable finding',
        body: 'In 0% covered route.',
        file: 'src/untested.ts',
        line_start: 10,
        line_end: 10,
        source: 'sast',
        reachability: 'external_reachable',
        blast_radius: { risk_score: 65, direct_callers: [], affected_tests: [], impacted_files: [] },
        recommendation: 'Fix urgently.',
        status: 'open'
      }
    ];

    const covRes = await applyCoverageWeightedPriority(dir, baseFindings);
    assert.equal(covRes.stats.loaded, true);
    assert.equal(covRes.stats.untestedFindings, 1);
    assert.equal(covRes.stats.testedFindings, 1);
    const boosted = covRes.findings.find((f) => f.id === 'f-untested')!;
    assert.equal(boosted.severity, 'high', 'Expected externally reachable 0%-covered finding to escalate medium -> high');
    assert.ok(boosted.blast_radius.risk_score >= 83);
    assert.ok(boosted.body.includes('0% execution'));
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CP3 modular CodePulseDatabase delegates repos, jobs, findings, prFeedback & maintenance cleanly', () => {
  const db = new CodePulseDatabase(':memory:');
  try {
    const repo = db.upsertRepo({ name: 'mod-db-test', localPath: '/tmp/mod-db' });
    const job = db.createJob({ repoId: repo.id, target: 'main_full', mode: 'fast' });
    db.saveFindings(job.id, repo.id, [
      {
        id: 'f-1',
        severity: 'high',
        confidence: 0.9,
        category: 'security',
        title: 'Finding 1',
        body: 'Details',
        file: 'src/a.ts',
        line_start: 1,
        line_end: 1,
        source: 'sast',
        blast_radius: { risk_score: 70, direct_callers: [], affected_tests: [], impacted_files: [] },
        recommendation: 'Fix',
        status: 'open'
      }
    ]);
    assert.equal(db.getFindingsByJob(job.id).length, 1);
    db.upsertSlice({
      id: 'sl-1',
      repoId: repo.id,
      jobId: job.id,
      name: 'core',
      domain: 'core',
      files: ['src/a.ts'],
      treeSha: 'abc',
      status: 'partial',
      riskScore: 50,
      summary: 'Partial test'
    });
    assert.equal(db.listSlices(repo.id)[0]?.status, 'partial');
    const pulse = db.recordPulseScore({ repoId: repo.id, jobId: job.id, findings: db.getFindingsByJob(job.id) });
    assert.equal(pulse.highCount, 1);
    const backup = db.exportSanitizedBackup();
    assert.equal(backup.schemaVersion, '3.4.0');
    assert.equal(db.optimizeDatabase().ok, true);
  } finally {
    db.close();
  }
});
