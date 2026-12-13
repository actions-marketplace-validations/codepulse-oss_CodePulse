import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ByokAiClient,
  CodePulseDatabase,
  CodePulseReviewEngine,
  GitAdapter,
  TreeSitterGraphIndexer,
  generatePrGuaranteeReceipt,
  generateProjectDocs,
  generateProjectSbom,
  proveFindingAndFix,
  resolveAiConfigFromEnv,
  revalidateFindings,
  runControlledAutoFix,
  runDiffAwareSelectiveRetest,
  runLiveRuntimeAccessibilityAndSeoAudit,
  scanGitHistoryForSecrets,
  upsertBaselineSuppression,
  verifyRuntimeAndTests,
  verifyTeamBaseline
} from '@codepulse-oss/core';
import { getDbPath } from '../args.js';
import { runScanCommand } from './scan.js';

export async function runDocsCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const outputDir = typeof flags.out === 'string' ? path.resolve(flags.out) : path.join(repoPath, 'docs');
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
    const docs = await generateProjectDocs({ db, repoId: repo.id, repoPath, repoName: repo.name, outputDir, aiClient });
    console.log(JSON.stringify({ writtenFiles: docs.writtenFiles }, null, 2));
  } finally {
    db.close();
  }
}

export async function runFixCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const findingId = typeof flags.finding === 'string' ? flags.finding : '';
  if (!findingId) {
    throw new Error('Pass --finding <id> and --opt-in to run isolated worktree Auto-Fix.');
  }
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
    const attempt = await runControlledAutoFix(db, {
      repoId: repo.id,
      repoPath,
      findingId,
      optIn: Boolean(flags['opt-in']),
      aiClient
    });
    console.log(JSON.stringify(attempt, null, 2));
  } finally {
    db.close();
  }
}

export async function runRevalidateCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const baseScanId = typeof flags.scan === 'string' ? flags.scan : db.listJobs(5).find((j) => j.repoId === repo.id)?.id;
    const aiClient = new ByokAiClient(resolveAiConfigFromEnv());
    const res = await revalidateFindings(db, {
      repoId: repo.id,
      repoPath,
      target: 'local_uncommitted',
      baseScanId,
      aiClient
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.output.merge_gate.passed) process.exitCode = 1;
  } finally {
    db.close();
  }
}

export async function runStopGateCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const git = new GitAdapter(repoPath);
  if (!(await git.isGitRepo())) {
    console.log('ALLOW: Not a git repository.');
    return;
  }
  const diff = await git.getLocalUncommittedDiff();
  if (diff.length === 0) {
    console.log('ALLOW: Working tree is clean.');
    return;
  }
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const engine = new CodePulseReviewEngine(db);
    const out = await engine.runReview({
      repoId: repo.id,
      repoPath,
      target: 'local_uncommitted',
      mode: 'fast',
      enableExternalSast: false
    });
    if (out.merge_gate.passed) {
      console.log(`ALLOW: ${out.merge_gate.reason}`);
      return;
    }
    console.error(`BLOCK: ${out.merge_gate.reason}`);
    for (const f of out.findings.filter((x) => x.severity === 'critical' || x.severity === 'high')) {
      console.error(`  - [${f.severity.toUpperCase()}] ${f.file}:${f.line_start} ${f.title}`);
    }
    process.exitCode = 2;
  } finally {
    db.close();
  }
}

export async function runBaselineCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const sub = rest[0] ?? 'verify';
  if (sub === 'verify') {
    const res = await verifyTeamBaseline(repoPath);
    console.log(JSON.stringify(res, null, 2));
    if (!res.validIntegrity) process.exitCode = 1;
    return;
  }
  if (sub === 'update') {
    const findingId = typeof flags.finding === 'string' ? flags.finding : '';
    const reason = typeof flags.reason === 'string' ? flags.reason : 'Reviewed and accepted by team';
    const reviewer = typeof flags.reviewer === 'string' ? flags.reviewer : 'cli-user';
    const expiryDate = typeof flags.expires === 'string' ? flags.expires : undefined;
    if (!findingId) {
      throw new Error('Pass --finding <id> --reason "..." to suppress into .codepulse/baseline.json');
    }
    const db = new CodePulseDatabase(getDbPath(repoPath));
    try {
      const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
      const latestJob = db.listJobs(5).find((j) => j.repoId === repo.id);
      const findings = latestJob ? db.getFindingsByJob(latestJob.id) : [];
      const found = findings.find((f) => f.id === findingId);
      if (!found) {
        throw new Error(`Finding "${findingId}" not found in local CodePulse DB.`);
      }
      const saved = await upsertBaselineSuppression(repoPath, { finding: found, reason, reviewer, expiryDate });
      console.log(JSON.stringify(saved, null, 2));
    } finally {
      db.close();
    }
    return;
  }
  throw new Error(`Unknown baseline subcommand "${sub}". Use: verify | update`);
}

export async function runSbomCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const format = typeof flags.format === 'string' && flags.format.toLowerCase() === 'spdx' ? 'spdx' : 'cyclonedx';
  const res = await generateProjectSbom({ repoPath, format });
  if (typeof flags.out === 'string') {
    const outPath = path.resolve(flags.out);
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, res.serializedJson + '\n', 'utf8');
    console.log(`Wrote ${format.toUpperCase()} SBOM (${res.componentCount} components) -> ${outPath}`);
  } else {
    console.log(res.serializedJson);
  }
}

export async function runSecretsCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const maxCommits = typeof flags.max === 'string' ? Number(flags.max) || 30 : 30;
  if (flags.history) {
    const res = await scanGitHistoryForSecrets(repoPath, maxCommits);
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`Scanned ${res.commitsScanned} git commit(s): ${res.findings.length} historical secret leak(s) found.`);
    for (const f of res.findings) {
      console.log(`- [${f.commitSha}] ${f.file}:${f.line} (${f.ruleId}) — ${f.message}`);
    }
    if (res.findings.length > 0) process.exitCode = 1;
    return;
  }
  await runScanCommand([], { ...flags, mode: 'security' });
}

export async function runSeoGeoCommand(flags: Record<string, string | boolean>): Promise<void> {
  const liveUrl = typeof flags['live-url'] === 'string' ? flags['live-url'] : undefined;
  if (liveUrl) {
    const res = await runLiveRuntimeAccessibilityAndSeoAudit({ url: liveUrl });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Live Audit: ${res.url} (reachable=${res.reachable}, a11yScore=${res.a11yScore}/100, seoScore=${res.liveSeoScore}/100, axeUsed=${res.axeUsed})`);
      for (const f of res.findings) {
        console.log(`- [${f.severity.toUpperCase()}] ${f.rule_id ?? f.category}: ${f.title}`);
      }
    }
    return;
  }
  await runScanCommand([], { ...flags, 'seo-geo': true });
}

export async function runRetestCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const indexer = new TreeSitterGraphIndexer(db);
    await indexer.indexRepository(repo.id, repoPath);
    const res = await runDiffAwareSelectiveRetest({
      repoPath,
      nodes: db.getAstNodesForRepo(repo.id),
      edges: db.getAstEdgesForRepo(repo.id),
      baseRef: typeof flags.from === 'string' ? flags.from : undefined,
      execute: !flags['dry-run']
    });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Changed: ${res.changedFiles.length} | Impacted: ${res.impactedFiles.length} | Affected tests: ${res.affectedTests.length}`);
      if (res.output) console.log(res.output);
    }
    if (res.executed && !res.passed) process.exitCode = 1;
  } finally {
    db.close();
  }
}

export async function runVerifyRuntimeCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const indexer = new TreeSitterGraphIndexer(db);
    await indexer.indexRepository(repo.id, repoPath);
    const res = await verifyRuntimeAndTests({
      repoPath,
      nodes: db.getAstNodesForRepo(repo.id),
      edges: db.getAstEdgesForRepo(repo.id),
      targetUrl: typeof flags.url === 'string' ? flags.url : undefined,
      passiveDast: flags['no-dast'] ? false : true
    });
    console.log(flags.json ? JSON.stringify(res, null, 2) : res.summary);
    if (!res.passed) process.exitCode = 1;
  } finally {
    db.close();
  }
}

export async function runReceiptCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const latest = db.listJobs(25).find((j) => j.repoId === repo.id && j.resultJson);
    if (!latest?.resultJson) {
      throw new Error('No completed scan job found to issue PR Guarantee Receipt.');
    }
    const receipt = generatePrGuaranteeReceipt({
      repoName: repo.name,
      headRef: typeof flags.head === 'string' ? flags.head : repo.defaultBranch,
      baseRef: typeof flags.base === 'string' ? flags.base : undefined,
      output: latest.resultJson
    });
    console.log(flags.json ? JSON.stringify(receipt, null, 2) : receipt.markdown);
  } finally {
    db.close();
  }
}

export async function runProveCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const findingId = typeof flags.finding === 'string' ? flags.finding : rest[0] || '';
  if (!findingId) throw new Error('Specify --finding <id>');
  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const finding = db.getFinding(findingId);
    if (!finding) throw new Error(`Finding ${findingId} not found`);
    const res = await proveFindingAndFix(db, { repoId: finding.repoId, repoPath, findingId });
    console.log(JSON.stringify(res, null, 2));
  } finally {
    db.close();
  }
}
