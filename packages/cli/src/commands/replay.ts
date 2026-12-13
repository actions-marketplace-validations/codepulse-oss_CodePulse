import path from 'node:path';
import { GitAdapter, runMigrationReplayAudit } from '@codepulse-oss/core';

export async function runReplayCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const explicitFiles =
    typeof flags.files === 'string'
      ? flags.files.split(',').map((s) => s.trim()).filter(Boolean)
      : rest.filter((x) => !x.startsWith('-'));

  let targetFiles = explicitFiles;
  if (targetFiles.length === 0) {
    const git = new GitAdapter(repoPath);
    targetFiles = (await git.isGitRepo()) ? await git.listTrackedFiles() : [];
  }

  const enablePglite = flags['no-pglite'] ? false : flags['enable-pglite'] !== undefined ? Boolean(flags['enable-pglite']) : true;
  const res = await runMigrationReplayAudit({
    repoPath,
    files: targetFiles,
    enablePglite,
    baseRef: typeof flags.from === 'string' ? flags.from : undefined
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(
      `Migration Replay: ${res.migrationsReplayed} file(s), ${Object.keys(res.tables).length} table(s), PGlite=${res.pgliteExecuted ? 'executed' : 'static'}, ${res.findings.length} finding(s)`
    );
    for (const f of res.findings) {
      console.log(` - [${f.severity.toUpperCase()}] ${f.file}:${f.line_start} (${f.rule_id ?? 'CP-MIG'}): ${f.title}`);
    }
  }

  if (res.findings.some((f) => f.severity === 'critical' || f.severity === 'high')) {
    process.exitCode = 1;
  }
}
