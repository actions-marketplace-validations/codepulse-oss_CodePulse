import fs from 'node:fs/promises';
import path from 'node:path';
import {
  CodePulseDatabase,
  correlateIncidentStackTrace,
  redactSecrets
} from '@codepulse-oss/core';
import { getDbPath } from '../args.js';

export async function runCorrelateCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const traceArg = typeof flags.trace === 'string' ? flags.trace : rest[0];
  let tracePayload = '';

  if (typeof flags.file === 'string' && flags.file.trim()) {
    tracePayload = await fs.readFile(path.resolve(repoPath, flags.file.trim()), 'utf8');
  } else if (traceArg) {
    const maybeFile = path.resolve(repoPath, traceArg);
    const stat = await fs.stat(maybeFile).catch(() => null);
    tracePayload = stat?.isFile() ? await fs.readFile(maybeFile, 'utf8') : traceArg;
  } else if (!process.stdin.isTTY) {
    tracePayload = await new Promise<string>((resolve) => {
      let buf = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (c) => { buf += c; });
      process.stdin.on('end', () => resolve(buf));
      process.stdin.resume();
    });
  }

  if (!tracePayload.trim()) {
    throw new Error('Provide a stack trace string, --file <trace.log>, or pipe stack trace via stdin.');
  }

  const db = new CodePulseDatabase(getDbPath(repoPath));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const report = await correlateIncidentStackTrace({
      repoPath,
      traceOrPayload: tracePayload,
      db,
      repoId: repo.id
    });

    if (flags.json) {
      console.log(redactSecrets(JSON.stringify(report, null, 2)));
      return;
    }

    console.log(redactSecrets(report.summary));
    if (report.rootCauseCandidate) {
      const rc = report.rootCauseCandidate;
      console.log(
        `Root Cause Candidate: ${rc.resolvedFile ?? rc.rawFile}:${rc.line}${rc.lastAuthor ? ` (author: ${rc.lastAuthor}, commit: ${rc.lastCommitSha?.slice(0, 8) ?? 'n/a'})` : ''}`
      );
    }
    for (const f of report.frames.slice(0, 10)) {
      console.log(
        ` - ${f.resolvedFile ?? f.rawFile}:${f.line}:${f.column}${f.mappedViaSourceMap ? ' [sourcemap]' : ''}${f.lastCommitSubject ? ` — ${redactSecrets(f.lastCommitSubject)}` : ''}`
      );
    }
    if (report.historicalRegressions.length > 0) {
      console.log(`\nHistorical Regressions (${report.historicalRegressions.length}):`);
      for (const r of report.historicalRegressions) {
        console.log(` - [${r.kind}] ${r.sha.slice(0, 8)} (${r.date}) ${redactSecrets(r.subject)}`);
      }
    }
  } finally {
    db.close();
  }
}
