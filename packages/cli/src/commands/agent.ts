import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  CodePulseDatabase,
  GitAdapter,
  ProjectBrain,
  TreeSitterGraphIndexer,
  detectPreEditAgentHooks,
  evaluateConstitutionRules,
  installPreEditAgentHooks,
  preflightEditGuard,
  removePreEditAgentHooks,
  runBuiltinSastOnContent,
  runPrePrFlightCheck,
  scanSecretsWithRegistry,
  syncRepoConstitution,
  verifyAgentPatch,
  type GuardrailHookPlatform
} from '@codepulse-oss/core';

async function readHookStdin() {
  if (process.stdin.isTTY) return null;
  try {
    const rawStdin = await Promise.race([
      new Promise<string>((resolve) => {
        let buf = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => {
          buf += chunk;
          if (buf.length > 131_072) resolve(buf);
        });
        process.stdin.on('end', () => resolve(buf));
        process.stdin.resume();
      }),
      new Promise<string>((resolve) => setTimeout(() => resolve(''), 120))
    ]);
    if (rawStdin.trim().startsWith('{')) {
      return JSON.parse(rawStdin) as {
        tool_input?: { file_path?: string; target_file?: string; path?: string };
        file_path?: string;
      };
    }
  } catch {
    return null;
  }
  return null;
}

export async function runGuardCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'preflight';
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const hookStdin = await readHookStdin();
  const stdinFile =
    hookStdin?.tool_input?.file_path ??
    hookStdin?.tool_input?.target_file ??
    hookStdin?.tool_input?.path ??
    hookStdin?.file_path;
  const db = new CodePulseDatabase(path.join(repoPath, '.codepulse', 'codepulse.db'));
  try {
    if (action === 'verify') {
      const filesFlag =
        typeof flags.files === 'string'
          ? flags.files.split(',').map((s) => s.trim()).filter(Boolean)
          : [];
      let changedFiles =
        filesFlag.length > 0
          ? filesFlag
          : stdinFile
            ? [path.relative(repoPath, path.resolve(repoPath, stdinFile)).replace(/\\/g, '/')]
            : [];
      if (changedFiles.length === 0) {
        const git = new GitAdapter(repoPath);
        if (await git.isGitRepo()) {
          changedFiles = (await git.getLocalUncommittedDiff().catch(() => [])).map((d) => d.newPath);
        }
      }
      const res = await verifyAgentPatch({ db, repoPath, changedFiles });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(2);
    } else {
      const rawTarget = typeof flags.file === 'string' ? flags.file : stdinFile || rest[1] || 'src/index.ts';
      const targetFile = path.isAbsolute(rawTarget)
        ? path.relative(repoPath, rawTarget).replace(/\\/g, '/')
        : rawTarget;
      const symbolName = typeof flags.symbol === 'string' ? flags.symbol : undefined;
      const intentSummary = typeof flags.intent === 'string' ? flags.intent : '';
      const res = await preflightEditGuard({ db, repoPath, targetFile, symbolName, intentSummary });
      console.log(JSON.stringify(res, null, 2));
    }
  } finally {
    db.close();
  }
}

export async function runConstitutionCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'sync';
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  if (action === 'check') {
    const git = new GitAdapter(repoPath);
    const files =
      typeof flags.files === 'string'
        ? flags.files.split(',').map((s) => s.trim()).filter(Boolean)
        : (await git.isGitRepo())
          ? await git.listTrackedFiles()
          : [];
    const res = await evaluateConstitutionRules({ repoPath, files });
    console.log(JSON.stringify(res, null, 2));
    if (res.findings.some((f) => f.severity === 'critical' || f.severity === 'high')) process.exit(2);
  } else {
    const res = await syncRepoConstitution({ repoPath });
    console.log(JSON.stringify(res, null, 2));
  }
}

export async function runHooksCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'init';
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const platform = typeof flags.platform === 'string' ? [flags.platform as GuardrailHookPlatform] : undefined;
  if (action === 'remove') {
    console.log(JSON.stringify(await removePreEditAgentHooks({ repoPath, platforms: platform }), null, 2));
  } else if (action === 'status') {
    console.log(JSON.stringify(await detectPreEditAgentHooks(repoPath), null, 2));
  } else {
    console.log(JSON.stringify(await installPreEditAgentHooks({ repoPath, platforms: platform }), null, 2));
  }
}

export async function runPrePrCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const baseRef = typeof flags.from === 'string' ? flags.from : undefined;
  const db = new CodePulseDatabase(path.join(repoPath, '.codepulse', 'codepulse.db'));
  try {
    const res = await runPrePrFlightCheck({
      db,
      repoPath,
      baseRef,
      runSelectiveTests: Boolean(flags.tests)
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.passed) process.exit(2);
  } finally {
    db.close();
  }
}

export async function runWatchCommand(flags: Record<string, string | boolean>): Promise<void> {
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(path.join(repoPath, '.codepulse', 'codepulse.db'));
  const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
  const indexer = new TreeSitterGraphIndexer(db);
  await indexer.indexRepository(repo.id, repoPath);
  console.log(`CodePulse Watch Daemon active on ${repoPath} (<15ms incremental AST + Constitution)... Press Ctrl+C to stop.`);
  const watcher = fsSync.watch(repoPath, { recursive: true }, (_ev, filename) => {
    if (!filename) return;
    const rel = String(filename).replace(/\\/g, '/');
    if (/^(?:\.git|node_modules|\.codepulse|dist|out|release)\b/i.test(rel)) return;
    const t0 = Date.now();
    void fs
      .readFile(path.join(repoPath, rel), 'utf8')
      .then(async (c) => {
        await indexer.indexRepository(repo.id, repoPath, [rel]).catch(() => undefined);
        const hits = [
          ...scanSecretsWithRegistry(rel, c).map((d) => `[${d.severity}] ${d.ruleId}: ${d.message}`),
          ...runBuiltinSastOnContent(rel, c).map((d) => `[${d.severity}] ${d.ruleId}: ${d.message}`),
          ...(await evaluateConstitutionRules({ repoPath, files: [rel], contentByFile: new Map([[rel, c]]) })).findings.map(
            (f) => `[${f.severity}] ${f.title}`
          )
        ];
        console.log(`[Watch ${Date.now() - t0}ms] ${rel}: ${hits.length} issue(s)`);
        for (const h of hits) console.log(`  - ${h}`);
      })
      .catch(() => undefined);
  });
  await new Promise<void>((resolve) =>
    process.on('SIGINT', () => {
      watcher.close();
      db.close();
      resolve();
    })
  );
}

export async function runBrainCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'query';
  const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const db = new CodePulseDatabase(path.join(repoPath, '.codepulse', 'codepulse.db'));
  try {
    const repo = db.upsertRepo({ name: path.basename(repoPath), localPath: repoPath });
    const brain = new ProjectBrain(db);
    if (action === 'record') {
      const title = typeof flags.title === 'string' ? flags.title : rest[1] || '';
      const body = typeof flags.body === 'string' ? flags.body : rest[2] || '';
      if (!title || !body) throw new Error('Specify --title and --body');
      console.log(
        JSON.stringify(
          brain.recordEntry({
            repoId: repo.id,
            kind: 'decision',
            title,
            body,
            modulePath: typeof flags.module === 'string' ? flags.module : ''
          }),
          null,
          2
        )
      );
    } else {
      const q = typeof flags.q === 'string' ? flags.q : rest[1] || '';
      console.log(JSON.stringify(brain.queryModuleBrain({ repoId: repo.id, query: q }), null, 2));
    }
  } finally {
    db.close();
  }
}
