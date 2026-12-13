import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Bench } from 'tinybench';
import {
  CodePulseDatabase,
  evaluateConstitutionRules,
  runBuiltinSastOnContent,
  runCicdOptimizerAudit,
  runFinOpsAudit,
  runLlmSecurityScanner,
  scanMainBranch,
  scanSecretsWithRegistry,
  runCommand
} from '../packages/core/dist/index.js';

async function main() {
  const sampleTs = `
import { execSync } from 'node:child_process';
export function handler(req: { query: { name: string } }) {
  return execSync('echo ' + req.query.name).toString();
}
`;
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-tinybench-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await fs.mkdir(path.join(tmpRepo, 'src'), { recursive: true });
    await fs.mkdir(path.join(tmpRepo, '.github', 'workflows'), { recursive: true });
    await fs.writeFile(path.join(tmpRepo, 'src', 'app.ts'), sampleTs, 'utf8');
    await fs.writeFile(path.join(tmpRepo, '.github', 'workflows', 'ci.yml'), 'on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n', 'utf8');
    await runCommand('git', ['init'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.email', 'bench@codepulse.dev'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.name', 'CodePulse'], { cwd: tmpRepo });
    await runCommand('git', ['add', '.'], { cwd: tmpRepo });
    await runCommand('git', ['commit', '-m', 'init'], { cwd: tmpRepo });
    const repo = db.upsertRepo({ name: 'tinybench-fixture', localPath: tmpRepo });

    const bench = new Bench({ time: 400, warmupTime: 100 });
    bench
      .add('builtin-sast (single file)', () => {
        runBuiltinSastOnContent('src/app.ts', sampleTs);
      })
      .add('secret-registry (155+ patterns)', () => {
        scanSecretsWithRegistry('src/app.ts', sampleTs);
      })
      .add('constitution-rules (cached eval)', async () => {
        await evaluateConstitutionRules({
          repoPath: tmpRepo,
          files: ['src/app.ts'],
          contentByFile: new Map([['src/app.ts', sampleTs]])
        });
      })
      .add('finops + cicd + owasp-llm combo', async () => {
        const files = ['src/app.ts', '.github/workflows/ci.yml'];
        await Promise.all([
          runFinOpsAudit({ repoPath: tmpRepo, files }),
          runCicdOptimizerAudit({ repoPath: tmpRepo, files }),
          runLlmSecurityScanner({ repoPath: tmpRepo, files })
        ]);
      });

    await bench.run();
    console.log('\n=== CodePulse v3.4.0 Tinybench Micro-Regression Suite ===');
    console.table(bench.table());

    const coldT0 = performance.now();
    const scanRes = await scanMainBranch(db, {
      repoId: repo.id,
      repoPath: tmpRepo,
      mode: 'fast',
      forceFullRescan: true,
      enableExternalSast: false,
      enableOsv: false,
      executeTests: false
    });
    const coldMs = Math.round(performance.now() - coldT0);
    console.log(JSON.stringify({ coldFastScanMs: coldMs, findingsCount: scanRes.output.findings.length }));
    if (coldMs >= 15_000) {
      throw new Error(`Cold deterministic scan exceeded 15s SLA: ${coldMs}ms`);
    }
  } finally {
    db.close();
    await fs.rm(tmpRepo, { recursive: true, force: true }).catch(() => undefined);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
