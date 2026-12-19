#!/usr/bin/env node
import { parseArgs, readPackageVersion } from './args.js';

export { parseArgs } from './args.js';
export { formatBoxedSummary, renderCodePulseBanner, renderTerminalQrBridge } from './cli-ui.js';

export async function resolveCliTargetContext(
  rest: string[],
  flags: Record<string, string | boolean>,
  options: { cloneRemote?: boolean } = { cloneRemote: true }
) {
  const mod = await import('./commands/common.js');
  return mod.resolveCliTargetContext(rest, flags, options);
}

async function printHelp(): Promise<void> {
  const cliVersion = await readPackageVersion();
  console.log(`CodePulse CLI v${cliVersion}
Usage:
  codepulse scan [<https://github.com/owner/repo>] [--mode fast|comprehensive|security|debate|test-suite] [--depth quick|standard|deep] [--format sarif] [--out file]
  codepulse audit [<url>] [--depth quick|standard|deep] [--format markdown|json|sarif] [--out file]
  codepulse review [<url>] [--local|--from main] [--mode ...|test-suite] [--depth quick|standard|deep] [--format markdown|json|sarif] [--out file] [--estimate] [--wait]
  codepulse correlate [<trace-file|string>] [--repo <path>] [--json]        Correlate stack traces to TypeScript lines, git blame & regressions
  codepulse lsp --stdio [--repo <path>]                                     Start Language Server Protocol (LSP) diagnostics, Quick Fixes & CodeLens
  codepulse replay [--files ...] [--no-pglite] [--from main]                Replay SQL/Prisma migrations against ephemeral PGlite & check RLS/locks
  codepulse license status|verify|apply [--token <jwt>|--file <path>]      Inspect, verify, or apply offline Ed25519 enterprise license tokens
  codepulse airgap-bundle import|export|prewarm [--file <zip>|--out <zip>] Manage offline rule-packs, schemas, and local neural embedding bundles
  codepulse showcase [--repo <path>] [--out <file>]                         Generate a redacted responsible-disclosure verification showcase report
  codepulse retest [--from main] [--dry-run]                                Diff-aware selective AST retest for impacted test files only
  codepulse verify-runtime [--url <url>]                                    Ephemeral runtime loop (live Passive DAST + selective tests)
  codepulse receipt [--head main]                                           Generate verifiable PR Guarantee Receipt (Markdown/JSON)
  codepulse init [--no-workflow] [--no-hooks]                               Zero-friction setup (.codepulse.yml, SARIF workflow, baseline, hooks)
  codepulse sbom [--format cyclonedx|spdx]                                  Generate CycloneDX v1.5 / SPDX SBOM from lockfiles
  codepulse secrets --history [--max 30]                                  Secret Time-Machine scanning past git commits
  codepulse seo-geo [--live-url <url>]                                      Run SEO/GEO + live hydrated WCAG 2.1 AA Playwright audit
  codepulse hook install|run --staged                                       0-token git staged secret & AST vulnerability guard
  codepulse baseline verify|update                                          Signed team suppression baseline (.codepulse/baseline.json)
  codepulse ui [--port 4310] [--lan] [--party|--zen]                        Launch Web Cockpit + SSE/WebSocket queue
  codepulse install [--dry-run] [--platform]                                Connect installed AI coding agents (MCP + skills + hooks)
  codepulse doctor                                                          Verify toolchain, AI key, telemetry health & agent bridges
  codepulse models [--free] [--search q] [--provider id] [--refresh-models] [--interactive] Browse 70+ providers & live Free/Paid models (A-Z)
  codepulse engines status [--json]                                         Inspect optional external security engines & CVE-2026-33634 safety
  codepulse pentest --target <url> [--authorized] [--canary-param q]        Scope-locked non-destructive active verification harness
  codepulse uninstall [--platform]                                          Remove CodePulse MCP entries
  codepulse github-app setup [--org <org>]                                  1-Click GitHub App (codepulse[bot]) Manifest setup
  codepulse docs [--out ./docs]                                             Generate ARCHITECTURE.md, API, DB ERD & RBAC docs
  codepulse fix --finding <id> --opt-in                                     Isolated git worktree Auto-Fix (marks uncertain)
  codepulse revalidate [--scan <id>]                                        Re-verify fixes and promote to verified_fixed
  codepulse stop-gate [--repo <path>]                                       Stop-Review Gate hook (ALLOW vs BLOCK)
  codepulse guard preflight|verify                                          Pre-Edit AI Guardrail & fast post-edit check
  codepulse constitution sync|check                                         Compile/enforce .codepulse/constitution.yml (0ms)
  codepulse hooks init|remove|status                                        1-click PreToolUse/PostToolUse hooks for AI agents
  codepulse pre-pr [--from main] [--tests]                                  Behavioral diff, Graph Delta, Env & PR Split check
  codepulse watch [--repo <path>]                                           Live <15ms incremental AST + Constitution daemon
  codepulse prove --finding <id>                                            Adversarial Red->Green git worktree fix proof
  codepulse brain query|record                                              Query/store SQLite FTS5 Project Brain ADRs
  codepulse mcp [--stdio]                                                   Start full-parity MCP Server for AI coding agents`);
}

async function main(): Promise<void> {
  const { command, rest, flags } = parseArgs(process.argv.slice(2));
  if (flags.version && command === 'help') {
    console.log(await readPackageVersion());
    return;
  }
  if (flags.help && command === 'help') {
    await printHelp();
    return;
  }

  switch (command) {
    case 'scan':
    case 'audit': {
      const m = await import('./commands/scan.js');
      await m.runScanCommand(rest, flags);
      break;
    }
    case 'review': {
      const m = await import('./commands/review.js');
      await m.runReviewCommand(rest, flags);
      break;
    }
    case 'correlate': {
      const m = await import('./commands/correlate.js');
      await m.runCorrelateCommand(rest, flags);
      break;
    }
    case 'lsp': {
      const m = await import('./commands/lsp.js');
      await m.runLspCommand(flags);
      break;
    }
    case 'replay': {
      const m = await import('./commands/replay.js');
      await m.runReplayCommand(rest, flags);
      break;
    }
    case 'license': {
      const m = await import('./commands/license.js');
      await m.runLicenseCommand(rest, flags);
      break;
    }
    case 'airgap-bundle': {
      const m = await import('./commands/airgap-bundle.js');
      await m.runAirgapBundleCommand(rest, flags);
      break;
    }
    case 'showcase': {
      const m = await import('./commands/showcase.js');
      await m.runShowcaseCommand(flags);
      break;
    }
    case 'doctor': {
      const m = await import('./commands/doctor.js');
      await m.runDoctorCommand(flags);
      break;
    }
    case 'models': {
      const m = await import('./commands/models.js');
      await m.runModelsCommand(rest, flags);
      break;
    }
    case 'mcp': {
      const m = await import('./commands/mcp.js');
      await m.runMcpCommand(flags);
      break;
    }
    case 'ui': {
      const m = await import('./commands/ui.js');
      await m.runUiCommand(flags);
      break;
    }
    case 'github-app': {
      const m = await import('./commands/ui.js');
      await m.runGithubAppCommand(rest, flags);
      break;
    }
    case 'init': {
      const m = await import('./commands/setup.js');
      await m.runInitCommand(flags);
      break;
    }
    case 'hook': {
      const m = await import('./commands/setup.js');
      await m.runHookCommand(rest, flags);
      break;
    }
    case 'install': {
      const m = await import('./commands/setup.js');
      await m.runInstallCommand(flags);
      break;
    }
    case 'uninstall': {
      const m = await import('./commands/setup.js');
      await m.runUninstallCommand(flags);
      break;
    }
    case 'retest': {
      const m = await import('./commands/security.js');
      await m.runRetestCommand(flags);
      break;
    }
    case 'verify-runtime': {
      const m = await import('./commands/security.js');
      await m.runVerifyRuntimeCommand(flags);
      break;
    }
    case 'receipt': {
      const m = await import('./commands/security.js');
      await m.runReceiptCommand(flags);
      break;
    }
    case 'sbom': {
      const m = await import('./commands/security.js');
      await m.runSbomCommand(flags);
      break;
    }
    case 'secrets': {
      const m = await import('./commands/security.js');
      await m.runSecretsCommand(flags);
      break;
    }
    case 'seo-geo': {
      const m = await import('./commands/security.js');
      await m.runSeoGeoCommand(flags);
      break;
    }
    case 'baseline': {
      const m = await import('./commands/security.js');
      await m.runBaselineCommand(rest, flags);
      break;
    }
    case 'docs': {
      const m = await import('./commands/security.js');
      await m.runDocsCommand(flags);
      break;
    }
    case 'fix': {
      const m = await import('./commands/security.js');
      await m.runFixCommand(flags);
      break;
    }
    case 'revalidate': {
      const m = await import('./commands/security.js');
      await m.runRevalidateCommand(flags);
      break;
    }
    case 'stop-gate': {
      const m = await import('./commands/security.js');
      await m.runStopGateCommand(flags);
      break;
    }
    case 'prove': {
      const m = await import('./commands/security.js');
      await m.runProveCommand(rest, flags);
      break;
    }
    case 'guard': {
      const m = await import('./commands/agent.js');
      await m.runGuardCommand(rest, flags);
      break;
    }
    case 'constitution': {
      const m = await import('./commands/agent.js');
      await m.runConstitutionCommand(rest, flags);
      break;
    }
    case 'hooks': {
      const m = await import('./commands/agent.js');
      await m.runHooksCommand(rest, flags);
      break;
    }
    case 'pre-pr': {
      const m = await import('./commands/agent.js');
      await m.runPrePrCommand(flags);
      break;
    }
    case 'watch': {
      const m = await import('./commands/agent.js');
      await m.runWatchCommand(flags);
      break;
    }
    case 'brain': {
      const m = await import('./commands/agent.js');
      await m.runBrainCommand(rest, flags);
      break;
    }
    case 'engines': {
      const m = await import('./commands/engines.js');
      await m.runEnginesCommand(flags);
      break;
    }
    case 'pentest': {
      const m = await import('./commands/pentest.js');
      await m.runPentestCommand(flags);
      break;
    }
    default:
      await printHelp();
  }
}

const isDirect =
  process.argv[1] &&
  (process.argv[1].endsWith('index.js') || process.argv[1].endsWith('codepulse') || process.argv[1].endsWith('codepulse.cmd'));
if (isDirect) {
  main().catch((err) => {
    console.error((err as Error).message);
    process.exit(1);
  });
}
