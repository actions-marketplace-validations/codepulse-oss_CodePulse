import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { LOCALES } from './i18n_readme_data.mjs';
import { SECTION_COPY } from './i18n_readme_sections.mjs';

const require = createRequire(import.meta.url);
let yamlPkg = null;
try {
  yamlPkg = require('yaml');
} catch {
  try {
    yamlPkg = require(path.resolve('packages/core/node_modules/yaml'));
  } catch {
    yamlPkg = null;
  }
}

const ROOT = process.cwd();
const FILE_BY_LANG = {
  en: 'README.md',
  ar: 'README.ar.md',
  es: 'README.es.md',
  fr: 'README.fr.md',
  de: 'README.de.md',
  zh: 'README.zh.md',
  ja: 'README.ja.md',
  pt: 'README.pt.md',
  ko: 'README.ko.md'
};

function githubSlug(heading) {
  return heading
    .replace(/[`*_~]/g, '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .trim()
    .replace(/\s/g, '-');
}

function langNavBar(currentLang) {
  return Object.entries(FILE_BY_LANG)
    .map(([code, file]) => {
      const label = LOCALES[code].langName;
      return code === currentLang ? `<a href="./${file}"><strong>${label}</strong></a>` : `<a href="./${file}">${label}</a>`;
    })
    .join(' ·\n  ');
}

function buildReadme(lang) {
  const L = LOCALES[lang];
  const S = SECTION_COPY[lang];
  const lines = [];
  const push = (...items) => {
    for (const item of items) {
      if (item === undefined || item === null) continue;
      lines.push(String(item));
    }
  };

  // --- HERO ---
  push('<div align="center">', '');
  push('<img src="./docs/logo.svg" width="92" alt="CodePulse Logo" />', '');
  push(`<h1>CodePulse <code>v3.4.5</code></h1>`, '');
  push(`<p><strong>${L.tagline}</strong></p>`);
  push(`<p>${L.subTagline}</p>`, '');
  push('<p>', '  ' + langNavBar(lang), '</p>', '');

  push('<p>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/actions/workflows/ci.yml"><img src="https://github.com/codepulse-oss/CodePulse/actions/workflows/ci.yml/badge.svg" alt="CodePulse CI" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/actions/workflows/release.yml"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/codepulse-oss/CodePulse/main/docs/badges/release.json" alt="Release Workflow" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/actions/workflows/codeql.yml"><img src="https://github.com/codepulse-oss/CodePulse/actions/workflows/codeql.yml/badge.svg" alt="CodeQL Security" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases/latest"><img src="https://img.shields.io/github/v/release/codepulse-oss/CodePulse?display_name=tag&logo=github" alt="Latest Release" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases"><img src="https://img.shields.io/github/downloads/codepulse-oss/CodePulse/total?color=22c55e&logo=github" alt="GitHub Downloads" /></a>');
  push('  <a href="https://www.npmjs.com/package/@codepulse-oss/cli"><img src="https://img.shields.io/npm/v/@codepulse-oss/cli?label=npm&logo=npm" alt="npm Version" /></a>');
  push('  <a href="https://www.npmjs.com/package/@codepulse-oss/cli"><img src="https://img.shields.io/badge/npx-%40codepulse--oss%2Fcli-0284c7?logo=npm&logoColor=white" alt="npx @codepulse-oss/cli" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/pkgs/container/codepulse"><img src="https://img.shields.io/badge/Docker-ghcr.io%2Fcodepulse--oss%2Fcodepulse-2496ED?logo=docker&logoColor=white" alt="Docker GHCR" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse"><img src="https://img.shields.io/github/stars/codepulse-oss/CodePulse?style=flat&logo=github&color=f59e0b" alt="GitHub Stars" /></a>');
  push('</p>');

  push('<p>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases/latest"><img src="https://img.shields.io/badge/Windows-NSIS%20%7C%20Portable-0078D6?logo=windows&logoColor=white" alt="Windows" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases/latest"><img src="https://img.shields.io/badge/macOS-arm64%20%7C%20x64%20DMG-000000?logo=apple&logoColor=white" alt="macOS" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases/latest"><img src="https://img.shields.io/badge/Linux-AppImage%20%7C%20deb%20%7C%20rpm-FCC624?logo=linux&logoColor=black" alt="Linux" /></a>');
  push('  <a href="./extensions/vscode-codepulse"><img src="https://img.shields.io/badge/VS%20Code%20%2F%20Cursor-Extension%203.4.5-007ACC?logo=visualstudiocode&logoColor=white" alt="VS Code Extension" /></a>');
  push('  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-63%20Tools%20(Stdio%20%2B%20HTTP)-0ea5e9" alt="63 MCP Tools" /></a>');
  push('  <img src="https://img.shields.io/badge/9%20Languages-EN%20%7C%20AR%20%7C%20ES%20%7C%20FR%20%7C%20DE%20%7C%20ZH%20%7C%20JA%20%7C%20PT%20%7C%20KO-7c3aed" alt="9 Languages" />');
  push('</p>');

  push('<p>');
  push('  <img src="https://img.shields.io/badge/Node-%3E%3D22.0.0-339933?logo=nodedotjs&logoColor=white" alt="Node >=22" />');
  push('  <a href="./benchmarks/run-real-world-bench.ts"><img src="https://img.shields.io/badge/Real--World%20Bench-97.7%25%20F1-10b981" alt="Real-World Corpus Benchmark 97.7% F1" /></a>');
  push('  <a href="https://github.com/codepulse-oss/CodePulse/releases/latest"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/codepulse-oss/CodePulse/main/docs/badges/virustotal.json" alt="VirusTotal Windows Verification" /></a>');
  push('  <a href="./docs/RELEASE_SIGNING.md"><img src="https://img.shields.io/badge/SLSA-Build%20Provenance-16a34a?logo=github&logoColor=white" alt="SLSA Build Provenance" /></a>');
  push('  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>');
  push('  <a href="./templates/LICENSE"><img src="https://img.shields.io/badge/SDK%20%26%20Templates-MIT-10b981.svg" alt="SDK & Templates: MIT" /></a>');
  push('</p>');

  push('<p>');
  const urls = [
    'https://github.com/codepulse-oss/CodePulse/releases/latest',
    './docs/sample-report/index.html',
    'https://github.com/codepulse-oss/CodePulse/wiki',
    'https://github.com/apps/codepulsebot',
    'https://github.com/codepulse-oss/CodePulse/blob/main/PRIVACY.md',
    'https://github.com/codepulse-oss/CodePulse/blob/main/TERMS.md',
    'https://github.com/codepulse-oss/CodePulse'
  ];
  push('  ' + L.heroQuickLinks.map((lbl, idx) => `<a href="${urls[idx]}"><strong>${lbl}</strong></a>`).join(' ·\n  ') + ' ·\n  <a href="https://codepulse-oss.github.io/CodePulse/"><strong>Live Site</strong></a>');
  push('</p>', '<br />');
  push('<img src="./docs/demo.gif" width="92%" alt="CodePulse v3.4.5 Live Walkthrough" />');
  push(`<p><em>${L.demoCaption}</em> · <a href="./docs/sample-report/index.html"><strong>${L.sampleReportLabel}</strong></a></p>`);
  push('</div>', '', '---', '');

  // --- WHAT'S NEW IN v3.4.5 ---
  push(`## ${L.whatsNewTitle}`, '', L.whatsNewLead, '');
  push('1. **Universal 89-Provider Registry, Live Model Discovery & Dedicated Free Models Section:**');
  push('   Replaces small provider lists with 89 built-in adapters (`openai-compatible`, `anthropic-compatible`, `gemini-native`, `bedrock`, `ollama-native`), concurrent `/models` discovery with 12h caching, strict `A -> Z` sorting, instant fuzzy search, separated Free Models catalog, and smart HTTP `401`/`402`/`403`/`429`/`503` failover.', '');
  push('2. **4-Layer AppSec & AI Security Harness + 63 Full-Parity MCP Tools:**');
  push('   Adds multi-language crypto/mass-assignment SAST, `200+` secret rules, `122` passive Nuclei checks, `82` IaC rules, call-graph CVE reachability, Adversarial Defense Counsel verifier (`CONFIRMED | PRIMITIVE | REFUTED | NEEDS_VALIDATION`) with 2-primitive Attack-Chain promotion, scope-locked `codepulse pentest`, MCP poisoning scanner, LLM red-team probes, `63` MCP tools, and 40-char SHA-pinned GitHub workflows.', '');
  push('3. **Real-World Signal Quality, Flight Recorder Anomaly Engine & Zero Vulnerabilities:**');
  push('   Auto-skips `_astro/`/minified bundles, deduplicates overlapping rules, detects frameworks accurately, adds Executive Health Scoring, forwards worker Flight Recorder events with real-time `FlightAnomalyDetector` self-diagnosis, and ships with **0 `npm audit` vulnerabilities** (`prod + dev`).', '');
  L.whatsNewItems.slice(0, 2).forEach(([title, desc], idx) => {
    push(`${idx + 4}. **${title}:**`, `   ${desc}`, '');
  });

  const sections = [
    L.sec1Title,
    L.sec2Title,
    L.sec3Title,
    L.sec4Title,
    L.sec5Title,
    L.sec6Title,
    L.sec7Title,
    L.sec8Title,
    L.sec9Title,
    L.sec10Title,
    L.sec12Title,
    L.sec13Title,
    L.sec17Title,
    L.sec18Title,
    L.sec19Title
  ];
  push('---', '', `## ${L.tocTitle}`, '');
  sections.forEach((secTitle) => push(`- [${secTitle}](#${githubSlug(secTitle)})`));
  push('', '---', '');

  // --- SECTION 1: WHY & QUICKSTART ---
  push(`## ${L.sec1Title}`, '', L.sec1Body, '');
  push('```bash');
  push('# 1. Initialize .codepulse.yml, GitHub SARIF gate, signed baseline & staged git hook');
  push('npx -y @codepulse-oss/cli@3 init');
  push('');
  push('# 2. Zero-token local deterministic SAST + AST check on uncommitted changes');
  push('npx -y @codepulse-oss/cli@3 scan --target local_uncommitted --mode fast');
  push('');
  push('# 3. Full multi-pass deep audit with resumable SQLite checkpoints');
  push('npx -y @codepulse-oss/cli@3 scan --target main_full --mode comprehensive --depth deep');
  push('');
  push('# 4. Audit any public PR/MR across GitHub, GitLab, or Bitbucket without cloning manually');
  push('npx -y @codepulse-oss/cli@3 scan https://github.com/owner/repo/pull/123 --mode debate');
  push('');
  push('# 5. Diff-Aware Selective Retest, Ephemeral Runtime Loop & Interactive Cockpit UI');
  push('npx -y @codepulse-oss/cli@3 retest');
  push('npx -y @codepulse-oss/cli@3 verify-runtime --url http://127.0.0.1:4310');
  push('npx -y @codepulse-oss/cli@3 ui');
  push('```', '');

  push('### Release Timeline (`v1.0.0` -> `v3.4.5`)', '');
  push('| Release | Key Engineering Milestones |');
  push('| --- | --- |');
  push('| `v3.4.5` | Fixed `pollinations-free` stale HTTP 400 (`gpt-oss` auto-normalized to `openai-fast` with cache-busting `seed`, `Cache-Control: no-cache`, and keyed `gen.pollinations.ai` routing), added fatal-error fast-abort in `scanMainBranch` eliminating 26-minute retry loops, and fixed the **`4. AI Audit`** vs **`5. Cross-Check`** progress stepper pill |');
  push('| `v3.4.4` | Restored the proven, lightweight `v3.4.1` 15-provider AI stack (`CURATED_AI_MODELS` & `AI_PROVIDER_KEY_ENV`) for rock-solid reliability, retained visible per-profile **Activate** / **Delete** cards with clean active-key reset, and kept all `v3.4.2`/`v3.4.3` security, SSRF buffering, Flight Recorder, and engine upgrades (`0` open CodeQL / Dependabot alerts) |');
  push('| `v3.4.3` | Restored `openai` to canonical `api.openai.com/v1` (Codex moved to `openai_codex`), removed synthetic `Bearer local` auth on remote keyless providers, isolated keys across all 86+ providers via `getProviderKeyEnv()`, added key-fingerprinted live model auto-discovery (`POST /api/ai/providers/models` + Cockpit **Fetch Models** & auto-fetch on key paste), added transparent Pollinations -> keyless LLM7 fallback on upstream alias outage, and added visible per-profile **Activate** / **Delete** cards |');
  push('| `v3.4.2` | **89-provider registry** with live model discovery, dedicated Free Models section & `A -> Z` search, **4-layer AppSec/AI harness** (`200+` secret rules, `122` SPA-safe passive Nuclei probes, `82` IaC rules, Adversarial Defense Counsel verifier + 2-primitive Attack-Chain promotion, scope-locked `codepulse pentest`, MCP poisoning & LLM red-team probes, `codepulse engines status` blocking `CVE-2026-33634`), **63 MCP tools**, smart build/minified skipping & canonical dedup + Executive Health Score, worker-forwarded **Flight Recorder `FlightAnomalyDetector`**, SHA-pinned CI workflows, **0 `npm audit` vulnerabilities**, & **97.7% F1** on 71-case real-world benchmark (`100.0% P` public CVE benchmark) |');
  push('| `v3.4.1` | **0 vulnerabilities (`npm audit` & `npm audit --omit=dev`)**, **0 open CodeQL security alerts** (`parse5` SVG AST, `DOMParser` / linear tag parsing, DNS-pinned Passive DAST, strict `startsWith` containment, SHA-256 IDs, non-backtracking regex pre-screeners), unified Top-Layer `modal-manager.ts` eliminating 1st-click `#settingsBtn` & modal overlay freezes + OKLCH survival + non-blocking system confirm/prompt dialogs, Retina 2D Canvas per-theme ambient particle engines across all 20 themes (respecting user toggle over OS reduced-motion), and automated multi-OS Air-Gap ZIP release bundling |');
  push('| `v3.4.0` | **98.9% F1** on 71-case real-world benchmark (`0.0% FP`), Cross-Layer Policy/OpenAPI/GraphQL/RoPA Oracle, `@electric-sql/pglite` live SQL migration replay, ephemeral exploit prover (`EXPLOITED -> BLOCKED`), monorepo workspace dependency graph & worktree auto-split, FinOps/CI/CD/Mobile/CSS/Typosquatting scanners, Flaky Detective & Closed-Loop Coverage, Ed25519 offline licenses + OIDC Team Cockpit, **57 MCP tools**, stdio LSP (`extensions/vscode-codepulse`), `@tanstack/table-core` + `shiki` + `cronstrue` UI, Live Activity Flight Recorder SSE drawer, reserved Verifier budget & self-contained Air-Gap bundles |');
  push('| `v3.3.2` | **98.7% F1** on 61-case real-world benchmark (`0.0% FP`), AST-to-Z3 SMT verifier (`z3-solver`), Spectral OpenAPI & `graphql` contract checks, `@zxcvbn-ts`, `magic-string` + `prettier`, `spdx-satisfies` / `ajv` / `sigstore`, `sqlite-vec` + Graphology Louvain + opt-in local embeddings & isolated WebLLM, `undici` DNS-pinning SSRF guard, `dompurify`, ECharts Treemap/Sunburst/Sankey, Satori/`@resvg/resvg-js` LTR/Arabic RTL Scorecards, dependency-free `fflate` OOXML `.xlsx` exporter with formula-injection neutralization (**0 `npm audit --omit=dev` CVEs**), & complete Desktop native/WASM staging with `--liftoff-only` worker stability |');
  push('| `v3.3.1` | Semantic Core Hardening & 7 AI Engineering Pillars: Pre-Edit AI Guardrail + 1-click Claude/Cursor/Windsurf/Antigravity hooks, `.codepulse/constitution.yml` compiler, TypeScript Compiler API alias resolver, 4-hop parameter-aware Taint, Graph Delta broken-caller detection, Next.js/NestJS/FastAPI route extractor, SQL/Prisma/Drizzle Migration Replay, Env Parity, Adversarial `Red -> Green` worktree proof, Anti-Slopsquatting Shield, Behavioral Diff + `codepulse pre-pr`, `<15ms` watch daemon, SQLite FTS5 Project Brain, 52 full-parity MCP tools, Java/C#/Rust/PHP/Kotlin AST queries, compliance packs in `scanMainBranch`, & SHA-256-verified unsigned Windows auto-update fallback |');
  push('| `v3.3.0` | Logo-only Row 2 header, tooltip-free top menubar + full workspace hover explanations, genuine zero-fake sidebar alert badges, reliable `Auto-Review PRs` ON/OFF persistence (default ON for remote repos), smooth slide/fade transitions across Terminal/drawers/modals, real CC0 studio `.mp3` chimes (`Chime`, `Pop`, `Bell`, `Ping`, `Drop`, `Glass`, `Alert`), and calm reorganized 9-section Settings (`General`, `AI Models`, `Scan & Rules`, `Git & Integrations`, `Sounds`, `Updates`, `Data & Advanced`, `Shortcuts`, `About & Credits`) |');
  push('| `v3.2.6` | Custom frameless Desktop Chrome & SDF shield emblem, Top-Layer modal selects, reliable Auto-Restart installer + transfer speed & What’s New modal, Topbar Auto-Review PR toggle, Quick Add AI model & Parallel Multi-Model Comparison with independent verifier attribution, GitHub `[bot]` auto-resolution, `44` full-parity MCP tools (`<250ms` warm graph), green `Release Workflow` badge, and unclipped responsive UI (`1280×800`+) |');
  push('| `v3.2.5` | Loop-guarded Windows Auto-Updater (`disableDifferentialDownload`, `404` API fallback, `Cancel`), standalone Onboarding Tour CTA, theme-matched search inputs, sequential 9-language READMEs, and live acceptance |');
  push('| `v3.2.4` | Streaming `∞`-Scale scanning (`>2MB` files + paginated synthesis), PR diff-scoping fix, 2-row Desktop Header, inline toolbar pills, accessible `Shortcuts (?)` trigger, & `0` open CodeQL alerts |');
  push('| `v3.2.3` | `180s` VirusTotal hash linking, `.github/workflows/codeql.yml` hardening, automated Homebrew/Scoop updates, 8-tab badges, acoustic Web Audio Sound FX, global Settings Auto-Save, and Cache/Factory Reset |');
  push('| `v3.2.2` | Obsidian Studio polish, Unified Frameless Desktop Chrome, `7/7` pipeline telemetry, pre-flight prompt bisector, 9 security/supply-chain rules, self-dogfooding (`0` critical), & `codepulse-oss/CodePulse` migration |');
  push('| `v3.2.1` | Universal 6 Git Forges (GitHub, GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo, Generic Git), Hybrid Stage Routing + `fallbackChain`, Web Audio Sound FX Studio, Spotlight Tour, & `$0` IDE/MCP/OS/CI manifests |');
  push('| `v3.2.0` | Multi-Pass Deep Analysis (zero `10k`/`30`-cap cutoffs), SQL/RLS & blind-spot scanners, `test-suite` mode (`CP-TEST-GAP`), Ephemeral Runtime Loop, SHA-256 `PR Guarantee Receipt`, `@xterm/xterm` terminal, & 9 languages |');
  push('| `v3.1.0` – `v3.1.7` | 2-Column Studio, 20 themes (`Sakura Pink` & `Blush Rose Light`), Dual SEO/GEO/Core Web Vitals + Passive DAST, 15-provider Vault + keyless `Pollinations.ai`, 7 public threat APIs, SLSA Provenance & PageRank RepoMap |');
  push('| `v1.0.0` – `v3.0.0` | 36-grammar `web-tree-sitter` AST dependency & impact map, `@pierre/diffs`, lazy Monaco, Apache ECharts, SARIF v2.1.0, Privacy Firewall, Compliance packs & Electron Desktop |');
  push('', '---', '');

  // --- SECTION 2: MULTI-PASS PIPELINE + ARCHITECTURE DIAGRAM #1 ---
  push(`## ${L.sec2Title}`, '', S.archIntro, '', L.sec2Body, '');
  push('```mermaid');
  push('flowchart LR');
  push('  classDef surface fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,rx:8,ry:8');
  push('  classDef index fill:#0f2942,stroke:#38bdf8,color:#e0f2fe,rx:8,ry:8');
  push('  classDef engine fill:#132a1e,stroke:#34d399,color:#d1fae5,rx:8,ry:8');
  push('  classDef outcome fill:#2e1a12,stroke:#fbbf24,color:#fef3c7,rx:8,ry:8');
  push('  subgraph IN["1. Input Surfaces"]');
  push('    direction TB');
  push('    I1["Frameless Desktop & Web Cockpit"]:::surface');
  push('    I2["CLI npx & Staged Git Hooks"]:::surface');
  push('    I3["6 Git Forges: GH / GL / BB / AZDO / Gitea"]:::surface');
  push('    I4["63 MCP Tools + Stdio LSP"]:::surface');
  push('  end');
  push('  subgraph IDX["2. Ingestion & Dependency Graph"]');
  push('    direction TB');
  push('    G1["Shallow Cloner (--depth 1)"]:::index');
  push('    G2["36 Tree-sitter WASM + SQL Extractor"]:::index');
  push('    G3["Weighted PageRank & 4-Hop Reachability"]:::index');
  push('    G4["SQLite Checkpoints (Resumable)"]:::index');
  push('  end');
  push('  subgraph PIPE["3. Multi-Pass Deep Verification Engine"]');
  push('    direction TB');
  push('    S1["Supply Chain (OSV/KEV/EPSS) + SAST, SQL/RLS, Taint & LLM"]:::engine');
  push('    S2["Full-File Line-Anchored Overlapping Chunks"]:::engine');
  push('    S3["Two-Pass AI + Multi-Model Parallel Compare"]:::engine');
  push('    S4["Independent Verifier + Pattern Sweep + Test/Runtime Gate"]:::engine');
  push('  end');
  push('  subgraph OUT["4. Verified Outcomes & Remediation"]');
  push('    direction TB');
  push('    O1["8-Tab Cockpit + Live Tab Badges"]:::outcome');
  push('    O2["Inline Forge PR Review + SARIF + HTML"]:::outcome');
  push('    O3["Worktree Auto-Fix + Pre-Fix Snapshots"]:::outcome');
  push('    O4["SHA-256 PR Guarantee Receipt"]:::outcome');
  push('  end');
  push('  IN --> IDX --> PIPE --> OUT');
  push('```', '');

  push('| Mechanism | Legacy (`<=3.1.x`) | `v3.4.5` Multi-Pass Deep Engine | Source Module |');
  push('| --- | --- | --- | --- |');
  push('| File & diff chunking | `10,000`-char cutoff | Overlapping `250`-line (`20` overlap) line-anchored chunks — zero cutoff | `packages/core/src/review/pipeline-stages.ts` |');
  push('| Pre-flight `Pollinations.ai` sizing | Occasional `HTTP 413` | Semantic slices separated from AI batches + `<= 11,000`B recursive bisection | `packages/core/src/ai/provider.ts` |');
  push('| Detection & independent verification | Single prompt / `30`-item cap | Two-pass discovery + reserved independent Verifier budget + live exploit prover | `packages/core/src/review/pipeline-stages.ts` |');
  push('| Recovery & scale telemetry | Full restart on interrupt | SQLite `scan_checkpoints` + partial-slice honesty + `Stages: 7/7`, `filesPerMin` | `packages/core/src/audit/main-scanner.ts` |');
  push('', '---', '');

  // --- SECTION 3: CORE ARCHITECTURE & VERIFICATION MATRIX ---
  push(`## ${L.sec3Title}`, '', S.matrixIntro, '');
  push('| Capability Layer | Implementation | Verification & Security Guarantee | Source Package |');
  push('| --- | --- | --- | --- |');
  push('| **100% Local-First & Air-Gap** | Electron + Fastify + SQLite + Ollama / Air-Gap Zip Bundle | Zero mandatory cloud uploads; outbound network blocked under `CODEPULSE_OFFLINE=1` | `apps/desktop`, `packages/core` |');
  push('| **Keyless & BYOK Hybrid Vault** | `Pollinations.ai` keyless + 14 encrypted BYOK/local providers | Adaptive prompt bisection, failover chain, separated local/GitHub auth | `packages/core/src/ai` |');
  push('| **36-Grammar WASM + Dependency Graph** | Tree-sitter WASM + `oxc-resolver` + weighted PageRank + Louvain | Exact symbol callers, workspace/monorepo `.gitmodules` blast radius | `packages/core/src/graph` |');
  push('| **Formal & Runtime Proof Engines** | Z3 SMT AST bounds + `@electric-sql/pglite` SQL replay + Worktree Prover | Mathematical bounds proofs, real WASM Postgres execution & `EXPLOITED -> BLOCKED` proofs | `packages/core/src/audit` |');
  push('| **Cross-Layer & Blind-Spot Auditors** | Policy/OpenAPI/GraphQL/RoPA Oracle + Taint + LLM Top 10 + FinOps + CI/CD | Cross-checks code against specs/policies; catches Race/IDOR, ReDoS, N+1, Typosquatting | `packages/core/src/audit` |');
  push('| **Dual SEO/GEO, Vitals & Passive DAST** | Source SEO/GEO + Playwright Desktop/Mobile Vitals + `axe-core` | DNS-pinning `undici` SSRF guard, RetireJS/headers, DoH/RDAP/W3C checks | `packages/core/src/audit` |');
  push('| **Auto-Fix, Retest & PR Receipts** | `magic-string` + `prettier` patches in worktree + `codepulse retest` | Regression guard, flaky detective, SHA-256 receipts & Ed25519 audit logs | `packages/core/src/autofix` |');
  push('| **63 MCP Tools, CLI & IDE LSP** | Streamable HTTP / Stdio MCP + lazy CLI + `vscode-languageserver` | Full parity across Desktop Cockpit, CLI, VS Code, Cursor & Antigravity | `packages/mcp`, `packages/cli`, `extensions/*` |');
  push('| **Zero-CVE Reporting & 9 Languages** | `fflate` OOXML `.xlsx` + `sarif-writer` + `satori`/`@resvg` + 9 Locales | XML control-char & formula-injection safe; LTR & Arabic RTL Scorecards | `packages/core/src/output` |');
  push('', '---', '');

  // --- SECTION 4: INSTALLATION ---
  push(`## ${L.sec4Title}`, '', S.installIntro, '');
  push('| Platform | Recommended Install Command / Artifact | Details |');
  push('| --- | --- | --- |');
  push('| **Zero-Install CLI / UI / MCP** | `npx -y @codepulse-oss/cli@3.4.5 ui` | Launches Cockpit + `/mcp` HTTP + local SQLite Vault |');
  push('| **Windows (`x64`)** | `winget install CodePulse.CodePulse` or `scoop bucket add codepulse https://github.com/codepulse-oss/scoop-codepulse; scoop install codepulse/codepulse` | `CodePulse-Setup-3.4.5-x64.exe` (NSIS + Auto-Restart Updater) & `CodePulse-Portable-3.4.5-x64.exe` |');
  push('| **macOS (`arm64` & `x64`)** | `brew tap codepulse-oss/codepulse && brew install --cask codepulse` | Signed/hashed `CodePulse-3.4.5-arm64.dmg` & `CodePulse-3.4.5-x64.dmg` |');
  push('| **Linux (`x64`)** | `sudo apt install ./CodePulse-3.4.5-amd64.deb` / `.rpm` / `.AppImage` | AppStream `.metainfo.xml`, Snap & Arch `PKGBUILD` included |');
  push('| **Docker (`USER node`)** | `docker run -d -p 4310:4310 -v codepulse-data:/data ghcr.io/codepulse-oss/codepulse:v3.4.5` | Multi-arch (`amd64`/`arm64`) non-root hardened image |');
  push('| **IDEs (VS Code / Cursor / JetBrains)** | `extensions/vscode-codepulse` (Open VSX) & `extensions/jetbrains-codepulse` | Inline SAST diagnostics & 1-click scan triggers |');
  push('', '---', '');

  // --- SECTION 5: COCKPIT + RUNTIME DIAGRAM #3 ---
  push(`## ${L.sec5Title}`, '', S.cockpitIntro, '');
  push('- **Unified Frameless Studio Window & Chrome:** Purpose-built `CodePulse / Workspace / Audit / View / Window` menubar with integrated Zoom, Density, and 20-swatch Theme flyout, logo-only Row 2 header, clean hover tooltips on every interactive control, Topbar **Auto-Review PRs** toggle, Top-Layer modal `<select>` dropdowns, and **9 Complete Languages** (`EN`, `AR` RTL, `ES`, `FR`, `DE`, `ZH`, `JA`, `PT`, `KO` — `328` keys).');
  push('- **8 Auto-Hydrated Tabs & Genuine Alert Badges:** Clean icon/label tabs across `Findings & Code`, `Dependency Graph`, `Main Audit`, `Security Trends`, `SEO/GEO/Vitals`, `Project Docs`, `Rules & Hooks`, and `Agent Bridge` showing badges strictly for real alerts or generated docs.');
  push('- **Real CC0 `.mp3` Notification Sounds + Smooth Transitions:** Genuine public-domain `.mp3` sound presets (`Chime`, `Pop`, `Bell`, `Ping`, `Drop`, `Glass`, `Alert`) with instant preview on selection, plus smooth `~200ms` slide/fade animations on Terminal, drawers, dropdowns, and modals.');
  push('- **20 Designer Themes:** `obsidian` (default), `slate`, `nord`, `tokyo`, `emerald`, `rose`, `dracula`, `amber`, `pink` (Sakura Pink), `catppuccin`, `gruvbox`, `synthwave`, `ocean`, `forest`, `crimson`, `solarized`, `contrast`, `light`, `paper`, `blush` (Blush Rose Light).');
  push('- **Silent Settings Auto-Save, Shortcuts & Data Controls:** Quick Add AI Model card, instant auto-save persistence, searchable `Keyboard Shortcuts` pane, localized hover tooltips, What’s New release notes modal, and CSRF-guarded Cache/Factory Reset.', '');

  push('```mermaid');
  push('flowchart LR');
  push('  classDef ui fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,rx:8,ry:8');
  push('  classDef loop fill:#0f2942,stroke:#38bdf8,color:#e0f2fe,rx:8,ry:8');
  push('  classDef proof fill:#132a1e,stroke:#34d399,color:#d1fae5,rx:8,ry:8');
  push('  subgraph UI["Cockpit Workbench & UX Studio"]');
  push('    direction TB');
  push('    TABS["8 Auto-Hydrated Tabs + Notification Badges"]:::ui');
  push('    SET["Auto-Save Settings · 20 Themes · 9 Languages · Sound FX"]:::ui');
  push('    DIFF["@pierre/diffs Split/Unified + Keyboard Nav (j/k/d/f/t/w)"]:::ui');
  push('  end');
  push('  subgraph LOOP["Closed-Loop Local Verification"]');
  push('    direction TB');
  push('    TERM["@xterm/xterm Allowlisted Terminal (shell: false)"]:::loop');
  push('    FIX["Worktree Auto-Fix + Pre-Fix Snapshots"]:::loop');
  push('    RET["codepulse retest (AST Impact Scope)"]:::loop');
  push('    RUN["codepulse verify-runtime + Passive DAST"]:::loop');
  push('  end');
  push('  subgraph GATE["Cryptographic Proof"]');
  push('    direction TB');
  push('    VAL["Revalidate -> verified_fixed"]:::proof');
  push('    REC["SHA-256 PR Guarantee Receipt & SARIF v2.1.0"]:::proof');
  push('  end');
  push('  UI --> LOOP --> GATE');
  push('```', '', '---', '');

  // --- SECTION 6: SCAN MODES & COMMANDS ---
  push(`## ${L.sec6Title}`, '', S.modesIntro, '');
  push('| Mode / Command | Flag / Trigger | Purpose & Engines Executed |');
  push('| --- | --- | --- |');
  push('| `comprehensive` | `--mode comprehensive --depth deep` | Full multi-pass deep audit: 36-grammar AST, PGlite SQL/RLS, Taint, LLM Top 10, Race/IDOR, FinOps/CI/CD, Policy Oracle, OSV/KEV/EPSS, Two-Pass Discovery, Independent Verifier & `test-suite` |');
  push('| `test-suite` & `retest` | `--mode test-suite` / `codepulse retest` | Detects untested risk modules (`CP-TEST-GAP`), weak assertions, & runs only AST-impacted tests on git diffs |');
  push('| `verify-runtime` | `codepulse verify-runtime --url <url>` | Starts ephemeral server check, runs targeted tests + Playwright A11y + Passive DAST |');
  push('| `security` / `adversarial` | `--mode security` / `--mode adversarial` | Deep OWASP, TOCTOU races, IDOR, 155+ secrets + git time-machine, & CISA KEV CVEs |');
  push('| `debate` / `ultrareview` | `--mode debate` / `--mode ultrareview` | Two-persona `Finder` vs `Skeptic` + Judge debate or autonomous AST tool-calling agent loop |');
  push('| `seo-geo` | `--mode seo-geo --live-url <url>` | Source SEO/GEO + Desktop (`1440×900`) & Mobile (`390×844`) Vitals + AI Bot Matrix + DoH/RDAP + Passive DAST |');
  push('| `fast` & `hook run` | `--mode fast` / `codepulse hook run` | Zero-token deterministic Tree-sitter `.scm`, `@ast-grep/napi`, `oxlint` & Secrets pre-commit gate |');
  push('| `docs` & `receipt` | `codepulse docs` / `codepulse receipt <jobId>` | AST-grounded architecture docs (5 Mermaid diagrams) + SHA-256 PR Guarantee Receipt |');
  push('', '---', '');

  // --- SECTION 7: 36 TREE-SITTER GRAMMARS & BLIND-SPOT DETECTORS ---
  push(`## ${L.sec7Title}`, '', S.grammarsIntro, '');
  push('**Exact 36 Bundled `.wasm` Grammars (`tree-sitter-wasms`):** `bash`, `c`, `c_sharp`, `cpp`, `css` (`.scss`), `dart`, `elisp`, `elixir`, `elm`, `embedded_template` (`.erb`/`.ejs`), `go`, `html`, `java`, `javascript` (`.jsx`/`.mjs`/`.cjs`), `json`, `kotlin`, `lua`, `objc`, `ocaml`, `php`, `python`, `ql`, `rescript`, `ruby`, `rust`, `scala`, `solidity`, `swift`, `systemrdl`, `tlaplus`, `toml`, `tsx`, `typescript` (`.mts`/`.cts`), `vue`, `yaml`, `zig` (+ `.sql` Postgres/Supabase RLS extractor).');
  push('');
  push('| Blind-Spot Engine (`packages/core/src/audit/`) | Rule Prefixes | Key Detections |');
  push('| --- | --- | --- |');
  push('| `sql-rls-auditor.ts` | `CP-SQL-*`, `CP-RLS-*` | Tables without `ENABLE ROW LEVEL SECURITY`, `USING (true)` policies, `SECURITY DEFINER` RPCs missing `search_path` |');
  push('| `data-integrity-scanner.ts` | `CP-INT-*`, `CP-TX-*` | Multi-write mutations lacking DB transactions, `.limit()` aggregation under-counting, uninvalidated caches |');
  push('| `taint-tracker.ts` | `CP-TAINT-*` | Cross-file Source-to-Sink flow (`req.*` -> SQLi / `exec` / SSRF / Path Traversal) |');
  push('| `llm-security-scanner.ts` | `CP-LLM-*` | OWASP LLM Top 10 (2025): prompt injection, unescaped LLM output HTML, unapproved tool execution |');
  push('| `logic-race-idor-scanner.ts` | `CP-RACE-*`, `CP-IDOR-*` | TOCTOU wallet/quota races missing atomic locks & route lookups lacking ownership checks |');
  push('| `extended-detectors.ts` | `CP-SEC-*`, `CP-SUPPLY-*`, `CP-PERF-*` | Tracked `.env` files, suspicious `package.json` install scripts, WS auth gaps, GraphQL depth/introspection, SSRF redirect follow, Prototype Pollution, N+1 loops, EventEmitter leaks & ReDoS |');
  push('');
  push('<details><summary><strong>Expand Full 36 Bundled Tree-sitter Grammar Extension Table</strong></summary>', '');
  push('| # | Grammar ID | Extensions | # | Grammar ID | Extensions |');
  push('| ---: | --- | --- | ---: | --- | --- |');
  const gRows = [
    ['1', '`bash`', '`.sh`, `.bash`', '19', '`ocaml`', '`.ml`, `.mli`'],
    ['2', '`c`', '`.c`, `.h`', '20', '`php`', '`.php`'],
    ['3', '`c_sharp`', '`.cs`', '21', '`python`', '`.py`'],
    ['4', '`cpp`', '`.cpp`, `.cc`, `.hpp`, `.cxx`', '22', '`ql`', '`.ql`, `.qll`'],
    ['5', '`css`', '`.css`, `.scss`', '23', '`rescript`', '`.res`, `.resi`'],
    ['6', '`dart`', '`.dart`', '24', '`ruby`', '`.rb`'],
    ['7', '`elisp`', '`.el`', '25', '`rust`', '`.rs`'],
    ['8', '`elixir`', '`.ex`, `.exs`', '26', '`scala`', '`.scala`'],
    ['9', '`elm`', '`.elm`', '27', '`solidity`', '`.sol`'],
    ['10', '`embedded_template`', '`.erb`, `.ejs`', '28', '`swift`', '`.swift`'],
    ['11', '`go`', '`.go`', '29', '`systemrdl`', '`.rdl`'],
    ['12', '`html`', '`.html`, `.htm`', '30', '`tlaplus`', '`.tla`'],
    ['13', '`java`', '`.java`', '31', '`toml`', '`.toml`'],
    ['14', '`javascript`', '`.js`, `.mjs`, `.cjs`, `.jsx`', '32', '`tsx`', '`.tsx`'],
    ['15', '`json`', '`.json`', '33', '`typescript`', '`.ts`, `.mts`, `.cts`'],
    ['16', '`kotlin`', '`.kt`, `.kts`', '34', '`vue`', '`.vue`'],
    ['17', '`lua`', '`.lua`', '35', '`yaml`', '`.yml`, `.yaml`'],
    ['18', '`objc`', '`.m`, `.mm`', '36', '`zig`', '`.zig`']
  ];
  gRows.forEach((r) => push(`| ${r.join(' | ')} |`));
  push('', '</details>', '', '---', '');

  // --- SECTION 8: DUAL SEO/GEO/PASSIVE DAST ---
  push(`## ${L.sec8Title}`, '', S.seoIntro, '');
  push('- **Desktop (`1440×900`) & Mobile (`390×844`) Vitals:** `LCP` (exact element & URL), `CLS`, `INP/TBT`, `FCP`, `TTFB`, render-blocking tags & oversized images.');
  push('- **GEO & AI Crawlers:** Inspects `/llms.txt`, `/llms-full.txt`, Schema.org JSON-LD `@graph`, CSR delta, and 8 bots (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Claude-Web`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`).');
  push('- **Read-Only Passive DAST & Public Web Intel:** Checks `CSP`, `HSTS`, wildcard CORS, insecure cookies, exposed `.env`/`.git`, vulnerable JS libs (`jQuery`/`Lodash`/`Bootstrap`/`React`), Google DoH (`SPF`/`DMARC`/`CAA`), `RDAP.org` expiry, and W3C Nu.', '', '---', '');

  // --- SECTION 9: CLI, 44 MCP TOOLS, 6 GIT FORGES & SDK ---
  push(`## ${L.sec9Title}`, '', S.cliMcpIntro, '');
  push('```json');
  push(JSON.stringify({ mcpServers: { codepulse: { command: 'npx', args: ['-y', '@codepulse-oss/cli@3.4.5', 'mcp', '--stdio'] } } }, null, 2));
  push('```', '');
  push('- **Universal 6 Git Forges:** GitHub Cloud/Enterprise (`@codepulsebot` auto-resolved app installation or PAT/CLI), GitLab Cloud/Self-Hosted, Bitbucket Cloud/Data Center, Azure DevOps (`api-version=7.1`), Gitea / Forgejo / Codeberg, and Private SSH/HTTPS Git.');
  push('- **Programmatic MIT SDK:** `import { CodePulseHttpClient } from "@codepulse-oss/mcp-client-sdk";`');
  push('');
  push('<details><summary><strong>Expand All 63 Full-Parity Closed-Loop MCP Tools</strong></summary>', '');
  push('| # | Tool Name | Purpose |');
  push('| ---: | --- | --- |');
  const mcpSummary = [
    ['1', '`start_scan`', 'Start async scan (`target`, `mode`, `auditDepth`, `profileId`, `verifierProfileId`, `postToGithub`)'],
    ['2', '`wait_for_scan`', 'Event-driven completion await without polling loops'],
    ['3', '`get_scan_result`', 'Fetch verified findings, taint trails, `architectureSplitPlan` & telemetry'],
    ['4', '`revalidate_findings`', 'Verify patches & promote fixed findings to `verified_fixed`'],
    ['5', '`scan_main_branch`', 'Full-repo resumable audit backed by SQLite checkpoints'],
    ['6', '`generate_docs`', 'AST-grounded docs + 5 Mermaid architecture diagrams'],
    ['7', '`get_blast_radius`', 'Callers, affected tests & impacted modules risk score (cached `<250ms`)'],
    ['8', '`run_sast`', 'Zero-token Tree-sitter `.scm`, `@ast-grep/napi`, `oxlint` & Secret scan'],
    ['9', '`propose_autofix`', 'Isolated git worktree patch with diff verification guard'],
    ['10', '`export_markdown`', 'Secret-masked report export via `safeResolveInside`'],
    ['11', '`generate_unit_tests`', 'Framework-matched unit & negative regression test generator'],
    ['12', '`find_circular_deps`', 'Import cycle detection + suggested break edges'],
    ['13', '`detect_layer_violations`', 'Architecture boundaries & Coupling Instability auto-split plans'],
    ['14', '`get_symbol_call_hierarchy`', 'Incoming callers & outgoing callees for any AST symbol'],
    ['15', '`generate_sbom`', 'CycloneDX v1.5 / SPDX SBOM + OSV CVEs + copyleft check'],
    ['16', '`get_repo_pagerank_map`', 'Weighted PageRank architectural hubs for token optimization'],
    ['17', '`find_hotspots`', 'Cyclomatic & Cognitive complexity hotspots + churn score'],
    ['18', '`verify_runtime_and_tests`', 'Ephemeral Runtime Verification Loop, Selective Retest, Passive DAST & PR Receipt'],
    ['19', '`list_repos`', 'List connected local and remote repositories'],
    ['20', '`connect_repo`', 'Register a local repository path or remote GitHub/GitLab/Bitbucket repo'],
    ['21', '`remove_repo`', 'Disconnect and clean up a repository from CodePulse state'],
    ['22', '`list_pull_requests`', 'List open PRs for a connected repository'],
    ['23', '`post_pr_review`', 'Publish review summary and inline comments to GitHub PR (`403`-guided)'],
    ['24', '`create_fix_pr`', 'Fork/push verified fixes & open a PR (`humanConfirmed: true` safeguard)'],
    ['25', '`list_jobs`', 'List active and historical scan jobs with queue metrics'],
    ['26', '`get_job_status`', 'Fast progress, current step, & model telemetry lookup'],
    ['27', '`cancel_job`', 'Cancel a queued or active scan job cleanly'],
    ['28', '`retry_job`', 'Re-enqueue an earlier or failed scan with identical parameters'],
    ['29', '`compare_models_scan`', 'Launch 2+ parallel scans comparing AI Vault profiles side-by-side'],
    ['30', '`list_ai_profiles`', 'Inspect AI Vault profiles (masked metadata only; keys never exposed)'],
    ['31', '`switch_ai_profile`', 'Switch the active AI Vault profile safely'],
    ['32', '`get_settings`', 'Read non-secret workspace, scan, and preference settings'],
    ['33', '`update_settings`', 'Update language, theme, concurrency, firewall, or poll rules'],
    ['34', '`update_finding_status`', 'Dismiss or update finding state & record team memory'],
    ['35', '`draft_pr_feedback`', 'Build editable PR summary & inline comments without auto-posting'],
    ['36', '`export_sarif`', 'Export completed findings as SARIF v2.1.0 JSON'],
    ['37', '`export_pr_receipt`', 'Generate SHA-256 cryptographic PR Guarantee Receipt'],
    ['38', '`get_compressed_context`', 'Produce PageRank-ranked Markdown/XML AI context pack'],
    ['39', '`get_seo_geo_vitals`', 'Audit codebase SEO, GEO, schema markup & `llms.txt`'],
    ['40', '`get_security_trends`', 'Query 30/90-day security velocity, hotspots & baseline integrity'],
    ['41', '`simulate_blast_radius`', 'What-If dependency & route breakage simulation'],
    ['42', '`run_terminal_command`', 'Execute strictly allowlisted dev commands inside locked repo root'],
    ['43', '`get_rules`', 'Inspect `.codepulse.yml`, output rules & `.codepulseignore`'],
    ['44', '`update_rules`', 'Safely write `.codepulse.yml` & per-repo notification rules'],
    ['45', '`preflight_edit_guard`', 'Pre-edit blast radius, coupled files, duplicate helper detection & Constitution constraints (`<185ms` warm on 7.9k files)'],
    ['46', '`verify_agent_patch`', 'Post-edit incremental Graph Delta broken-caller, Constitution & AST security gate'],
    ['47', '`sync_repo_constitution`', 'Compile `AGENTS.md` / `CLAUDE.md` / `.cursorrules` into `.codepulse/constitution.yml`'],
    ['48', '`prove_finding_and_fix`', 'Isolated git worktree `Red -> Green` bug reproduction + coordinated fix prover'],
    ['49', '`analyze_behavioral_diff`', 'Plain-English behavioral shift breakdown (removed auth guards, new side effects, complexity jumps)'],
    ['50', '`run_pre_pr_check`', 'Unified pre-push flight check (Behavioral Diff + Graph Delta + Env Parity + Slopsquatting Shield + Split advice)'],
    ['51', '`get_module_brain`', 'BM25 SQLite FTS5 query across module ADRs, conventions, and historical review learnings'],
    ['52', '`record_architecture_decision`', 'Store durable ADRs, review learnings & conventions into Project Brain FTS5'],
    ['53', '`codepulse_cross_layer_audit`', 'Cross-check RBAC policy rules, OpenAPI/GraphQL diffs & GDPR/PDPL RoPA compliance'],
    ['54', '`codepulse_replay_migration`', 'Replay PostgreSQL, Supabase, Drizzle & Prisma migrations in embedded WASM PGlite'],
    ['55', '`codepulse_correlate_incident`', 'Correlate stack traces & production error signatures against repository symbols and git blame'],
    ['56', '`codepulse_check_constitution`', 'Validate code/patches deterministically against compiled `.codepulse/constitution.yml` rules'],
    ['57', '`codepulse_export_diagnostics`', 'Export secret-redacted Flight Recorder diagnostics and environment telemetry bundles'],
    ['58', '`codepulse_engines_status`', 'Inspect installed optional security engines, versions, and CVE-2026-33634 safety status'],
    ['59', '`codepulse_attack_surface`', 'Map HTTP/GraphQL/RPC/webhook entrypoints, auth guards, ownership checks, and reachable sinks'],
    ['60', '`codepulse_trace_taint`', 'Trace cross-file taint flows from untrusted sources to sensitive sinks'],
    ['61', '`codepulse_run_active_proof`', 'Run fail-closed loopback/authorized non-destructive active exploit proof probes'],
    ['62', '`codepulse_audit_mcp_configs`', 'Audit MCP configs and agent skills for prompt poisoning, zero-width chars, and shadowing'],
    ['63', '`codepulse_llm_redteam_probe`', 'Execute benign canary LLM red-team probes against configured endpoints']
  ];
  mcpSummary.forEach((r) => push(`| ${r.join(' | ')} |`));
  push('', '</details>', '', '---', '');

  // --- SECTION 10: 15 AI PROVIDERS, PRIVACY FIREWALL & DIAGRAM #2 ---
  push(`## ${L.sec10Title}`, '', S.vaultIntro, '');
  push('```mermaid');
  push('flowchart LR');
  push('  classDef fw fill:#2e1a12,stroke:#fbbf24,color:#fef3c7,rx:8,ry:8');
  push('  classDef rt fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,rx:8,ry:8');
  push('  classDef ai fill:#132a1e,stroke:#34d399,color:#d1fae5,rx:8,ry:8');
  push('  classDef pub fill:#0f2942,stroke:#38bdf8,color:#e0f2fe,rx:8,ry:8');
  push('  subgraph FW["Zero-Leak Privacy & Sizing"]');
  push('    direction TB');
  push('    A1["155+ Secret Tokens, JWTs, PEM & IPs -> Redacted"]:::fw');
  push('    A2["Pre-Flight Body Sizer (<=11,000 B + Recursive Bisection)"]:::fw');
  push('  end');
  push('  subgraph RT["Multi-Model Queue & Stage Router"]');
  push('    direction TB');
  push('    R1["Primary Reviewer Profile"]:::rt');
  push('    R2["Independent Verifier Profile"]:::rt');
  push('    R3["Parallel Model Compare & Failover Chain"]:::rt');
  push('  end');
  push('  subgraph AI["15 Supported Runtimes"]');
  push('    direction TB');
  push('    P1["Free Keyless: Pollinations.ai"]:::ai');
  push('    P2["OS-Encrypted BYOK: Gemini, OpenAI, Claude, Groq, DeepSeek, etc."]:::ai');
  push('    P3["Strict Air-Gap Offline: Ollama, LM Studio, llama.cpp, Jan.ai"]:::ai');
  push('  end');
  push('  subgraph SEC["7 Zero-Key Public Threat APIs (Zero Source Uploaded)"]');
  push('    direction TB');
  push('    Z1["OSV.dev + FIRST EPSS + CISA KEV + CVE.org"]:::pub');
  push('    Z2["Google deps.dev + OpenSSF Scorecard + DoH/RDAP/W3C"]:::pub');
  push('  end');
  push('  FW --> RT --> AI');
  push('  SEC --> RT');
  push('```', '', '---', '');

  // --- SECTION 11: CONFIGURATION (.codepulse.yml & RULES) ---
  push(`## ${L.sec12Title}`, '', S.configIntro, '');
  push('```yaml');
  push('version: 1');
  push('audit:');
  push('  default_mode: comprehensive');
  push('  audit_depth: deep');
  push('  max_tokens_per_job: 0');
  push('  max_file_size_kb: 512');
  push('  fail_on_severity: high');
  push('  exclude:');
  push('    - dist/**');
  push('    - node_modules/**');
  push('architecture:');
  push('  fail_on_cycles: true');
  push('  rules:');
  push('    - from: "apps/web/src/ui/**"');
  push('      disallow_import: "packages/core/src/db/**"');
  push('pr_review:');
  push('  auto_post_comments: false');
  push('  enable_pr_guarantee_receipt: true');
  push('  attribution: "Reviewed by CodePulse v3.4.5"');
  push('```', '');
  push('```yaml');
  push('# Custom zero-token .ast-rules/no-raw-innerhtml.yml');
  push('id: cp-custom-no-innerhtml-assignment');
  push('language: typescript');
  push('severity: high');
  push('category: security');
  push('message: "Avoid raw .innerHTML assignments; use textContent or sanitized helpers."');
  push('rule:');
  push('  pattern: "$EL.innerHTML = $VAL"');
  push('fix: "$EL.textContent = String($VAL)"');
  push('```', '', '---', '');

  // --- SECTION 12: CI/CD COOKBOOK ---
  push(`## ${L.sec13Title}`, '', S.cicdIntro, '');
  push('```yaml');
  push('# .github/workflows/codepulse.yml — GitHub Actions PR Gate + SARIF');
  push('name: CodePulse Security Gate');
  push('on:');
  push('  pull_request:');
  push('    branches: [main]');
  push('permissions:');
  push('  contents: read');
  push('  security-events: write');
  push('jobs:');
  push('  codepulse-audit:');
  push('    runs-on: ubuntu-latest');
  push('    steps:');
  push('      - uses: actions/checkout@v4');
  push('        with:');
  push('          fetch-depth: 0');
  push('      - uses: actions/setup-node@v4');
  push('        with:');
  push('          node-version: "22"');
  push('      - name: Run CodePulse Hybrid AST + SAST + SARIF');
  push('        run: npx -y @codepulse-oss/cli@3.4.5 scan --target branch_diff --mode comprehensive --format sarif --out codepulse.sarif --fail-on-blocker');
  push('        env:');
  push('          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}');
  push('      - name: Upload SARIF');
  push('        if: always()');
  push('        uses: github/codeql-action/upload-sarif@v3');
  push('        with:');
  push('          sarif_file: codepulse.sarif');
  push('```', '');
  push('```yaml');
  push('# GitLab CI Merge Request Gate (.gitlab-ci.yml)');
  push('codepulse_mr_audit:');
  push('  image: node:22-alpine');
  push('  stage: test');
  push('  script:');
  push('    - npx -y @codepulse-oss/cli@3.4.5 scan --target branch_diff --mode security --fail-on-blocker');
  push('    - npx -y @codepulse-oss/cli@3.4.5 retest');
  push('  rules:');
  push('    - if: $CI_PIPELINE_SOURCE == "merge_request_event"');
  push('```', '');
  push('```yaml');
  push('# Self-Hosted Docker Compose Workbench (compose.yml)');
  push('services:');
  push('  codepulse:');
  push('    image: ghcr.io/codepulse-oss/codepulse:v3.4.5');
  push('    restart: unless-stopped');
  push('    ports:');
  push('      - "127.0.0.1:4310:4310"');
  push('    environment:');
  push('      CODEPULSE_HOST: 0.0.0.0');
  push('      CODEPULSE_PORT: 4310');
  push('      CODEPULSE_AUTH_TOKEN: "${CODEPULSE_AUTH_TOKEN}"');
  push('    volumes:');
  push('      - codepulse_data:/data');
  push('      - ./:/workspace:ro');
  push('volumes:');
  push('  codepulse_data:');
  push('```', '', '---', '');

  // --- SECTION 13: BENCHMARKS & SELF-DOGFOODING ---
  push(`## ${L.sec17Title}`, '', S.benchIntro, '');
  push('| Suite | Command | Precision | Recall | F1 Score | Notes |');
  push('| --- | --- | ---: | ---: | ---: | --- |');
  push('| **Real-World Multi-Engine Corpus (71 Cases)** | `npm run benchmark:real` | **100.0%** | **97.7%** | **98.9%** | `0.0% FP` — SQL/RLS, PGlite replay, Z3 SMT bounds, Taint, OWASP LLM, Race/IDOR, FinOps, Go SQLi, ReDoS, N+1 & safe controls |');
  push('| **Public CVE & OWASP Juice Shop (28 Cases)** | `npm run benchmark:public` | 100.0% | 95.5% | 97.7% | `0.0% FP` (`92.7% F1` Fast / `97.7% F1` Comprehensive, `89%` token savings) across CWE-22/78/79/89/95/208/347/502/601/682/798/918/1321 |');
  push('| **AACR Context Evaluation (18 Cases)** | `npm run benchmark` | 91.7% | 100.0% | 95.7% | AST Blast Radius saves **94%** context tokens (`556` vs `9,563`) |');
  push('| **Latency & Cold CLI Suite (`tinybench`)** | `npm run benchmark:tinybench` | — | — | `< 15s` | Cold fast CLI scan (`8.6s`), AST index, SQL/PGlite replay & SAST regression timing |');
  push('');
  push('Running CodePulse across its own monorepo (`CodePulse Fixes CodePulse`) resolved critical/high self-findings cleanly (`0` critical findings open, `timingSafeEqual` in `entitlements.ts`, linear ReDoS/URL/HTML hardening, and non-root `USER node` / `USER codepulse` Docker images).', '', '---', '');

  // --- SECTION 14: TROUBLESHOOTING, SHORTCUTS & SOURCE BUILD ---
  push(`## ${L.sec18Title}`, '', S.faqIntro, '');
  push('| Issue / Shortcut | Solution / Behavior |');
  push('| --- | --- |');
  push('| `#authModal` / GitHub `401` | Local Bearer auth (`CODEPULSE_AUTH_REQUIRED`) is isolated from upstream Git `401` (`GITHUB_AUTH_REQUIRED`); click **Close** safely. |');
  push('| Corporate/Proxy TLS (`git push`) | Set `GIT_SSL_CAINFO` / `-c http.sslBackend=openssl` cleanly so Git validates against your CA bundle. |');
  push('| Playwright live Vitals skipped | Run `npm exec --workspace=apps/web -- playwright install chromium` or `npx @codepulse-oss/cli doctor`. |');
  push('| Air-Gap + Local Ollama | Keep `http://127.0.0.1:11434` (`ollama` / `lmstudio`); Strict Air-Gap allows loopback & RFC1918 LAN models. |');
  push('| Core Shortcuts | `Ctrl+K` Palette · `Ctrl+,` Settings · `Ctrl+1..8` Tabs · `Ctrl+Shift+Z` Zen · ``Ctrl+` `` Terminal · `j/k/d/f/t/w` Diff Nav |');
  push('');
  push('Full REST/SSE/WS endpoints, SQLite table schemas & deep CI guides live in the [**CodePulse Wiki**](https://github.com/codepulse-oss/CodePulse/wiki).', '', '---', '');

  // --- SECTION 15: MONOREPO, CONTRIBUTORS & GOVERNANCE ---
  push(`## ${L.sec19Title}`, '', S.contribIntro, '');
  push('| Workspace | License | Role |');
  push('| --- | --- | --- |');
  push('| `@codepulse-oss/core` | `AGPL-3.0-only` | 36-grammar WASM AST, PageRank, SAST, SQL/RLS, Taint, LLM Top 10, Race/IDOR, SEO/GEO, Passive DAST, Checkpoints & Receipts |');
  push('| `@codepulse-oss/github` | `AGPL-3.0-only` | 6 Git Forges adapters, Device Flow, PR comments, Check Runs & shallow public cloner |');
  push('| `@codepulse-oss/mcp` & `@codepulse-oss/cli` | `AGPL-3.0-only` | 63-tool full-parity MCP Server (`Stdio`/`HTTP`) & lazy-routed CLI |');
  push('| `@codepulse-oss/mcp-client-sdk` | `MIT` | Lightweight programmatic TypeScript client SDK |');
  push('| `@codepulse-oss/web` & `@codepulse-oss/desktop` | `AGPL-3.0-only` | Fastify SSE/WS Workbench (`9` locales, 20 themes, `@tanstack/table-core`) & sandboxed Electron Desktop app |');
  push('| `extensions/*` & `infra/*` | `AGPL-3.0-only` | VS Code / Open VSX (`stdio` LSP) & JetBrains extensions + Cloudflare telemetry & bot broker |');
  push('');
  push('- **Contributors (`Oldest -> Newest` via `.mailmap`):** View live in **Settings -> Credits & Contributors** or [`CONTRIBUTORS.md`](./CONTRIBUTORS.md).');
  push('- **Permissive OSS Attributions:** Audited cleanly in [`NOTICE`](./NOTICE). Security vulnerabilities: see [`SECURITY.md`](./SECURITY.md). Commercial licensing: [`COMMERCIAL-LICENSE.md`](./COMMERCIAL-LICENSE.md).');

  return lines.join('\n');
}

const isCheck = process.argv.includes('--check');
const stats = [];
for (const [lang, filename] of Object.entries(FILE_BY_LANG)) {
  const out = buildReadme(lang) + '\n';
  const targetPath = path.join(ROOT, filename);
  if (isCheck) {
    const onDisk = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
    if (onDisk !== out) {
      throw new Error(`README out of sync with scripts/build_readmes.mjs: ${filename}`);
    }
  } else {
    fs.writeFileSync(targetPath, out, 'utf8');
  }
  const fileLines = out.trimEnd().split('\n');
  const headings = fileLines.filter((l) => /^#{2,3}\s+/.test(l));
  const dupHeadings = headings.length - new Set(headings).size;

  const yamlBlocks = [...out.matchAll(/```ya?ml\r?\n([\s\S]*?)```/g)];
  for (let i = 0; i < yamlBlocks.length; i++) {
    yamlPkg?.parse(yamlBlocks[i][1]);
  }

  const mermaidGraphs = [...out.matchAll(/```mermaid\r?\n([\s\S]*?)```/g)].map((m) => m[1]);
  const badMermaid = mermaidGraphs.length !== 3 || mermaidGraphs.some((g) => !/^flowchart LR\b/m.test(g) || /flowchart TD\b/i.test(g));
  const hasCompetitorTable = ['CodeRabbit', 'SonarQube', 'Semgrep', 'Snyk', 'GitHub Copilot Code Review'].some((c) => out.includes(c));
  const hasForbiddenJargon = /Exhaustive Fortress|exhaustive_fortress|Golden Stack|Pre-Crime|God-mode|Wave [4567]|Agent-?[123]\b|الحصن الشامل|voidex|700k/i.test(out);
  const hasReleaseEndpointBadge =
    out.includes('docs/badges/release.json') && !out.includes('release.yml/badge.svg?event=push');
  const hasCobaltNpxBadge = out.includes('npx-%40codepulse--oss%2Fcli-0284c7');
  const has63Mcp = out.includes('63%20Tools') && !out.includes('57%20Tools') && !out.includes('52%20Tools') && !out.includes('18%20Tools');

  const numberedHeadings = fileLines
    .map((l) => l.match(/^##\s+(\d+)\.\s+(.*)$/))
    .filter(Boolean);
  const seqOk =
    numberedHeadings.length === 15 &&
    numberedHeadings.every((m, idx) => Number(m[1]) === idx + 1);
  const headingSlugs = new Set(fileLines.filter((l) => /^##\s+/.test(l)).map((l) => githubSlug(l.replace(/^##\s+/, ''))));
  const tocLinks = [...out.matchAll(/^- \[[^\]]+\]\(#([^)]+)\)/gm)].map((m) => m[1]);
  const badToc = tocLinks.length !== 15 || tocLinks.some((a) => !headingSlugs.has(a));
  let inFence = false;
  let badFence = false;
  for (const line of fileLines) {
    const tr = line.trim();
    if (tr.startsWith('```')) {
      if (!inFence) inFence = true;
      else if (tr !== '```') { badFence = true; break; }
      else inFence = false;
    }
  }
  if (inFence) badFence = true;

  if (
    fileLines.length < 400 ||
    fileLines.length > 1050 ||
    dupHeadings > 0 ||
    badMermaid ||
    !seqOk ||
    badToc ||
    badFence ||
    hasCompetitorTable ||
    hasForbiddenJargon ||
    !hasReleaseEndpointBadge ||
    !has63Mcp ||
    !hasCobaltNpxBadge
  ) {
    throw new Error(
      `README validation failed for ${filename}: ${JSON.stringify({
        lines: fileLines.length,
        dupHeadings,
        mermaidCount: mermaidGraphs.length,
        seqOk,
        badToc,
        badFence,
        hasCompetitorTable,
        hasForbiddenJargon,
        hasReleaseEndpointBadge,
        has63Mcp,
        hasCobaltNpxBadge
      })}`
    );
  }
  stats.push({ lang, filename, lines: fileLines.length, yamlBlocks: yamlBlocks.length, mermaidGraphs: mermaidGraphs.length });
}
console.log(JSON.stringify({ checked: isCheck, count: stats.length, stats }, null, 2));
