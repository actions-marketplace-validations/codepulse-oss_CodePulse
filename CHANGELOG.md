# Changelog

All notable changes to **CodePulse** are documented in this file.

## [3.4.1] - 2026-12-14

### Cockpit UI Stabilization & Ambient Visual Engines
- **Zero-Interference 1st-Click Modal & Popover Manager (`modal-manager.ts`):** Unified all 17 `<dialog>` modals under `safeShowModal`, `safeCloseModal`, `safeConfirmDialog`, and `safePromptDialog`, atomically dismissing Top-Layer `dropdown-portal`, `custom-select`, and `cp-tooltip` overlays on `pointerdown` outside without swallowing clicks intended for `#settingsBtn` or topbar actions.
- **Frameless Hit-Testing & OKLCH Persistence:** Hardened `-webkit-app-region: no-drag` stacking on Windows frameless titlebars, preserved saved custom OKLCH palettes cleanly across `loadSettings()`, replaced blocking `window.confirm()` / `window.prompt()` calls with non-blocking themed dialogs, and synced dynamic app version labels everywhere.
- **20-Theme Retina 2D Canvas Ambient Engine (`ambient-particles.ts`):** Replaced faint uniform particle dots with a crisp hardware-scaled Canvas 2D engine (`pink/blush/rose` rotating 5-petal blossoms, `emerald/forest` falling matrix glyphs, `tokyo/synthwave/dracula/catppuccin` cyber constellations, `amber/gruvbox` rising embers, `ocean` bubbles, `nord` arctic crystals, `crimson` ruby shards, `obsidian/slate/contrast` starfield + shooting star, and `light/paper/solarized` origami links) that respects explicit user toggles even when OS `prefers-reduced-motion` is active.

### Security, Supply Chain & Release Hygiene
- **Zero Vulnerabilities (`0` Dev + `0` Prod CVEs):** Removed `promptfoo` from workspace `devDependencies`, updated `@dicebear/collection`, `electron-builder`, and transitive archive/glob dependencies via root `overrides` so both `npm audit` and `npm audit --omit=dev` report **0 vulnerabilities**.
- **CodeQL Hardening Across Core, UI, Updater & Workflows:** Eliminated all 35 open CodeQL code-scanning alerts at their root causes (`parse5` SVG AST sanitization in HTML exports, `DOMParser` / linear tag parsing in update notes, `safeFetchWithSsrfPinning` DNS-pinned Passive DAST probes, `startsWith` containment checks on atomic/snapshot file operations, SHA-256 ID digests, linear regex pre-screening, strict literal command allowlists, and `env:` workflow parameter binding).
- **Automated Air-Gap Release Bundle & Registry Sync:** Wired `CodePulse-AirGap-Bundle-3.4.1.zip`, synchronized `server.json` (`57 full-parity MCP tools`), and verified multi-OS desktop packaging, VirusTotal reporting, and Playwright E2E coverage.

## [3.4.0] - 2026-12-13

### Cross-Layer Engine, Formal Proofs & Domain Scanners
- **Cross-Layer Policy-to-Code & Contract Oracle:** Validates RBAC and security policies (`YAML`/`JSON`/`MD`), OpenAPI & GraphQL schema diffs (`@apidevtools/swagger-parser`, `@graphql-inspector/core`), and GDPR/PDPL RoPA data-inventory compliance directly against codebase routes and database access.
- **Live Ephemeral Exploit Prover & PGlite SQL Migration Replay:** Reproduces exploitable findings in isolated Git worktrees (`EXPLOITED -> BLOCKED`) and replays PostgreSQL/Supabase/Drizzle/Prisma migrations inside real embedded WASM PostgreSQL (`@electric-sql/pglite`), including `(text, uuid)` / `(uuid, text)` Supabase `auth.uid()` compatibility.
- **New Specialized Security & Efficiency Analyzers:** Added FinOps & GPU usage checks (`CP-FIN-*`), CI/CD pipeline & OWASP CI/CD checks, iOS `Info.plist`/Android Manifest auditing, CSS specificity/nesting checks (`postcss`), HTTP header checks, Supply-Chain typosquatting checks (`fastest-levenshtein`), Test Coverage Priority scoring, Flaky Test Detective, and Closed-Loop Coverage synthesis.
- **Monorepo Workspace Graph & Worktree Auto-Split:** Supports npm, pnpm, Cargo, Go workspaces, and `.gitmodules` dependency graphs (`repo_groups`) plus isolated worktree module splitting.

### PR Automation, Enterprise Governance, CLI, MCP & Cockpit UI
- **High-Signal PR Feedback & Slash Commands:** Supports Quiet PR review mode, structured `30+`-file PR walkthroughs, Mermaid `sequenceDiagram`, `/describe`, `/checks`, `/ask`, `/similar_issue`, `/update_changelog` bot commands, reaction/reply rule feedback tuning, stacked PR resolution, and SHA-verified auto-resolve.
- **Team Cockpit, Ed25519 Signed Licenses & Offline Bundles:** Added `jose` Ed25519 offline license verification, OIDC team authentication, immutable `policy_override_audit_log`, Hugging Face resumable range downloads, and self-contained Air-Gap bundles (`scripts/build-airgap-bundle.mjs` / `codepulse airgap-bundle export`).
- **57 Full-Parity MCP Tools, Lazy CLI & Stdio LSP:** Modularized CLI (`args.ts` + lazy command router, `--depth quick|standard|deep`, `correlate`, `lsp`, `replay`, `license`, `airgap-bundle`, `showcase`) and added 5 new MCP tools (`57` total), plus a `vscode-languageserver` stdio server (`extensions/vscode-codepulse`).
- **Cockpit UI Upgrades & Accurate Pre-Flight Estimation:** Integrated `@tanstack/table-core` findings table with `shiki` code highlighting, `cronstrue` human-readable schedule previews, Pull Requests triage view, Security & Policy Radar + Incident Correlator, Live Activity Flight Recorder SSE drawer, separate semantic slices vs AI request batches in Pre-Flight estimation, partial-coverage slice tracking, and reserved Verifier budget guarantees.

### Verification & Release Readiness
- **71-Case Real-World Benchmark (`npm run benchmark:real`):** **100.0% Precision**, **97.7% Recall**, **98.9% F1**, **0.0% False Positives**; **28-Case Public CVE Benchmark:** **100.0% Precision**, **95.5% Recall**, **97.7% F1**; plus `tinybench` latency regression checks (`< 15s` cold fast CLI scan).
- **Zero Audit CVEs & Windows Stability:** `npm audit --omit=dev` passes with **0 vulnerabilities**, Electron utility workers enforce `--liftoff-only`, and desktop packaging excludes unused native binaries and downloaded weights.

## [3.3.2] - 2026-12-08

### Security & Supply-Chain Hardening
- **Zero Dev/Runtime Audit Vulnerabilities (`0` CVEs):** Replaced `exceljs` with a dependency-free OOXML `.xlsx` exporter built on `fflate`, enforcing strict XML 1.0 illegal control-character stripping, XML entity escaping, 32,767-character cell bounds, and spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **SSRF, Passive DAST & Browser Safety:** Enforced DNS-pinning SSRF guards with `undici`, read-only Passive DAST + Playwright accessibility auditing (`@axe-core/playwright`), and `dompurify` HTML sanitization across exported reports and Markdown previews.
- **Air-Gap & Signing Integrity:** Added SPDX license satisfiability (`spdx-satisfies`), Ajv schema validation, Sigstore bundle verification helpers, `isomorphic-git` offline worktree guarantees, and strictly opt-in local WASM/WebLLM execution with zero bundled model weights.

### Engine, Formal Proofs & Analysis Accuracy
- **Real-World Benchmark (`61` Cases):** Reached **100.0% Precision**, **97.4% Recall**, **98.7% F1**, and **0.0% False Positives** on `npm run benchmark:real`.
- **AST-to-Z3 SMT Verification (`z3-solver`):** Translates arithmetic bounds, signed comparisons, authentication guards, and array bounds checks from Tree-sitter ASTs into formal SMT constraints.
- **SQL, API & Static Linting Precision:** Combined `@libpg-query/parser` SQL/RLS AST analysis, `@stoplight/spectral-core` OpenAPI checks, `graphql` schema validation, `oxc-resolver` TS alias resolution, `@ast-grep/napi` structural matching, `oxlint` fast JS/TS checks, `@zxcvbn-ts/core` weak-credential screening, and `magic-string` + `prettier` patch formatting.
- **Graph & Semantic Indexing:** Added `graphology` + Louvain community clustering alongside `sqlite-vec` vector indexing and optional `@huggingface/transformers` local WASM embeddings.

### Desktop, UI & Packaging Reliability
- **Complete Desktop Native/WASM Runtime Staging:** Staged `@ast-grep/napi`, `oxlint` (with platform native binding), `@huggingface/transformers` (with pruned `onnxruntime-web` WASM and strict exclusion of `onnxruntime-node`/`sharp`/`@types`), `oxc-resolver`, `@libpg-query/parser`, `sqlite-vec`, `z3-solver`, `@parcel/watcher`, `@resvg/resvg-js`, and `prettier` (`standalone` + CommonJS/ESM plugins), with ASAR unpacking for native binaries and linters.
- **Desktop Worker V8 Stability:** Aligned Electron `utilityProcess.fork` and test workers on `--liftoff-only` to eliminate TurboFan WASM Zone memory pressure on Windows.
- **Cockpit Analytics & Visual Exporters:** Added Apache ECharts Treemap, Sunburst, and Sankey views, fuzzy diff/trend search (`@leeoniya/ufuzzy`, `diff`, `microdiff`), OKLCH color contrast telemetry (`culori`), Satori + `@resvg/resvg-js` Scorecard PNG exports (LTR & Arabic RTL), and SHA-256 Compliance Evidence `.zip` packs.
- **Monorepo Alignment:** Aligned workspace packages, extensions, and Cloudflare worker (`@codepulse/telemetry-worker`) to `3.3.2`.

## [3.3.1] - 2026-12-01

### Added
- Pre-Edit AI Guardrail (`<185ms` warm), `.codepulse/constitution.yml` compiler, and 1-click agent hooks (`Claude Code`, `Cursor`, `Windsurf`, `Antigravity`).
- TypeScript Compiler API path alias resolution, 4-hop parameter-aware cross-file taint tracking, Graph Delta broken-caller detection, SQL/Prisma/Drizzle migration replay, and `.env` parity verification.
- Adversarial `Red -> Green` worktree proof, Anti-Slopsquatting Shield, SQLite FTS5 Project Brain, `<15ms` file watch daemon, 52 full-parity MCP tools, and SHA-256-verified unsigned Windows auto-updater downloads.

## [3.3.0] - 2026-11-24

### Added
- Reorganized 9-section Studio Settings, genuine sidebar alert badges, persistent `Auto-Review PRs` toggle, smooth Cockpit drawer/modal transitions, real CC0 studio `.mp3` notification sounds, and 9 complete languages (`EN, AR RTL, ES, FR, DE, ZH, JA, PT, KO`).
