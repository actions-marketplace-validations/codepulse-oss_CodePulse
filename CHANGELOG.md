# Changelog

All notable changes to **CodePulse** are documented in this file.

## [3.4.5] - 2026-12-19

### Pollinations Free Fix, Fast-Fail on Fatal Errors & Accurate Stage Progress
- **Fixed `pollinations-free` `gpt-oss` HTTP 400 Cache Bug:** Automatically normalizes legacy/retired anonymous aliases (`gpt-oss`, `gpt-oss-20b`, `ovh-reasoning`) to the working `openai-fast` model (`normalizePollinationsModel`), removes `gpt-oss` from the default `pollinations-free` dropdown, sends `Cache-Control: no-cache` + a random `seed` to bypass Pollinations' stale CDN/server HTTP 400 error cache (`Invalid model or alias: "openai/gpt-6-luna:classic"`), retries once immediately on stale 400 alias responses, and routes keyed Pollinations API keys (`POLLINATIONS_API_KEY`) directly to `https://gen.pollinations.ai/v1/chat/completions` with zero `Bearer local` leak.
- **Eliminated 26-Minute Dead-Batch Retry Loops:** Added fatal-error fast-abort in `scanMainBranch` (`main-scanner.ts`) so non-retryable `401`/`403` auth errors abort AI discovery immediately and repeated `400`/`404` model/alias errors abort after 2 consecutive failures instead of sleeping 45s across dozens of slices.
- **Fixed Stage Stepper Progress Pill:** Updated Stage 2/3 discovery progress percentages (`46..60%`) and `renderLiveJobStepperBanner` (`virtual-list.ts`) so slice audits accurately highlight **`4. AI Audit`** instead of prematurely jumping to **`5. Cross-Check`**.

## [3.4.4] - 2026-12-19

### Restored Classic 15-Provider Architecture & Kept Saved Profile Deletion
- **Restored `v3.4.1` AI Providers Stack:** Reverted the 89-provider registry expansion, live catalog browser, `model-discovery.ts`, `provider-registry.ts`, `/api/ai/catalog`, `/api/ai/providers/models`, and `codepulse models` back to the proven, simple `v3.4.1` 15-provider architecture (`pollinations-free`, `gemini`, `openai`, `anthropic`, `groq`, `cerebras`, `deepseek`, `mistral`, `xai`, `together`, `github-models`, `openrouter`, `ollama`, `lmstudio`, `openai-compatible`) with curated model lists and `AI_PROVIDER_KEY_ENV`.
- **Kept Saved AI Profile Management:** Retained the visible `#savedAiProfilesList` cards under **Settings → AI Providers** with 1-click **Activate** and red **Delete** buttons (with confirmation dialog), synced `#deleteAiProfileBtn` state, removed the duplicate default option in `#launcherAiSelect`, and kept clean active-key reset when deleting the active profile.
- **Preserved Non-Provider Security & Engine Upgrades:** Kept the `ssrf-fetch.ts` response-body buffering fix, CodeQL hardening (`0` open alerts), Flight Recorder upgrades, `framework-detector`, `attack-surface-map`, `active-exploit-harness`, `llm-redteam-probe`, `codepulse engines`, and `codepulse pentest`.

## [3.4.3] - 2026-12-19

### AI Provider Fixes, Live Key-Backed Model Discovery & Profile Management
- **Fixed `openai` Routing & Keyless Provider Auth Isolation:** Restored `openai` to canonical `https://api.openai.com/v1` (`OPENAI_API_KEY`) and moved ChatGPT Codex to `openai_codex` (`OPENAI_CODEX_TOKEN`). Stopped assigning synthetic `apiKey: 'local'` or sending `Authorization: Bearer local` to remote keyless providers (`pollinations-free`, `llm7`), preserving the 46s free-tier pacer on anonymous Pollinations.
- **Zero Cross-Provider Key Contamination:** Replaced the legacy 15-entry `AI_PROVIDER_KEY_ENV` map with `getProviderKeyEnv()` covering all 86+ registered providers, scoped `CODEPULSE_AI_API_KEY` strictly to the active provider, and cleared stale generic keys when switching providers or deleting an active profile.
- **True Live Model Auto-Discovery Using Your Own Keys:** Wired `GET /api/ai/catalog` and `GET /api/settings/models` to pass all saved environment, profile, and active provider keys/`baseUrl`s into `discoverModels()`, added SHA-256 `keysFingerprint` cache invalidation so adding or changing a key immediately refreshes live catalogs, and added `POST /api/ai/providers/models` with live `live`/`fallback` source reporting.
- **Instant Cockpit UI Auto-Fetch & Zero Provider Clobbering:** Awaited catalog population before `loadSettings()` with full legacy alias preservation so saved providers never reset to `agnes`, added a **Fetch Models** button + debounced auto-fetch on provider change / API key paste / Base URL update, and surfaced explicit live vs fallback status directly beneath `#dialModel`.
- **Built-In Free Reliability Fallback (Pollinations -> LLM7):** Added a transparent Privacy-Firewall-protected fallback to keyless `LLM7.io` (`gemma4:31b` / `gpt-oss:20b`) whenever Pollinations' free endpoint returns its upstream `HTTP 400 Invalid model or alias` error, updated `LLM7.io` default free models, and stopped mislabeling `llm7` `pro` tier models as free.
- **Visible Saved AI Profile Deletion:** Added a live `#savedAiProfilesList` card list under **Settings → AI Providers** with 1-click **Activate** and red **Delete** buttons (with confirmation dialog) on every saved profile, synced `#deleteAiProfileBtn` enable/disable state, cleaned up active keys on deletion, and removed the duplicate default option in `#launcherAiSelect`.

## [3.4.2] - 2026-12-19

### Real-World Signal Quality, Framework Awareness & Executive Health Scoring
- **Smart Build-Artifact, Vendor & Minified-File Exclusion:** Automatically skips `_astro/`, `dist/`, `build/`, `.next/`, `.nuxt/`, `.svelte-kit/`, `out/`, `coverage/`, `vendor/`, `node_modules/`, `*.min.js`, `*.min.css`, content-hashed chunks, and high-density minified bundles by default (with opt-in `--include-build-artifacts`).
- **Canonical Rule Deduplication & Honest Verification Reporting:** Merges overlapping AST/SAST detections by `(path, lineRange, canonicalFamily/CWE)` into single findings with contributing sources, calibrates `CRITICAL`/`HIGH` blockers strictly to exploitable security/PII/crash risks, clearly separates `AI-Verified` from `Static Heuristic (Unverified)` when AI audits degrade, and renders dynamic `X/7` stage counts, deduplicated Mermaid blast-radius maps, and an **Executive Health Score**.
- **Framework-Aware Auditing & Expanded Engines:** Auto-detects `astro-source`, `astro-static-output`, `nextjs-app`, `nextjs-pages`, `vite-spa`, `express/node`, `vercel-serverless`, and `python` stacks; removes hardcoded brand text and cross-framework path assumptions; consolidates redirect-stub HTML warnings; parses static HTML `<script src>` / `vercel.json` entrypoints to prevent dead-code false positives; and expands RoPA PII, Core Web Vitals, RTL logical CSS, and rate-limit checks.
- **Passive DAST SPA-Fallback Hardening:** Added HTML-body SPA detection and tightened line-anchored patterns across `122` offline passive HTTP/header probes so catch-all SPA fallback responses never trigger false-positive secret-file alerts.

### Universal 89-Provider Registry, Live Model Discovery & Resilient Failover
- **Declarative 89-Provider Registry & Live Catalog:** Upgraded AI provider support to 89 built-in providers (`openai-compatible`, `anthropic-compatible`, `gemini-native`, `bedrock`, `ollama-native`) with concurrent `discoverModels()`, non-chat model filtering, 12-hour TTL caching (`--refresh-models`), strict alphabetical sorting (`A → Z`), instant fuzzy/substring search, and a dedicated **Free Models** section that strictly separates free/local models from paid gateways.
- **Smart Circuit Breaker & Multi-Provider Failover:** Immediately skips hard `401`/`402`/`403` auth/billing failures, retries and fails over cleanly on `429`/`503`, and sanitizes `422`/`400` payload rejections.

### 4-Layer Security Harness, MCP & AI Safety (`63` Full-Parity MCP Tools)
- **Expanded Multi-Language SAST, Offline Packs & Call-Graph Reachability:** Extended `@ast-grep/napi` + built-in crypto/mass-assignment rules, synced `52` RetireJS libraries, `122` passive Nuclei checks, `82` IaC rules, and `200+` secret signatures, added opt-in read-only `--verify-live-secrets` (Air-Gap blocked), weighted dependency CVEs by AST import reachability, unified SARIF engine orchestration (`opengrep`, `trufflehog`, `osv-scanner`, `trivy` with compromised `v0.69.4` `CVE-2026-33634` rejection), and added `codepulse engines status`.
- **Adversarial Defense Counsel Verifier & Attack-Chain Promotion:** Upgraded Stage 5 to 4-state verdicts (`CONFIRMED | PRIMITIVE | REFUTED | NEEDS_VALIDATION`), enforced a defense-in-depth severity ceiling, and promoted reachable 2-primitive chains to `critical` `CP-CHAIN-COMPOSED`.
- **Attack Surface Mapper, Scope-Locked Proof Harness & AI Security:** Added multi-framework route/auth/ownership/sink mapping (`buildAttackSurfaceMap`), fail-closed loopback/`--authorized` non-destructive proof probes (`codepulse pentest`), MCP configuration/poisoning scanner (`CP-MCP-01..06`), 5 benign LLM red-team canary probes, **6 new MCP tools (`57 → 63` total)**, and pinned all 6 GitHub Actions workflows to exact 40-char commit SHAs.

### Flight Recorder Full Observability & Real-Time Anomaly Engine
- **Worker-Thread Forwarding & Scan Progress Telemetry:** Forwarded `scan-worker.ts` Flight Recorder entries to the host SSE buffer, logged deduplicated mid-scan `progressEvent` milestones and job transitions, preserved accurate client timestamps with secret-input redaction, and hooked `window.onerror`, `unhandledrejection`, and failed/aborted `fetch()` calls.
- **Self-Diagnostic `FlightAnomalyDetector` & Polling Cleanup:** Hydrates up to `400` recent disk log lines on startup, continuously detects UI/desktop crashes, HTTP `>= 400` / slow routes, duplicate request bursts, engine degradation, stalled scans, rate-limit/auth failures, high RSS, and event-loop lag, surfaces a **System Health & Self-Diagnosis Banner** with 1-click **Copy Issue Report**, bundles `anomalies.json` & `health-snapshot.json` in `diagnostics.zip`, and deduplicates redundant `/api/graph` and `/api/health` refreshes.

### Verification
- **`npm audit` & `npm audit --omit=dev`:** **0 vulnerabilities** (`semver` override updated).
- **Benchmarks:** `benchmark:public` (**100.0% Precision / 92.7% F1 fast / 95.2% F1 comprehensive / 0 FP**), `benchmark:real` (`71` cases: **97.7% Precision / 97.7% Recall / 97.7% F1 / 2.3% FP**).
- **Suites:** All workspace builds, typechecks, unit tests, 6/6 Playwright E2E specs, and Electron smoke test passed.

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
