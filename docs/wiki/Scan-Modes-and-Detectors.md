# Scan Modes & Exact Vulnerability Detectors

## Scan Modes

| Mode | Purpose | AI Tokens | Pipelines Executed |
| --- | --- | --- | --- |
| **`comprehensive`** *(Deep Multi-Pass)* | Complete **Full Spectrum Audit** (`--depth deep`) | Adaptive (Dynamic Auto) | Overlapping `[Lnnn]` Line-Window Chunking (zero 10k cutoff) -> Two-Pass Discovery -> Cross-Module Synthesis -> Batched Verifier (reserved budget) -> Bug Variant Hunter -> Unified Test Suite + SQLite `scan_checkpoints` |
| **`test-suite`** | Automated Test Suite & Untested Risk Map Audit | **0**–Low | Discovers unit/integration suites (`CP-TEST-GAP`), verifies assertions/flakiness, and runs Diff-Aware Selective Retest |
| **`ultrareview`** *(Agentic)* | Deep autonomous multi-turn verification | Med–High | Up to 5 read-only tool-use turns (`read_file_lines`, `get_symbol_definition`, `find_callers`, `inspect_db_schema`, `get_git_history`) + Independent Verification |
| **`debate`** *(Default PR)* | Balanced precision with false-positive defense | Medium | AST Blast Radius & Reachability + Smart Cohesive Bundles + SAST + Extended Suite + Two-Persona Debate (`Finder` vs. `Skeptic` + Judge) + Position-Drift Validator |
| **`adversarial`** | Exploits, race conditions & financial edge cases | Med–High | Red-team hostile payload, TOCTOU concurrency, and fail-open passes across caller slices |
| **`security`** | Deep OWASP, auth, secrets & CVE hunting | Low–Med | SAST + External Semgrep/Gitleaks/tsc + Cross-Layer Contract Radar + OSV CVEs + AI Verification |
| **`seo-geo`** | Web search & AI visibility audit | 0–Low | Technical SEO (`CP-SEO-*`) + GEO AI Search Visibility (`CP-GEO-*`) + `seoScore` & `geoScore` |
| **`deep`** | Thorough architectural & cross-module pass | High | Multi-pass AST bundle analysis + Cross-Layer Drift Radar + OSV + Position Validation |
| **`main_full`** | Whole-repository default branch audit | Scalable | SHA-cached `(AI-audited)` Semantic Feature Slices + Dynamic Sub-Batches + Stage 3 Synthesis + Stage 4 Independent Verifier + Pulse Score Trends |
| **`fast`** | Instant PR & pre-commit safety gate | **0** | Incremental Tree-sitter AST Blast Radius + Built-in Multi-Language SAST + Team Memory Filter |
| **`docs`** | Architectural documentation studio | Low | AST-grounded `ARCHITECTURE.md`, `SEQUENCE_FLOW.md`, `API_CATALOG.md`, `DATABASE_ERD.md`, `RBAC_MATRIX.md` + interactive Mermaid diagrams |

---

## Complete Detector Families

1. **Multi-Language Deterministic SAST (`CP-SEC`, `CP-SQL`, `CP-XSS`, `CP-AUTH`, `CP-FIN`, `CP-CONC`, `CP-NPE`, `CP-CMD`):**
   - Exposed API keys, template SQL injection, PostgREST `.or()` filter injection, XSS/RCE sinks, fail-open auth & unverified `jwt.decode()`, floating-point money precision drift, non-atomic state updates, shell injection.
2. **Zero-Token Dependency CVE Scanner (`OSV-*`):**
   - Audits `package.json`, `requirements.txt`, `Cargo.toml`, and `go.mod` via `osv.dev` with graceful offline fallback.
3. **Cross-Layer Contract & Drift Radar (`CP-DRIFT-*`):**
   - Compares SQL/Prisma schemas against TypeScript interfaces, flags unguarded mutating routes, and catches broken frontend-to-backend route/method contracts.
4. **Performance & N+1 (`CP-PERF-*`):**
   - `await` DB/HTTP calls inside `.map()` loops, unbounded `SELECT *` without `WHERE`/`LIMIT`, React `useEffect` listeners missing cleanup, server `fetch()` without `AbortSignal` timeouts.
5. **Reliability & Error Handling (`CP-REL-*`):**
   - Empty `catch {}` blocks swallowing failures, fail-open `|| true` / `?? true` authorization guards, non-constant-time secret comparisons (`===`).
6. **Accessibility (`CP-A11Y-*`):**
   - `<img>` without `alt`, clickable `<div>`/`<span>` without keyboard/ARIA semantics, unlabelled `<input>` controls, `<html>` without `lang`.
7. **Environment, Docker & GitHub Workflows (`CP-ENV-*`, `CP-IAC-*`):**
   - Client-exposed `NEXT_PUBLIC_*`/`VITE_*` secret variable names, permissive `CORS *` with credentials, undocumented `process.env` keys, root Dockerfiles / `:latest` base images, `curl | bash`, and workflow `write-all` / unsafe script interpolations.
8. **Technical SEO & GEO AI Visibility (`CP-SEO-*`, `CP-GEO-*`):**
   - See [SEO & GEO Auditing](./SEO-and-GEO-Auditing).
9. **Dead Code & i18n/RTL Hygiene (`CP-DEAD-*`, `CP-I18N-*`):**
   - Broken relative imports, `debugger;`, unreachable statements after `return`/`throw`, physical CSS directional properties inside RTL stylesheets, missing translation keys.
