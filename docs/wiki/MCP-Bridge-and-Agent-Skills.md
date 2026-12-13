# MCP Bridge & Modular Agent Skills (`v3.4.0`)

CodePulse pairs bi-directionally with Antigravity, Claude Code, Codex, Cursor, Windsurf, OpenCode, and Gemini CLI with **full 57-tool REST parity & stdio LSP** so coding agents wait cleanly for scan results, run parallel multi-model comparisons, inspect dependency callers, verify tests/runtime, manage rules & repos, fix issues, and revalidate patches until `merge_gate.passed === true`.

## MCP Tools Exposed (`57` Tools)
1. `start_scan` (supports `local_uncommitted`, `branch_diff`, `pr`, `main_full`, `directory`, modes incl. `comprehensive`, `test-suite`, `ultrareview`, and `auditDepth: "quick" | "standard" | "deep"`)
2. `wait_for_scan` (event-driven blocker — zero polling!)
3. `get_scan_result` (returns verified findings with `file:line`, `blast_radius`, `reachability`, `call_path`, `compliance_tags`, `architectureSplitPlan`, and `patch_suggestion`)
4. `revalidate_findings` (promotes fixes from `open`/`still_open` -> `verified_fixed`)
5. `scan_main_branch` (resumable SHA + SQLite `scan_checkpoints` full-repo audit)
6. `generate_docs`
7. `get_blast_radius`
8. `run_sast`
9. `propose_autofix` (opt-in isolated git worktree fix + patch fix-review guard)
10. `export_markdown`
11. `generate_unit_tests` (Vitest, Jest, Node `node:test`, Pytest, Go `testing` scaffold + optional write to disk)
12. `find_circular_deps`
13. `detect_layer_violations`
14. `get_symbol_call_hierarchy`
15. `generate_sbom` (CycloneDX v1.5 / SPDX JSON)
16. `get_repo_pagerank_map`
17. `find_hotspots` (Cyclomatic & Cognitive AST hotspots)
18. `verify_runtime_and_tests` (Ephemeral Runtime Verification Loop, Diff-Aware Selective Retest, & PR Guarantee Receipt!)
19. `list_repos`
20. `connect_repo`
21. `remove_repo`
22. `list_pull_requests`
23. `post_pr_review`
24. `create_fix_pr` (`humanConfirmed: true` safeguard)
25. `list_jobs`
26. `get_job_status`
27. `cancel_job`
28. `retry_job`
29. `compare_models_scan` (Parallel multi-profile comparison)
30. `list_ai_profiles` (Masked metadata only; never exposes API keys)
31. `switch_ai_profile`
32. `get_settings`
33. `update_settings`
34. `update_finding_status`
35. `draft_pr_feedback`
36. `export_sarif`
37. `export_pr_receipt`
38. `get_compressed_context`
39. `get_seo_geo_vitals`
40. `get_security_trends`
41. `simulate_blast_radius`
42. `run_terminal_command` (Strict binary allowlist)
43. `get_rules`
44. `update_rules`
45. `preflight_edit_guard`
46. `verify_agent_patch`
47. `sync_repo_constitution`
48. `prove_finding_and_fix`
49. `analyze_behavioral_diff`
50. `run_pre_pr_check`
51. `get_module_brain`
52. `record_architecture_decision`
53. `codepulse_cross_layer_audit`
54. `codepulse_replay_migration`
55. `codepulse_correlate_incident`
56. `codepulse_check_constitution`
57. `codepulse_export_diagnostics`

## Local Desktop (`--stdio`) vs Docker/Cloud (`/mcp`)
- **Local Workstation (`npx -y @codepulse-oss/cli install`):**
  ```json
  { "mcpServers": { "codepulse": { "command": "npx", "args": ["-y", "@codepulse-oss/cli", "mcp", "--stdio"] } } }
  ```
- **Docker / Remote Server (Streamable HTTP `/mcp`):**
  Open **Agent Bridge (MCP) → Copy /mcp HTTP Config** or point any HTTP MCP client to `https://your-host/mcp` with `Authorization: Bearer <CODEPULSE_AUTH_TOKEN>`.

## 3 Modular Skills
- `skills/codepulse/SKILL.md`: Closed-loop scan → fix → revalidate gate workflow
- `skills/codepulse-security/SKILL.md`: Deep OWASP, OSV CVE, RBAC/CSRF & Cross-Layer Radar audit playbooks
- `skills/codepulse-architecture/SKILL.md`: Blast-radius analysis, `ARCHITECTURE.md` & offline Mermaid diagrams
