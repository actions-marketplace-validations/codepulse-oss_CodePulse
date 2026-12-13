/**
 * CodePulse SQLite Schema (compatible with Node 24 native `node:sqlite`).
 * Covers: repos, jobs, slices, ast_nodes, ast_edges, file_index_cache,
 * findings, patch_attempts, output_rules, settings, pr_threads.
 */
export const SQLITE_SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 10000;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS repos (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  local_path TEXT,
  github_owner TEXT,
  github_repo TEXT,
  default_branch TEXT NOT NULL DEFAULT 'main',
  auth_mode TEXT NOT NULL DEFAULT 'local',
  source_type TEXT NOT NULL DEFAULT 'local',
  is_owned_by_user INTEGER NOT NULL DEFAULT 1,
  provider_url TEXT,
  autofix_enabled INTEGER NOT NULL DEFAULT 0,
  last_indexed_sha TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  mode TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  progress INTEGER NOT NULL DEFAULT 0,
  current_step TEXT,
  base_ref TEXT,
  head_ref TEXT,
  pr_number INTEGER,
  verdict TEXT,
  merge_gate_passed INTEGER,
  summary TEXT,
  result_json TEXT,
  tokens_used INTEGER NOT NULL DEFAULT 0,
  estimated_cost_usd REAL NOT NULL DEFAULT 0,
  error_message TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_jobs_repo_status ON jobs(repo_id, status);
CREATE INDEX IF NOT EXISTS idx_jobs_repo_created ON jobs(repo_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_created_at ON jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS slices (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  job_id TEXT REFERENCES jobs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  files_json TEXT NOT NULL,
  tree_sha TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  risk_score REAL NOT NULL DEFAULT 0,
  summary TEXT,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_slices_repo ON slices(repo_id, status);

CREATE TABLE IF NOT EXISTS file_index_cache (
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  file TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  language TEXT NOT NULL,
  indexed_at TEXT NOT NULL,
  PRIMARY KEY (repo_id, file)
);

CREATE TABLE IF NOT EXISTS ast_nodes (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  file TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  qualified_name TEXT NOT NULL,
  line_start INTEGER NOT NULL,
  line_end INTEGER NOT NULL,
  signature TEXT,
  language TEXT NOT NULL,
  cyclomatic_complexity INTEGER NOT NULL DEFAULT 1,
  cognitive_complexity INTEGER NOT NULL DEFAULT 0,
  line_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ast_nodes_repo_file ON ast_nodes(repo_id, file);
CREATE INDEX IF NOT EXISTS idx_ast_nodes_repo_name ON ast_nodes(repo_id, name);

CREATE TABLE IF NOT EXISTS ast_edges (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  source_node_id TEXT NOT NULL REFERENCES ast_nodes(id) ON DELETE CASCADE,
  target_name TEXT NOT NULL,
  target_node_id TEXT,
  kind TEXT NOT NULL,
  file TEXT NOT NULL,
  line INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ast_edges_repo_target ON ast_edges(repo_id, target_name);
CREATE INDEX IF NOT EXISTS idx_ast_edges_repo_file ON ast_edges(repo_id, file);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  severity TEXT NOT NULL,
  tier TEXT,
  confidence REAL NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  file TEXT NOT NULL,
  line_start INTEGER NOT NULL,
  line_end INTEGER NOT NULL,
  symbol TEXT,
  source TEXT NOT NULL,
  rule_id TEXT,
  blast_radius_json TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  patch_suggestion TEXT,
  evidence TEXT,
  debate_json TEXT,
  metadata_json TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_job ON findings(job_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_repo_status ON findings(repo_id, status);

CREATE TABLE IF NOT EXISTS patch_attempts (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  worktree_path TEXT NOT NULL,
  branch_name TEXT NOT NULL,
  diff_patch TEXT NOT NULL,
  checks_passed INTEGER NOT NULL DEFAULT 0,
  checks_output TEXT,
  status TEXT NOT NULL DEFAULT 'uncertain',
  pr_url TEXT,
  created_at TEXT NOT NULL,
  revalidated_at TEXT
);

CREATE TABLE IF NOT EXISTS output_rules (
  id TEXT PRIMARY KEY,
  repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE,
  export_dir TEXT NOT NULL,
  filename_template TEXT NOT NULL DEFAULT '{repo}-{branch}-{date}-{mode}.md',
  auto_save INTEGER NOT NULL DEFAULT 0,
  post_github_comments INTEGER NOT NULL DEFAULT 1,
  comment_policy TEXT NOT NULL DEFAULT 'update_summary',
  min_severity TEXT NOT NULL DEFAULT 'low',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pr_threads (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  pr_number INTEGER NOT NULL,
  github_comment_id TEXT,
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  finding_id TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  last_commit_sha TEXT,
  round_number INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pr_threads_repo_pr ON pr_threads(repo_id, pr_number);

CREATE TABLE IF NOT EXISTS pulse_history (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
  pulse_score INTEGER NOT NULL,
  critical_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  medium_count INTEGER NOT NULL DEFAULT 0,
  low_count INTEGER NOT NULL DEFAULT 0,
  total_findings INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pulse_history_repo ON pulse_history(repo_id, created_at);

CREATE TABLE IF NOT EXISTS repo_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_group_members (
  group_id TEXT NOT NULL REFERENCES repo_groups(id) ON DELETE CASCADE,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'service',
  PRIMARY KEY (group_id, repo_id)
);

CREATE TABLE IF NOT EXISTS seo_geo_runs (
  id TEXT PRIMARY KEY,
  repo_id TEXT REFERENCES repos(id) ON DELETE SET NULL,
  url TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'live',
  seo_score INTEGER NOT NULL DEFAULT 0,
  geo_score INTEGER NOT NULL DEFAULT 0,
  vitals_score INTEGER NOT NULL DEFAULT 0,
  a11y_score INTEGER NOT NULL DEFAULT 0,
  desktop_lcp_ms REAL,
  mobile_lcp_ms REAL,
  desktop_cls REAL,
  mobile_cls REAL,
  result_json TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_seo_geo_runs_created ON seo_geo_runs(created_at DESC);

CREATE TABLE IF NOT EXISTS repo_schedules (
  repo_id TEXT PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
  watch_enabled INTEGER NOT NULL DEFAULT 0,
  interval_minutes INTEGER NOT NULL DEFAULT 0,
  cron_expr TEXT,
  paused INTEGER NOT NULL DEFAULT 0,
  last_run_at TEXT,
  next_run_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
  mode TEXT NOT NULL,
  audit_depth TEXT NOT NULL DEFAULT 'standard',
  chunk_key TEXT NOT NULL,
  file_path TEXT NOT NULL,
  start_line INTEGER NOT NULL DEFAULT 1,
  end_line INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'completed',
  findings_json TEXT NOT NULL,
  tokens_used INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  UNIQUE (repo_id, mode, audit_depth, chunk_key)
);

CREATE INDEX IF NOT EXISTS idx_scan_checkpoints_lookup ON scan_checkpoints(repo_id, mode, audit_depth);

CREATE TABLE IF NOT EXISTS api_cache (
  cache_key TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_cache_key_exp ON api_cache(cache_key, expires_at);

CREATE TABLE IF NOT EXISTS pr_review_checkpoints (
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  pr_number INTEGER NOT NULL,
  base_ref TEXT NOT NULL,
  last_reviewed_head_sha TEXT NOT NULL,
  last_reviewed_job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
  reviewed_commits_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (repo_id, pr_number)
);

CREATE INDEX IF NOT EXISTS idx_pr_review_checkpoints_repo ON pr_review_checkpoints(repo_id, pr_number);

CREATE TABLE IF NOT EXISTS pr_rule_feedback (
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  thumbs_up INTEGER NOT NULL DEFAULT 0,
  thumbs_down INTEGER NOT NULL DEFAULT 0,
  fp_reports INTEGER NOT NULL DEFAULT 0,
  ignore_reports INTEGER NOT NULL DEFAULT 0,
  suppression_weight REAL NOT NULL DEFAULT 0,
  auto_demoted INTEGER NOT NULL DEFAULT 0,
  last_signal TEXT NOT NULL,
  last_actor TEXT,
  last_note TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (repo_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_pr_rule_feedback_repo ON pr_rule_feedback(repo_id, auto_demoted);

CREATE TABLE IF NOT EXISTS policy_override_audit_log (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL,
  repo_id TEXT,
  job_id TEXT,
  finding_id TEXT,
  actor TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_policy_override_no_update
BEFORE UPDATE ON policy_override_audit_log
BEGIN
  SELECT RAISE(ABORT, 'policy_override_audit_log is immutable: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_policy_override_no_delete
BEFORE DELETE ON policy_override_audit_log
BEGIN
  SELECT RAISE(ABORT, 'policy_override_audit_log is immutable: DELETE forbidden');
END;

CREATE INDEX IF NOT EXISTS idx_policy_override_seq ON policy_override_audit_log(seq DESC);
`;
