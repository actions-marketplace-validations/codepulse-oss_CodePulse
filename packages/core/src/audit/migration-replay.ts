import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { format as formatSql } from 'sql-formatter';
import { mapSeverityToTier, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { runCommand } from '../utils/process.js';

export interface MigrationTableState {
  table: string;
  columns: Map<string, string>; // colName -> type hint
  rlsEnabled: boolean;
  policyCount: number;
  droppedColumns: Set<string>;
  lastModifiedFile: string;
  lastModifiedLine: number;
}

export interface MigrationReplayResult {
  migrationsReplayed: number;
  pgliteExecuted?: boolean;
  tables: Record<string, { columns: string[]; rlsEnabled: boolean; policyCount: number; droppedColumns: string[] }>;
  findings: ReviewFinding[];
}

function makeMigrationId(seed: string): string {
  return `mig-${crypto.createHash('sha1').update(seed).digest('hex').slice(0, 10)}`;
}

function formatPgSafe(rawSql: string): string {
  try {
    return formatSql(rawSql, { language: 'postgresql', tabWidth: 2 });
  } catch {
    return rawSql.trim();
  }
}

function buildExpandContractGuidance(table: string, oldCol: string, newCol?: string): string {
  if (newCol) {
    return formatPgSafe(
      `-- Phase 1 (Expand, release N): add column & dual-write\nSET lock_timeout = '2s';\nALTER TABLE ${table} ADD COLUMN IF NOT EXISTS ${newCol} TEXT;\n-- Backfill in small batches, then deploy app reading ${newCol} before dropping ${oldCol} in release N+1:\nALTER TABLE ${table} DROP COLUMN IF EXISTS ${oldCol};`
    );
  }
  return formatPgSafe(
    `-- Safe zero-downtime sequence:\n-- Release N: deploy app ignoring "${table}.${oldCol}"\n-- Release N+1:\nSET lock_timeout = '2s';\nALTER TABLE ${table} DROP COLUMN IF EXISTS ${oldCol};`
  );
}

/**
 * Ephemeral in-memory PostgreSQL (`@electric-sql/pglite` WASM, lazy-loaded) replay:
 * - Executes SQL migrations sequentially to catch syntax/type/order failures cleanly
 * - Simulates a non-superuser role + `request.jwt.claims` to detect cross-tenant RLS leaks live
 * - Always closes PGlite WASM cleanly in `finally`
 */
async function replaySqlMigrationsInPglite(
  sqlFiles: Array<{ rel: string; content: string }>,
  findings: ReviewFinding[]
): Promise<{ executed: boolean }> {
  if (sqlFiles.length === 0) return { executed: false };
  let pg: { exec: (sql: string) => Promise<unknown>; query: <T = Record<string, unknown>>(sql: string) => Promise<{ rows: T[] }>; close: () => Promise<void> } | null = null;
  try {
    const { PGlite } = await import('@electric-sql/pglite');
    pg = new PGlite();

    // Seed lightweight Supabase auth helper schema so real policies referencing auth.uid()/auth.jwt() compile cleanly
    await pg.exec(`
      CREATE SCHEMA IF NOT EXISTS auth;
      CREATE OR REPLACE FUNCTION auth.uid() RETURNS text LANGUAGE sql STABLE AS $$
        SELECT coalesce(current_setting('request.jwt.claims', true)::jsonb->>'sub', '');
      $$;
      CREATE OR REPLACE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS $$
        SELECT coalesce(current_setting('request.jwt.claims', true)::jsonb->>'role', 'anon');
      $$;
      CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $$
        SELECT coalesce(NULLIF(current_setting('request.jwt.claims', true), '')::jsonb, '{}'::jsonb);
      $$;
      CREATE OR REPLACE FUNCTION auth._cp_text_eq_uuid(a text, b uuid) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
        SELECT a = b::text;
      $$;
      CREATE OR REPLACE FUNCTION auth._cp_uuid_eq_text(a uuid, b text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
        SELECT a::text = b;
      $$;
      DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_operator WHERE oprname = '=' AND oprleft = 'text'::regtype AND oprright = 'uuid'::regtype) THEN
          CREATE OPERATOR = (LEFTARG = text, RIGHTARG = uuid, PROCEDURE = auth._cp_text_eq_uuid, COMMUTATOR = =);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_operator WHERE oprname = '=' AND oprleft = 'uuid'::regtype AND oprright = 'text'::regtype) THEN
          CREATE OPERATOR = (LEFTARG = uuid, RIGHTARG = text, PROCEDURE = auth._cp_uuid_eq_text, COMMUTATOR = =);
        END IF;
      END $$;
      DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'codepulse_rls_probe') THEN
          CREATE ROLE codepulse_rls_probe NOLOGIN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
          CREATE ROLE authenticated NOLOGIN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
          CREATE ROLE anon NOLOGIN;
        END IF;
      END $$;
      GRANT USAGE ON SCHEMA public, auth TO codepulse_rls_probe;
    `);

    const rlsTables: Array<{ schema: string; table: string; file: string; line: number }> = [];
    const sqliteDirs = new Set<string>();
    for (const { rel, content } of sqlFiles) {
      if (/\b(?:AUTOINCREMENT|WITHOUT\s+ROWID|sqlite_master)\b|^\s*PRAGMA\s+/im.test(content)) {
        const lastSlash = rel.lastIndexOf('/');
        const dir = lastSlash >= 0 ? rel.slice(0, lastSlash) : '';
        sqliteDirs.add(dir);
      }
    }

    for (const { rel, content } of sqlFiles) {
      if (/(?:^|\/|\\)(?:seed|fixture)|(?:down|rollback)\b/i.test(rel)) continue;
      // Skip non-PostgreSQL SQLite/Cloudflare D1 schemas and their sibling incremental migrations
      const isSqliteDialect =
        /\b(?:AUTOINCREMENT|WITHOUT\s+ROWID|sqlite_master)\b|^\s*PRAGMA\s+/im.test(content) ||
        Array.from(sqliteDirs).some((d) => d && (rel.startsWith(`${d}/`) || rel.startsWith(`${d}/migrations/`)));
      if (isSqliteDialect) continue;
      // Strip Postgres-extension / psql-meta commands unsupported by single-node wasm safely
      const cleanedSql = content
        .replace(/CREATE\s+EXTENSION\s+IF\s+NOT\s+EXISTS\s+(?!pgcrypto|uuid-ossp)[A-Za-z0-9_"-]+\s*(?:CASCADE|WITH\s+SCHEMA\s+[A-Za-z0-9_]+)?\s*;/gi, '-- skipped extension')
        .replace(/^\s*\\[^\n]*$/gm, '');
      if (!cleanedSql.trim()) continue;

      try {
        await pg.exec(cleanedSql);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // Ignore harmless missing external supabase roles/extensions beyond auth.*, flag genuine schema/DDL failures
        if (!/role\s+"?(?:service_role|postgres|supabase_admin)"?\s+does not exist|extension\s+"[^"]+"\s+is not available/i.test(msg)) {
          findings.push({
            id: makeMigrationId(`pglite-err:${rel}:${msg.slice(0, 60)}`),
            severity: 'high',
            tier: mapSeverityToTier('high'),
            confidence: 0.92,
            category: 'migration-drift',
            title: `[PGlite Replay] Migration "${rel}" failed PostgreSQL execution`,
            body: `Replaying \`${rel}\` in ephemeral PostgreSQL (PGlite WASM) raised:\n\n\`\`\`\n${msg.slice(0, 400)}\n\`\`\``,
            file: rel,
            line_start: 1,
            line_end: 1,
            source: 'ast',
            rule_id: 'CP-MIG-REPLAY-ERROR',
            blast_radius: { risk_score: 84, direct_callers: [], affected_tests: [], impacted_files: [rel] },
            recommendation: 'Fix DDL ordering, missing dependencies, or invalid PostgreSQL syntax before deploying.',
            status: 'open'
          });
        }
      }

      const rlsEnableRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?["`[]?([A-Za-z0-9_.]+)["`\]]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
      for (const rm of content.matchAll(rlsEnableRe)) {
        const rawName = rm[1]!.replace(/["`[\]]/g, '');
        const [schema, table] = rawName.includes('.') ? rawName.split('.', 2) : ['public', rawName];
        if (table) {
          rlsTables.push({
            schema: schema || 'public',
            table,
            file: rel,
            line: content.slice(0, rm.index ?? 0).split(/\r?\n/).length
          });
        }
      }
    }

    // Live RLS isolation probe on PGlite tables that enabled RLS
    if (rlsTables.length > 0) {
      const policiesRes = await pg
        .query<{ tablename: string; policyname: string; cmd: string; qual: string | null }>(
          `SELECT tablename, policyname, cmd, qual FROM pg_policies WHERE schemaname = 'public'`
        )
        .catch(() => ({ rows: [] }));

      for (const pol of policiesRes.rows) {
        const qualClean = (pol.qual || '').replace(/\s+/g, ' ').trim();
        if (qualClean === 'true' || qualClean === '(true)') {
          const tblMeta = rlsTables.find((t) => t.table.toLowerCase() === pol.tablename.toLowerCase());
          findings.push({
            id: makeMigrationId(`pglite-rls-true:${pol.tablename}:${pol.policyname}`),
            severity: 'critical',
            tier: mapSeverityToTier('critical'),
            confidence: 0.96,
            category: 'security',
            title: `[PGlite RLS Probe] Permissive USING (true) policy "${pol.policyname}" on "${pol.tablename}"`,
            body: `Compiled PostgreSQL catalog \`pg_policies\` confirms policy \`${pol.policyname}\` (${pol.cmd}) on \`${pol.tablename}\` evaluates to \`${qualClean}\`, allowing cross-tenant reads for non-owner roles.`,
            file: tblMeta?.file ?? sqlFiles[0]!.rel,
            line_start: tblMeta?.line ?? 1,
            line_end: tblMeta?.line ?? 1,
            source: 'ast',
            rule_id: 'CP-MIG-RLS-LEAK',
            cwe: 'CWE-284',
            blast_radius: { risk_score: 94, direct_callers: [], affected_tests: [], impacted_files: tblMeta ? [tblMeta.file] : [] },
            recommendation: formatPgSafe(
              `DROP POLICY IF EXISTS ${pol.policyname} ON ${pol.tablename};\nCREATE POLICY ${pol.policyname} ON ${pol.tablename} FOR ${pol.cmd} USING (user_id::text = auth.uid());`
            ),
            status: 'open'
          });
        }
      }

      // Dynamic probe against public RLS tables to verify non-superuser role cannot bypass tenant filter
      for (const tblMeta of rlsTables.slice(0, 12)) {
        try {
          const colsRes = await pg.query<{ column_name: string; data_type: string; is_nullable: string }>(
            `SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = '${tblMeta.schema.replace(/[^a-zA-Z0-9_]/g, '')}' AND table_name = '${tblMeta.table.replace(/[^a-zA-Z0-9_]/g, '')}'`
          );
          const ownerCol = colsRes.rows.find((c) => /^(?:user_id|owner_id|tenant_id|account_id|org_id)$/i.test(c.column_name));
          if (!ownerCol) continue;
          const pkCol = colsRes.rows.find((c) => c.column_name === 'id');
          if (colsRes.rows.some((c) => c.is_nullable === 'NO' && c.column_name !== ownerCol.column_name && c.column_name !== 'id')) {
            // Skip tables with complex NOT NULL constraints on extra columns during synthetic seed probe
            continue;
          }
          const tblIdent = `"${tblMeta.schema.replace(/"/g, '')}"."${tblMeta.table.replace(/"/g, '')}"`;
          const valLiteral = ownerCol.data_type.includes('int') ? '1001' : ownerCol.data_type.includes('uuid') ? "'11111111-1111-1111-1111-111111111111'" : "'tenant-alpha'";
          const insertCols = pkCol && pkCol.data_type.includes('int') ? `id, "${ownerCol.column_name}"` : `"${ownerCol.column_name}"`;
          const insertVals = pkCol && pkCol.data_type.includes('int') ? `99901, ${valLiteral}` : valLiteral;

          await pg.exec(`GRANT SELECT ON ${tblIdent} TO codepulse_rls_probe;`);
          await pg.exec(`INSERT INTO ${tblIdent} (${insertCols}) VALUES (${insertVals});`);
          await pg.exec(`BEGIN; SET LOCAL ROLE codepulse_rls_probe; SET LOCAL request.jwt.claims = '{"sub":"tenant-beta-attacker","role":"authenticated"}';`);
          const leaked = await pg.query(`SELECT * FROM ${tblIdent};`);
          await pg.exec('ROLLBACK;');

          if (leaked.rows.length > 0) {
            findings.push({
              id: makeMigrationId(`pglite-rls-probe-leak:${tblMeta.table}`),
              severity: 'critical',
              tier: mapSeverityToTier('critical'),
              confidence: 0.97,
              category: 'security',
              title: `[PGlite RLS Probe] Cross-tenant row leaked on "${tblMeta.table}" under attacker JWT`,
              body: `Live PGlite RLS execution inserted a row owned by \`tenant-alpha\` into \`${tblMeta.table}\` and queried as \`codepulse_rls_probe\` (\`sub=tenant-beta-attacker\`): returned ${leaked.rows.length} row(s)!`,
              file: tblMeta.file,
              line_start: tblMeta.line,
              line_end: tblMeta.line,
              source: 'ast',
              rule_id: 'CP-MIG-RLS-LEAK',
              cwe: 'CWE-639',
              blast_radius: { risk_score: 96, direct_callers: [], affected_tests: [], impacted_files: [tblMeta.file] },
              recommendation: `Enforce strict ownership predicate \`${ownerCol.column_name}::text = auth.uid()\` on all RLS policies for \`${tblMeta.table}\`.`,
              status: 'open'
            });
          }
        } catch {
          await pg.exec('ROLLBACK;').catch(() => undefined);
        }
      }
    }

    return { executed: true };
  } catch {
    return { executed: false };
  } finally {
    if (pg) {
      await pg.close().catch(() => undefined);
    }
  }
}

/**
 * Pillar 4 + Wave 3.4 `B9`: Sequential Migration Replay, Ephemeral PGlite RLS Verification,
 * DDL Lock/FK Safety, and Zero-Downtime Rolling-Deploy Guard (`origin/main` vs `HEAD`).
 */
export async function runMigrationReplayAudit(options: {
  repoPath: string;
  files: string[];
  enablePglite?: boolean;
  baseRef?: string;
  previousCodeContents?: Array<{ file: string; content: string }>;
}): Promise<MigrationReplayResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const tableMap = new Map<string, MigrationTableState>();
  const renamedOrDroppedDetails: Array<{ table: string; oldCol: string; newCol?: string; file: string; line: number }> = [];

  const migrationFiles = options.files
    .map(toPosixPath)
    .filter((f) => /\.(sql|prisma)$/i.test(f) || /(?:^|\/)(?:schema|drizzle)[^/]*\.ts$/i.test(f))
    .sort((a, b) => a.localeCompare(b));

  let migrationsReplayed = 0;
  const loadedSqlFiles: Array<{ rel: string; content: string }> = [];
  const indexedColumns = new Set<string>();
  const fkRefs: Array<{ table: string; col: string; refTable: string; file: string; line: number }> = [];

  const ensureTable = (table: string, file: string, line: number): MigrationTableState => {
    const clean = table.replace(/^public\./i, '').replace(/["`[\]]/g, '').toLowerCase();
    let t = tableMap.get(clean);
    if (!t) {
      t = {
        table: clean,
        columns: new Map(),
        rlsEnabled: false,
        policyCount: 0,
        droppedColumns: new Set(),
        lastModifiedFile: file,
        lastModifiedLine: line
      };
      tableMap.set(clean, t);
    } else {
      t.lastModifiedFile = file;
      t.lastModifiedLine = line;
    }
    return t;
  };

  for (const rel of migrationFiles) {
    const content = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8').catch(() => '');
    if (!content) continue;
    migrationsReplayed++;

    if (rel.endsWith('.sql')) {
      loadedSqlFiles.push({ rel, content });

      // Collect CREATE INDEX coverage so unindexed foreign keys can be identified precisely
      for (const idxM of content.matchAll(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[^\s(]+\s+ON\s+["`[]?([A-Za-z0-9_.]+)["`\]]?(?:\s+USING\s+\w+)?\s*\(([^)]+)\)/gi)) {
        const tblClean = idxM[1]!.replace(/^public\./i, '').replace(/["`[\]]/g, '').toLowerCase();
        const firstCol = idxM[2]!.split(',')[0]?.trim().replace(/["`[\]\s].*$/, '').toLowerCase();
        if (firstCol) indexedColumns.add(`${tblClean}.${firstCol}`);
      }

      // Check heavy blocking DDL locks lacking `SET lock_timeout` / `NOT VALID`
      const hasLockTimeout = /SET\s+(?:LOCAL\s+)?lock_timeout\s*=/i.test(content);
      const nonConcurrentIdx = /CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)/gi;
      if (!/CREATE\s+TABLE/i.test(content) && !/(?:down|rollback)/i.test(rel)) {
        for (const m of content.matchAll(nonConcurrentIdx)) {
          const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
          findings.push({
            id: makeMigrationId(`idx-lock:${rel}:${line}`),
            severity: 'medium',
            tier: mapSeverityToTier('medium'),
            confidence: 0.9,
            category: 'migration-drift',
            title: `[Lock Hazard] CREATE INDEX without CONCURRENTLY blocks table writes`,
            body: `Migration \`${rel}:${line}\` creates an index synchronously, taking a \`SHARE\` lock that blocks concurrent \`INSERT\`/\`UPDATE\`/\`DELETE\` queries in production.`,
            file: rel,
            line_start: line,
            line_end: line,
            source: 'ast',
            rule_id: 'CP-MIG-LOCK-HAZARD',
            blast_radius: { risk_score: 62, direct_callers: [], affected_tests: [], impacted_files: [rel] },
            recommendation: formatPgSafe(`SET lock_timeout = '2s';\n${m[0].replace(/INDEX/i, 'INDEX CONCURRENTLY')} ...;`),
            status: 'open'
          });
        }
      }

      // CREATE TABLE
      const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`[]?([A-Za-z0-9_.]+)["`\]]?\s*\(([\s\S]*?)\);/gi;
      for (const m of content.matchAll(createRe)) {
        const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
        const tbl = ensureTable(m[1]!, rel, line);
        const bodyLines = (m[2] ?? '').split(/\r?\n/);
        for (let bIdx = 0; bIdx < bodyLines.length; bIdx++) {
          const bl = bodyLines[bIdx]!;
          const tr = bl.trim();
          if (!tr || /^(PRIMARY|FOREIGN|CONSTRAINT|UNIQUE|CHECK|--)/i.test(tr)) continue;
          const parts = tr.split(/\s+/);
          const col = parts[0]?.replace(/["`,]/g, '');
          const colType = parts[1]?.replace(/[,;]/g, '') ?? 'unknown';
          if (col && /^[A-Za-z_][A-Za-z0-9_]*$/.test(col)) {
            tbl.columns.set(col, colType);
            tbl.droppedColumns.delete(col);
            const refM = /\bREFERENCES\s+["`[]?([A-Za-z0-9_.]+)["`\]]?/i.exec(tr);
            if (refM?.[1] && !/\bPRIMARY\s+KEY\b/i.test(tr)) {
              fkRefs.push({
                table: tbl.table,
                col: col.toLowerCase(),
                refTable: refM[1].replace(/^public\./i, '').toLowerCase(),
                file: rel,
                line: line + bIdx
              });
            }
          }
        }
      }

      // DROP TABLE
      const dropTblRe = /DROP\s+TABLE\s+(IF\s+EXISTS\s+)?["`[]?([A-Za-z0-9_.]+)["`\]]?/gi;
      for (const m of content.matchAll(dropTblRe)) {
        const hasIfExists = Boolean(m[1]);
        const tblName = m[2]!.replace(/^public\./i, '').toLowerCase();
        tableMap.delete(tblName);
        if (!hasIfExists && !/(?:down|rollback)/i.test(rel)) {
          const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
          findings.push({
            id: makeMigrationId(`drop-tbl:${rel}:${line}:${tblName}`),
            severity: 'high',
            tier: mapSeverityToTier('high'),
            confidence: 0.9,
            category: 'migration-drift',
            title: `[CP-MIG-DESTRUCTIVE] Unguarded destructive DROP TABLE "${tblName}" without IF EXISTS`,
            body: `Forward migration \`${rel}:${line}\` executes an unconditional \`DROP TABLE ${tblName}\` without \`IF EXISTS\` or archive guard, risking irreversible production data loss and failed replays.`,
            file: rel,
            line_start: line,
            line_end: line,
            source: 'ast',
            rule_id: 'CP-MIG-DESTRUCTIVE',
            blast_radius: { risk_score: 78, direct_callers: [], affected_tests: [], impacted_files: [rel] },
            recommendation: `Archive or verify table state before dropping and use \`DROP TABLE IF EXISTS ${tblName}\` in idempotent migrations.`,
            status: 'open'
          });
        }
      }

      // ALTER TABLE ADD/DROP/RENAME COLUMN + Lock/Zero-Downtime checks
      const alterRe = /ALTER\s+TABLE\s+(?:ONLY\s+)?["`[]?([A-Za-z0-9_.]+)["`\]]?\s+([\s\S]*?);/gi;
      for (const m of content.matchAll(alterRe)) {
        const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
        const tbl = ensureTable(m[1]!, rel, line);
        const stmt = m[2] ?? '';

        if (!hasLockTimeout && /(?:ALTER\s+COLUMN|SET\s+NOT\s+NULL|DROP\s+COLUMN|RENAME\s+COLUMN|ADD\s+CONSTRAINT\b(?!.*NOT\s+VALID))/i.test(stmt)) {
          findings.push({
            id: makeMigrationId(`alter-lock:${rel}:${line}:${tbl.table}`),
            severity: 'medium',
            tier: mapSeverityToTier('medium'),
            confidence: 0.89,
            category: 'migration-drift',
            title: `[Lock Hazard] ALTER TABLE "${tbl.table}" acquires ACCESS EXCLUSIVE lock without lock_timeout`,
            body: `\`ALTER TABLE ${tbl.table}\` in \`${rel}:${line}\` acquires an \`ACCESS EXCLUSIVE\` lock without \`SET lock_timeout\`, risking cascading connection-pool pileups behind long-running queries.`,
            file: rel,
            line_start: line,
            line_end: line,
            source: 'ast',
            rule_id: 'CP-MIG-LOCK-HAZARD',
            blast_radius: { risk_score: 68, direct_callers: [], affected_tests: [], impacted_files: [rel] },
            recommendation: formatPgSafe(`SET lock_timeout = '2s';\nALTER TABLE ${tbl.table} ${stmt.trim()};`),
            status: 'open'
          });
        }

        if (/ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(stmt)) {
          tbl.rlsEnabled = true;
        }
        for (const addM of stmt.matchAll(/ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?["`[]?([A-Za-z0-9_]+)["`\]]?\s+([A-Za-z0-9_()]+)/gi)) {
          tbl.columns.set(addM[1]!, addM[2] ?? 'unknown');
          tbl.droppedColumns.delete(addM[1]!);
        }
        for (const dropM of stmt.matchAll(/DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?["`[]?([A-Za-z0-9_]+)["`\]]?/gi)) {
          const col = dropM[1]!;
          tbl.columns.delete(col);
          tbl.droppedColumns.add(col);
          renamedOrDroppedDetails.push({ table: tbl.table, oldCol: col, file: rel, line });
        }
        for (const renM of stmt.matchAll(/RENAME\s+(?:COLUMN\s+)?["`[]?([A-Za-z0-9_]+)["`\]]?\s+TO\s+["`[]?([A-Za-z0-9_]+)["`\]]?/gi)) {
          const oldCol = renM[1]!;
          const newCol = renM[2]!;
          const existingType = tbl.columns.get(oldCol) ?? 'unknown';
          tbl.columns.delete(oldCol);
          tbl.droppedColumns.add(oldCol);
          tbl.columns.set(newCol, existingType);
          renamedOrDroppedDetails.push({ table: tbl.table, oldCol, newCol, file: rel, line });
        }
      }

      // CREATE POLICY
      const policyRe = /CREATE\s+POLICY\s+[^O]+\s+ON\s+["`[]?([A-Za-z0-9_.]+)["`\]]?/gi;
      for (const m of content.matchAll(policyRe)) {
        const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
        const tbl = ensureTable(m[1]!, rel, line);
        tbl.policyCount++;
      }
    } else if (rel.endsWith('.prisma')) {
      const modelRe = /model\s+([A-Za-z0-9_]+)\s*\{([\s\S]*?)\}/g;
      for (const m of content.matchAll(modelRe)) {
        const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
        const tbl = ensureTable(m[1]!, rel, line);
        for (const bl of (m[2] ?? '').split(/\r?\n/)) {
          const tr = bl.trim();
          if (!tr || tr.startsWith('//') || tr.startsWith('@@')) continue;
          const parts = tr.split(/\s+/);
          if (parts[0] && /^[A-Za-z_][A-Za-z0-9_]*$/.test(parts[0])) {
            tbl.columns.set(parts[0], parts[1] ?? 'unknown');
          }
        }
      }
    } else if (rel.endsWith('.ts')) {
      const pgTblRe = /pgTable\s*\(\s*['"]([A-Za-z0-9_]+)['"]\s*,\s*\{([\s\S]*?)\}\s*\)/g;
      for (const m of content.matchAll(pgTblRe)) {
        const line = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
        const tbl = ensureTable(m[1]!, rel, line);
        for (const colM of (m[2] ?? '').matchAll(/([A-Za-z0-9_]+)\s*:\s*([A-Za-z0-9_]+)/g)) {
          tbl.columns.set(colM[1]!, colM[2]!);
        }
      }
    }
  }

  // Flag unindexed Foreign Keys that cause slow cascading deletes & lock contention
  for (const fk of fkRefs) {
    if (!indexedColumns.has(`${fk.table}.${fk.col}`)) {
      findings.push({
        id: makeMigrationId(`fk-no-idx:${fk.table}:${fk.col}`),
        severity: 'low',
        tier: mapSeverityToTier('low'),
        confidence: 0.86,
        category: 'performance',
        title: `[Migration Replay] Unindexed foreign key "${fk.table}.${fk.col}" -> "${fk.refTable}"`,
        body: `Column \`${fk.col}\` on \`${fk.table}\` references \`${fk.refTable}\` without a supporting index, causing full-table scans on joins and parent row deletes.`,
        file: fk.file,
        line_start: fk.line,
        line_end: fk.line,
        source: 'ast',
        rule_id: 'CP-MIG-UNINDEXED-FK',
        blast_radius: { risk_score: 42, direct_callers: [], affected_tests: [], impacted_files: [fk.file] },
        recommendation: formatPgSafe(`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_${fk.table}_${fk.col} ON ${fk.table} (${fk.col});`),
        status: 'open'
      });
    }
  }

  // Run ephemeral PGlite WASM replay & live RLS isolation verification when SQL migrations exist
  let pgliteExecuted = false;
  if (options.enablePglite !== false && loadedSqlFiles.length > 0) {
    const pgliteRes = await replaySqlMigrationsInPglite(loadedSqlFiles, findings);
    pgliteExecuted = pgliteRes.executed;
  }

  // Flag Supabase/SQL tables that have no RLS policies when other migrations enable RLS
  const repoUsesRls = Array.from(tableMap.values()).some((t) => t.rlsEnabled || t.policyCount > 0);
  if (repoUsesRls) {
    for (const tbl of tableMap.values()) {
      if (!tbl.rlsEnabled && !/^(schema_migrations|_prisma_migrations)$/i.test(tbl.table)) {
        findings.push({
          id: makeMigrationId(`no-rls:${tbl.table}:${tbl.lastModifiedFile}`),
          severity: 'high',
          tier: mapSeverityToTier('high'),
          confidence: 0.88,
          category: 'security',
          title: `[Migration Replay] Table "${tbl.table}" lacks ENABLE ROW LEVEL SECURITY`,
          body: `After chronological migration replay across ${migrationsReplayed} schema file(s), table \`${tbl.table}\` still has RLS disabled despite other tables enforcing Row-Level Security.`,
          file: tbl.lastModifiedFile,
          line_start: tbl.lastModifiedLine,
          line_end: tbl.lastModifiedLine,
          source: 'ast',
          rule_id: 'CP-MIGRATION-NO-RLS',
          cwe: 'CWE-284',
          blast_radius: { risk_score: 82, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: `Add \`ALTER TABLE ${tbl.table} ENABLE ROW LEVEL SECURITY;\` and explicit \`CREATE POLICY\` rules.`,
          status: 'open'
        });
      }
    }
  }

  // Check TypeScript/JS files querying dropped/renamed/wrong columns (HEAD code vs HEAD schema)
  const codeFiles = options.files
    .map(toPosixPath)
    .filter((f) => /\.(ts|tsx|js|jsx|sql)$/i.test(f) && !/(?:__tests__|tests?|\.test\.|\.spec\.)/i.test(f));

  if (tableMap.size > 0) {
    for (const rel of codeFiles.slice(0, 400)) {
      if (rel.endsWith('.sql')) continue;
      const text = await fs.readFile(safeResolveInside(safeRoot, rel), 'utf8').catch(() => '');
      if (!text) continue;
      for (const tbl of tableMap.values()) {
        const singular = tbl.table.replace(/s$/i, '');
        if (!text.toLowerCase().includes(tbl.table) && !text.toLowerCase().includes(singular)) continue;

        for (const dropped of tbl.droppedColumns) {
          const m = new RegExp(
            `(?:\\b(?:${tbl.table}|${singular}|row|record|data)(?:\\s+as\\s+[A-Za-z0-9_<>\\[\\]|& ]+)?\\)?\\s*\\.\\s*${dropped}\\b|\\.(?:select|eq|neq|order|gt|lt)\\s*\\(\\s*['"\`][^'"\`]*\\b${dropped}\\b)`,
            'i'
          ).exec(text);
          if (m) {
            const line = text.slice(0, m.index).split(/\r?\n/).length;
            findings.push({
              id: makeMigrationId(`dropped-col:${rel}:${line}:${tbl.table}:${dropped}`),
              severity: 'critical',
              tier: mapSeverityToTier('critical'),
              confidence: 0.94,
              category: 'migration-drift',
              title: `[Migration Replay] Code accesses dropped/renamed column "${tbl.table}.${dropped}"`,
              body: `\`${rel}:${line}\` references \`${dropped}\`, which was dropped or renamed in chronological schema replay (current columns: ${Array.from(tbl.columns.keys()).slice(0, 8).join(', ')}).`,
              file: rel,
              line_start: line,
              line_end: line,
              source: 'ast',
              rule_id: 'CP-MIGRATION-DROPPED-COL',
              blast_radius: { risk_score: 88, direct_callers: [], affected_tests: [], impacted_files: [tbl.lastModifiedFile] },
              recommendation: `Update \`${rel}:${line}\` to match the live replayed columns on \`${tbl.table}\`.`,
              status: 'open'
            });
          }
        }

        for (const col of tbl.columns.keys()) {
          if (col.length < 3 || ['id', 'created_at', 'updated_at'].includes(col)) continue;
          const prefixMatchRe = new RegExp(
            `\\b(?:${tbl.table}|${singular})(?:\\s+as\\s+[A-Za-z0-9_<>\\[\\]|& ]+)?\\)?\\s*\\.\\s*(${col}_[a-z0-9_]+)\\b`,
            'i'
          );
          const pm = prefixMatchRe.exec(text);
          if (pm?.[1] && !tbl.columns.has(pm[1])) {
            const line = text.slice(0, pm.index).split(/\r?\n/).length;
            findings.push({
              id: makeMigrationId(`col-mismatch:${rel}:${line}:${tbl.table}:${pm[1]}`),
              severity: 'high',
              tier: mapSeverityToTier('high'),
              confidence: 0.9,
              category: 'migration-drift',
              title: `[Migration Replay] Nonexistent column "${pm[1]}" on "${tbl.table}" (actual: "${col}")`,
              body: `\`${rel}:${line}\` accesses \`${pm[1]}\` on \`${tbl.table}\`, but replayed DB schema defines \`${col}\`.`,
              file: rel,
              line_start: line,
              line_end: line,
              source: 'ast',
              rule_id: 'CP-MIGRATION-COL-MISMATCH',
              blast_radius: { risk_score: 84, direct_callers: [], affected_tests: [], impacted_files: [tbl.lastModifiedFile] },
              recommendation: `Replace \`${pm[1]}\` with live schema column \`${col}\`.`,
              status: 'open'
            });
          }
        }
      }
    }
  }

  // Zero-Downtime Rolling-Deploy Guard: check old running release (`origin/main` / `previousCodeContents`) against HEAD dropped/renamed columns
  if (renamedOrDroppedDetails.length > 0) {
    let prevFiles = options.previousCodeContents ?? [];
    if (prevFiles.length === 0) {
      const refCandidates = options.baseRef ? [options.baseRef] : ['origin/main', 'main', 'HEAD~1'];
      for (const ref of refCandidates) {
        const revCheck = await runCommand('git', ['rev-parse', '--verify', ref], { cwd: safeRoot, timeoutMs: 3000 }).catch(() => ({
          exitCode: 1,
          stdout: '',
          stderr: ''
        }));
        if (revCheck.exitCode === 0) {
          const sampled: Array<{ file: string; content: string }> = [];
          for (const rel of codeFiles.filter((f) => !f.endsWith('.sql')).slice(0, 60)) {
            const show = await runCommand('git', ['show', `${ref}:${rel}`], { cwd: safeRoot, timeoutMs: 3000 }).catch(() => ({
              exitCode: 1,
              stdout: '',
              stderr: ''
            }));
            if (show.exitCode === 0 && show.stdout) {
              sampled.push({ file: rel, content: show.stdout });
            }
          }
          prevFiles = sampled;
          break;
        }
      }
    }

    for (const prev of prevFiles) {
      for (const chg of renamedOrDroppedDetails) {
        const singular = chg.table.replace(/s$/i, '');
        const accessesTable =
          prev.content.toLowerCase().includes(chg.table) || prev.content.toLowerCase().includes(singular);
        if (!accessesTable) continue;
        const usesOldCol = new RegExp(
          `(?:\\.${chg.oldCol}\\b|\\bSELECT\\b[\\s\\S]{0,120}\\b${chg.oldCol}\\b|\\.(?:select|eq|order)\\s*\\(\\s*['"\`][^'"\`]*\\b${chg.oldCol}\\b)`,
          'i'
        ).test(prev.content);
        if (usesOldCol) {
          findings.push({
            id: makeMigrationId(`zero-downtime:${chg.file}:${chg.table}:${chg.oldCol}:${prev.file}`),
            severity: 'high',
            tier: mapSeverityToTier('high'),
            confidence: 0.93,
            category: 'migration-drift',
            title: `[Zero-Downtime Guard] Rolling deploy breaks previous release query on "${chg.table}.${chg.oldCol}"`,
            body: `Migration \`${chg.file}:${chg.line}\` ${chg.newCol ? `renames \`${chg.oldCol}\` -> \`${chg.newCol}\`` : `drops \`${chg.oldCol}\``} on \`${chg.table}\`, while previously deployed code in \`${prev.file}\` still queries \`${chg.oldCol}\`. During zero-downtime rolling rollout, old pods will crash with SQL column errors!`,
            file: chg.file,
            line_start: chg.line,
            line_end: chg.line,
            source: 'ast',
            rule_id: 'CP-MIG-ZERO-DOWNTIME',
            cwe: 'CWE-662',
            blast_radius: { risk_score: 86, direct_callers: [prev.file], affected_tests: [], impacted_files: [chg.file, prev.file] },
            recommendation: buildExpandContractGuidance(chg.table, chg.oldCol, chg.newCol),
            status: 'open'
          });
        }
      }
    }
  }

  const tablesSummary: MigrationReplayResult['tables'] = {};
  for (const [k, v] of tableMap.entries()) {
    tablesSummary[k] = {
      columns: Array.from(v.columns.keys()),
      rlsEnabled: v.rlsEnabled,
      policyCount: v.policyCount,
      droppedColumns: Array.from(v.droppedColumns)
    };
  }

  return {
    migrationsReplayed,
    pgliteExecuted,
    tables: tablesSummary,
    findings
  };
}
