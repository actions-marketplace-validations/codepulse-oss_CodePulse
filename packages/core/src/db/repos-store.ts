import crypto from 'node:crypto';
import { isSameFsPath } from '../utils/platform.js';
import type {
  DbStoreContext,
  RepoGroupRecord,
  RepoRecord,
  RepoSourceType
} from './store-types.js';

export class ReposStore {
  constructor(private readonly ctx: DbStoreContext) {}

  upsertRepo(input: {
    id?: string;
    name: string;
    localPath?: string | null;
    githubOwner?: string | null;
    githubRepo?: string | null;
    defaultBranch?: string;
    authMode?: 'local' | 'pat' | 'github_app';
    sourceType?: RepoSourceType;
    isOwnedByUser?: boolean;
    providerUrl?: string | null;
    autofixEnabled?: boolean;
  }): RepoRecord {
    const now = new Date().toISOString();
    const existing = input.id
      ? this.getRepo(input.id)
      : input.localPath
        ? this.getRepoByLocalPath(input.localPath)
        : null;
    const id = existing?.id ?? input.id ?? crypto.randomUUID();
    const inferredSourceType: RepoSourceType =
      input.sourceType ??
      existing?.sourceType ??
      (input.githubOwner && input.githubRepo ? 'github' : 'local');
    const inferredOwned =
      input.isOwnedByUser !== undefined
        ? (input.isOwnedByUser ? 1 : 0)
        : existing !== null
          ? (existing.isOwnedByUser ? 1 : 0)
          : 1;

    return this.ctx.withWriteRetry(() => {
      if (existing) {
        this.ctx.db
          .prepare(
            `UPDATE repos SET name = ?, local_path = ?, github_owner = ?, github_repo = ?,
             default_branch = ?, auth_mode = ?, source_type = ?, is_owned_by_user = ?, provider_url = ?,
             autofix_enabled = ?, updated_at = ? WHERE id = ?`
          )
          .run(
            input.name,
            input.localPath === null ? null : (input.localPath ?? existing.localPath),
            input.githubOwner ?? existing.githubOwner,
            input.githubRepo ?? existing.githubRepo,
            input.defaultBranch ?? existing.defaultBranch,
            input.authMode ?? existing.authMode,
            inferredSourceType,
            inferredOwned,
            input.providerUrl !== undefined ? input.providerUrl : existing.providerUrl,
            input.autofixEnabled !== undefined ? (input.autofixEnabled ? 1 : 0) : (existing.autofixEnabled ? 1 : 0),
            now,
            id
          );
      } else {
        this.ctx.db
          .prepare(
            `INSERT INTO repos (id, name, local_path, github_owner, github_repo, default_branch, auth_mode, source_type, is_owned_by_user, provider_url, autofix_enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            id,
            input.name,
            input.localPath ?? null,
            input.githubOwner ?? null,
            input.githubRepo ?? null,
            input.defaultBranch ?? 'main',
            input.authMode ?? 'local',
            inferredSourceType,
            inferredOwned,
            input.providerUrl ?? null,
            input.autofixEnabled ? 1 : 0,
            now,
            now
          );
      }
      return this.getRepo(id)!;
    });
  }

  clearRepoLocalPath(repoId: string): boolean {
    return this.ctx.withWriteRetry(() => {
      const info = this.ctx.db
        .prepare('UPDATE repos SET local_path = NULL, updated_at = ? WHERE id = ? AND local_path IS NOT NULL')
        .run(new Date().toISOString(), repoId);
      return Number(info.changes ?? 0) > 0;
    });
  }

  getRepo(id: string): RepoRecord | null {
    const row = this.ctx.db.prepare('SELECT * FROM repos WHERE id = ?').get(id) as Record<string, unknown> | undefined;
    return row ? this.mapRepo(row) : null;
  }

  getRepoByLocalPath(localPath: string): RepoRecord | null {
    const row = this.ctx.db.prepare('SELECT * FROM repos WHERE local_path = ?').get(localPath) as Record<string, unknown> | undefined;
    if (row) return this.mapRepo(row);
    const allWithPaths = this.ctx.db
      .prepare('SELECT * FROM repos WHERE local_path IS NOT NULL ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    for (const candidate of allWithPaths) {
      if (isSameFsPath(String(candidate.local_path ?? ''), localPath)) {
        return this.mapRepo(candidate);
      }
    }
    return null;
  }

  listRepos(): RepoRecord[] {
    const rows = this.ctx.db.prepare('SELECT * FROM repos ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRepo(r));
  }

  updateRepoIndexedSha(repoId: string, sha: string): void {
    this.ctx.withWriteRetry(() => {
      this.ctx.db.prepare('UPDATE repos SET last_indexed_sha = ?, updated_at = ? WHERE id = ?').run(sha, new Date().toISOString(), repoId);
    });
  }

  deleteRepo(repoId: string): boolean {
    return this.ctx.withWriteRetry(() => {
      const info = this.ctx.db.prepare('DELETE FROM repos WHERE id = ?').run(repoId);
      return Number(info.changes ?? 0) > 0;
    });
  }

  private mapRepo(row: Record<string, unknown>): RepoRecord {
    return {
      id: String(row.id),
      name: String(row.name),
      localPath: row.local_path ? String(row.local_path) : null,
      githubOwner: row.github_owner ? String(row.github_owner) : null,
      githubRepo: row.github_repo ? String(row.github_repo) : null,
      defaultBranch: String(row.default_branch),
      authMode: (row.auth_mode as RepoRecord['authMode']) ?? 'local',
      sourceType: (row.source_type as RepoSourceType) ?? 'local',
      isOwnedByUser: row.is_owned_by_user === undefined ? true : Number(row.is_owned_by_user) === 1,
      providerUrl: row.provider_url ? String(row.provider_url) : null,
      autofixEnabled: Number(row.autofix_enabled) === 1,
      lastIndexedSha: row.last_indexed_sha ? String(row.last_indexed_sha) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at)
    };
  }

  setSetting(key: string, value: unknown): void {
    this.ctx.withWriteRetry(() => {
      this.ctx.db
        .prepare(
          `INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
        )
        .run(key, JSON.stringify(value), new Date().toISOString());
    });
  }

  getSetting<T = unknown>(key: string, defaultValue?: T): T | undefined {
    const row = this.ctx.db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key) as { value_json: string } | undefined;
    if (!row) return defaultValue;
    return JSON.parse(row.value_json) as T;
  }

  listRepoGroups(): RepoGroupRecord[] {
    const groups = this.ctx.db
      .prepare('SELECT * FROM repo_groups ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return groups.map((g) => {
      const members = this.ctx.db
        .prepare('SELECT repo_id, role FROM repo_group_members WHERE group_id = ?')
        .all(String(g.id)) as Array<{ repo_id: string; role: string }>;
      return {
        id: String(g.id),
        name: String(g.name),
        description: g.description ? String(g.description) : undefined,
        repoIds: members.map((m) => String(m.repo_id)),
        createdAt: String(g.created_at),
        updatedAt: String(g.updated_at)
      };
    });
  }

  upsertRepoGroup(input: { id?: string; name: string; description?: string; repoIds: string[] }): RepoGroupRecord {
    const now = new Date().toISOString();
    return this.ctx.withWriteRetry(() => {
      const existing = input.id
        ? (this.ctx.db.prepare('SELECT id, created_at FROM repo_groups WHERE id = ?').get(input.id) as { id: string; created_at: string } | undefined)
        : (this.ctx.db.prepare('SELECT id, created_at FROM repo_groups WHERE name = ?').get(input.name) as { id: string; created_at: string } | undefined);

      const id = existing?.id ?? input.id ?? `grp-${crypto.randomUUID().slice(0, 10)}`;
      const createdAt = existing?.created_at ?? now;

      if (existing) {
        this.ctx.db
          .prepare('UPDATE repo_groups SET name = ?, description = ?, updated_at = ? WHERE id = ?')
          .run(input.name, input.description ?? null, now, id);
        this.ctx.db.prepare('DELETE FROM repo_group_members WHERE group_id = ?').run(id);
      } else {
        this.ctx.db
          .prepare('INSERT INTO repo_groups (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
          .run(id, input.name, input.description ?? null, createdAt, now);
      }

      const validRepoSet = new Set(this.listRepos().map((r) => r.id));
      const uniqueRepos = Array.from(new Set(input.repoIds)).filter((rid) => validRepoSet.has(rid));
      const insertMember = this.ctx.db.prepare('INSERT OR IGNORE INTO repo_group_members (group_id, repo_id, role) VALUES (?, ?, ?)');
      for (const rid of uniqueRepos) {
        insertMember.run(id, rid, 'service');
      }

      return {
        id,
        name: input.name,
        ...(input.description ? { description: input.description } : {}),
        repoIds: uniqueRepos,
        createdAt,
        updatedAt: now
      };
    });
  }

  deleteRepoGroup(groupId: string): boolean {
    const res = this.ctx.db.prepare('DELETE FROM repo_groups WHERE id = ?').run(groupId);
    return Number(res.changes ?? 0) > 0;
  }
}
