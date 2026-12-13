import path from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import {
  CodePulseDatabase,
  TreeSitterGraphIndexer
} from '@codepulse-oss/core';
import type { JobQueueManager } from '../queue.js';
import { MCP_TOOL_SPECS, type McpToolName } from '../schemas/tool-schemas.js';

export interface McpGitHubOps {
  listPullRequests?: (opts: { owner: string; repo: string }) => Promise<Array<Record<string, unknown>>>;
  postPrReview?: (opts: {
    owner: string;
    repo: string;
    prNumber: number;
    summaryMarkdown: string;
    inlineComments?: Array<{ path: string; line: number; body: string }>;
    humanConfirmed?: boolean;
    jobId?: string;
    repoPath?: string;
  }) => Promise<Record<string, unknown>>;
  createFixPr?: (opts: {
    repoId?: string;
    repoPath: string;
    owner: string;
    repo: string;
    defaultBranch?: string;
    branchName?: string;
    selectedFiles: string[];
    prTitle: string;
    prBody: string;
    commitMessage?: string;
    humanConfirmed: boolean;
  }) => Promise<Record<string, unknown>>;
  publishJobPrReview?: (opts: { jobId: string; owner: string; repo: string; prNumber: number; repoPath?: string }) => Promise<void>;
}

export interface McpServerDeps {
  db: CodePulseDatabase;
  queue: JobQueueManager;
  defaultRepoPath?: string;
  githubOps?: McpGitHubOps;
  fetchImpl?: typeof fetch;
}

export interface McpToolContext {
  server: McpServer;
  db: CodePulseDatabase;
  queue: JobQueueManager;
  defaultRepoPath: string;
  githubOps?: McpGitHubOps;
  fetchImpl: typeof fetch;
  version: string;
  warmIndexedAt: Map<string, number>;
  mcpError: (error: string, hint?: string) => {
    isError: true;
    content: Array<{ type: 'text'; text: string }>;
  };
  resolveRepo: (repoPath?: string, repoId?: string) => ReturnType<CodePulseDatabase['upsertRepo']>;
  ensureGraphIndexed: (repoId: string, absRepo: string, forceReindex?: boolean) => Promise<void>;
  registerTool: (
    name: McpToolName,
    handler: (args: any) => Promise<{ isError?: boolean; content: Array<{ type: 'text'; text: string }> }>
  ) => void;
}

export function createMcpToolContext(
  server: McpServer,
  deps: McpServerDeps,
  version: string
): McpToolContext {
  const { db, queue, defaultRepoPath = process.cwd(), githubOps, fetchImpl = globalThis.fetch } = deps;
  const warmIndexedAt = new Map<string, number>();
  const WARM_INDEX_TTL_MS = 30_000;

  const mcpError = (error: string, hint?: string) => ({
    isError: true as const,
    content: [{ type: 'text' as const, text: JSON.stringify({ error, ...(hint ? { hint } : {}) }, null, 2) }]
  });

  const resolveRepo = (repoPath?: string, repoId?: string) => {
    if (repoId) {
      const existing = db.getRepo(repoId);
      if (existing) return existing;
    }
    const abs = path.resolve(repoPath ?? defaultRepoPath);
    return db.upsertRepo({ name: path.basename(abs) || 'workspace', localPath: abs });
  };

  const ensureGraphIndexed = async (repoId: string, absRepo: string, forceReindex = false): Promise<void> => {
    const hasNodes = db.getAstNodesForRepo(repoId).length > 0;
    const cachedAt = warmIndexedAt.get(repoId) ?? 0;
    if (!forceReindex && hasNodes && (cachedAt === 0 || Date.now() - cachedAt < WARM_INDEX_TTL_MS)) {
      if (cachedAt === 0) warmIndexedAt.set(repoId, Date.now());
      return;
    }
    await new TreeSitterGraphIndexer(db).indexRepository(repoId, absRepo);
    warmIndexedAt.set(repoId, Date.now());
  };

  const registerTool = (
    name: McpToolName,
    handler: (args: any) => Promise<{ isError?: boolean; content: Array<{ type: 'text'; text: string }> }>
  ) => {
    const spec = MCP_TOOL_SPECS[name];
    server.tool(spec.name, spec.description, spec.shape, handler);
  };

  return {
    server,
    db,
    queue,
    defaultRepoPath,
    githubOps,
    fetchImpl,
    version,
    warmIndexedAt,
    mcpError,
    resolveRepo,
    ensureGraphIndexed,
    registerTool
  };
}
