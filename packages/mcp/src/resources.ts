import { ResourceTemplate } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  TreeSitterGraphIndexer,
  generateProjectSbom,
  renderRepoPageRankMap
} from '@codepulse-oss/core';
import type { McpToolContext } from './tools/context.js';

export function registerMcpResourcesAndPrompts(ctx: McpToolContext): void {
  const { server, db, defaultRepoPath } = ctx;
  const repoIdCompleter = async () => db.listRepos().map((r) => r.id);

  server.registerResource(
    'repo-findings',
    new ResourceTemplate('codepulse://repo/{id}/findings', {
      list: async () => ({
        resources: db.listRepos().map((r) => ({ uri: `codepulse://repo/${r.id}/findings`, name: `${r.name} Findings` }))
      }),
      complete: { id: repoIdCompleter }
    }),
    { title: 'Repository Security & Code Findings', mimeType: 'application/json' },
    async (uri, vars) => {
      const id = String(vars.id || '');
      const findings = db.listFindingsForRepo(id, 120);
      return { contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify({ repoId: id, findings }, null, 2) }] };
    }
  );

  server.registerResource(
    'repo-pagerank',
    new ResourceTemplate('codepulse://repo/{id}/pagerank', {
      list: async () => ({
        resources: db.listRepos().map((r) => ({ uri: `codepulse://repo/${r.id}/pagerank`, name: `${r.name} PageRank RepoMap` }))
      }),
      complete: { id: repoIdCompleter }
    }),
    { title: 'Weighted PageRank Centrality RepoMap', mimeType: 'application/json' },
    async (uri, vars) => {
      const id = String(vars.id || '');
      const repo = db.getRepo(id);
      if (repo?.localPath && db.getAstNodesForRepo(id).length === 0) {
        await new TreeSitterGraphIndexer(db).indexRepository(id, repo.localPath);
      }
      const map = renderRepoPageRankMap(db.getAstNodesForRepo(id), db.getAstEdgesForRepo(id), { maxFiles: 35, maxTokens: 4000 });
      return { contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify({ repoId: id, ...map }, null, 2) }] };
    }
  );

  server.registerResource(
    'repo-sbom',
    new ResourceTemplate('codepulse://repo/{id}/sbom', {
      list: async () => ({
        resources: db.listRepos().map((r) => ({ uri: `codepulse://repo/${r.id}/sbom`, name: `${r.name} CycloneDX SBOM` }))
      }),
      complete: { id: repoIdCompleter }
    }),
    { title: 'CycloneDX v1.5 Supply-Chain SBOM', mimeType: 'application/json' },
    async (uri, vars) => {
      const id = String(vars.id || '');
      const repo = db.getRepo(id);
      const sbom = await generateProjectSbom({ repoPath: repo?.localPath ?? defaultRepoPath, repoName: repo?.name, format: 'cyclonedx' });
      return { contents: [{ uri: uri.href, mimeType: 'application/json', text: sbom.serializedJson }] };
    }
  );

  server.prompt(
    'review-pr',
    'Review the current branch diff / Pull Request using CodePulse AST + SAST + Closed-Loop Revalidation.',
    { baseRef: z.string().optional(), mode: z.string().optional() },
    async ({ baseRef, mode }: { baseRef?: string; mode?: string }) => ({
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: `Run CodePulse review on branch_diff (baseRef="${baseRef || 'main'}", mode="${mode || 'debate'}") using start_scan -> wait_for_scan -> get_scan_result. Focus on high/critical findings, propose fixes only where verified, and always call revalidate_findings afterwards.`
          }
        }
      ]
    })
  );

  server.prompt(
    'security-audit',
    'Perform a zero-leak security, secrets, OSV CVE, IaC, and license compliance audit.',
    { repoPath: z.string().optional() },
    async ({ repoPath }: { repoPath?: string }) => ({
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: `Perform a full CodePulse security audit (${repoPath || 'workspace'}) using run_sast, generate_sbom, find_hotspots, and start_scan(mode="comprehensive"). Inspect external_reachable vulnerabilities first.`
          }
        }
      ]
    })
  );

  server.prompt(
    'explain-blast-radius',
    'Explain downstream impact, callers, affected tests, and layer violations for a target file or symbol.',
    { targetFile: z.string(), symbol: z.string().optional() },
    async ({ targetFile, symbol }: { targetFile: string; symbol?: string }) => ({
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: `Call get_blast_radius(file="${targetFile}")${symbol ? `, get_symbol_call_hierarchy(symbol="${symbol}")` : ''}, and detect_layer_violations to summarize architectural impact and required regression tests.`
          }
        }
      ]
    })
  );
}
