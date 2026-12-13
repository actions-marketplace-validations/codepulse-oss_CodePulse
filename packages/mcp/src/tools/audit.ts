import path from 'node:path';
import {
  GitAdapter,
  TreeSitterGraphIndexer,
  computeHotspotMatrix,
  detectArchitectureLayerViolations,
  detectCircularDependencies,
  generateSeoGeoAssetsForRepo,
  generateSmartContextPack,
  getSymbolCallHierarchy,
  maskSecrets,
  rankComplexityHotspots,
  renderRepoPageRankMap,
  runCrossLayerDriftRadar,
  runPolicyVsCodeOracle,
  runSastSuite,
  scanSeoAndGeo,
  verifyTeamBaseline
} from '@codepulse-oss/core';
import type { McpToolContext } from './context.js';

export function registerAuditTools(ctx: McpToolContext): void {
  const { db, defaultRepoPath, mcpError, resolveRepo, ensureGraphIndexed, registerTool } = ctx;

  registerTool(
    'get_blast_radius',
    async ({
      files,
      symbols,
      repoPath,
      forceReindex
    }: {
      files: string[];
      symbols?: string[];
      repoPath?: string;
      forceReindex: boolean;
    }) => {
      const repo = resolveRepo(repoPath);
      const abs = repo.localPath ?? defaultRepoPath;
      const indexer = new TreeSitterGraphIndexer(db);
      await ensureGraphIndexed(repo.id, abs, forceReindex);
      const blast = indexer.queryBlastRadius(repo.id, files, symbols ?? []);
      return { content: [{ type: 'text', text: JSON.stringify(blast, null, 2) }] };
    }
  );

  registerTool('run_sast', async ({ files, repoPath }: { files?: string[]; repoPath?: string }) => {
    const abs = path.resolve(repoPath ?? defaultRepoPath);
    const git = new GitAdapter(abs);
    const targetFiles =
      files && files.length > 0
        ? files
        : (await git.isGitRepo())
          ? (await git.getLocalUncommittedDiff()).map((d) => d.newPath)
          : [];
    const res = await runSastSuite({ repoPath: abs, files: targetFiles });
    return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
  });

  registerTool('find_circular_deps', async ({ repoPath }: { repoPath?: string }) => {
    const repo = resolveRepo(repoPath);
    const absRepo = repo.localPath ?? defaultRepoPath;
    await ensureGraphIndexed(repo.id, absRepo);
    const cycles = detectCircularDependencies(db.getAstNodesForRepo(repo.id), db.getAstEdgesForRepo(repo.id));
    return {
      content: [{ type: 'text', text: JSON.stringify({ cycleCount: cycles.length, cycles }, null, 2) }]
    };
  });

  registerTool('detect_layer_violations', async ({ repoPath }: { repoPath?: string }) => {
    const repo = resolveRepo(repoPath);
    const absRepo = repo.localPath ?? defaultRepoPath;
    await ensureGraphIndexed(repo.id, absRepo);
    const res = await detectArchitectureLayerViolations({
      repoPath: absRepo,
      nodes: db.getAstNodesForRepo(repo.id),
      edges: db.getAstEdgesForRepo(repo.id)
    });
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              cycleCount: res.cycles.length,
              violationCount: res.violations.length,
              violations: res.violations
            },
            null,
            2
          )
        }
      ]
    };
  });

  registerTool(
    'get_symbol_call_hierarchy',
    async ({ symbol, repoPath, maxDepth }: { symbol: string; repoPath?: string; maxDepth: number }) => {
      const repo = resolveRepo(repoPath);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const hierarchy = getSymbolCallHierarchy(
        db.getAstNodesForRepo(repo.id),
        db.getAstEdgesForRepo(repo.id),
        symbol,
        maxDepth
      );
      return { content: [{ type: 'text', text: JSON.stringify(hierarchy, null, 2) }] };
    }
  );

  registerTool(
    'get_repo_pagerank_map',
    async ({ repoPath, maxFiles, maxTokens }: { repoPath?: string; maxFiles: number; maxTokens: number }) => {
      const repo = resolveRepo(repoPath);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const map = renderRepoPageRankMap(db.getAstNodesForRepo(repo.id), db.getAstEdgesForRepo(repo.id), {
        maxFiles,
        maxTokens
      });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                estimatedTokens: map.estimatedTokens,
                topFiles: map.rankedFiles.slice(0, maxFiles),
                mapText: map.mapText
              },
              null,
              2
            )
          }
        ]
      };
    }
  );

  registerTool('find_hotspots', async ({ repoPath, limit }: { repoPath?: string; limit: number }) => {
    const repo = resolveRepo(repoPath);
    const absRepo = repo.localPath ?? defaultRepoPath;
    await ensureGraphIndexed(repo.id, absRepo);
    const nodes = db.getAstNodesForRepo(repo.id);
    const astHotspots = rankComplexityHotspots(nodes, limit);
    const churnHotspots = await computeHotspotMatrix(absRepo, nodes, limit).catch(() => []);
    return {
      content: [{ type: 'text', text: JSON.stringify({ astHotspots, churnHotspots }, null, 2) }]
    };
  });

  registerTool(
    'get_compressed_context',
    async ({ repoPath, repoId, format }: { repoPath?: string; repoId?: string; format: 'markdown' | 'xml' }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const pack = await generateSmartContextPack({
        db,
        repoId: repo.id,
        repoPath: absRepo,
        repoName: repo.name,
        format
      });
      return { content: [{ type: 'text', text: JSON.stringify(pack, null, 2) }] };
    }
  );

  registerTool(
    'get_seo_geo_vitals',
    async ({ repoPath, repoId, siteUrl }: { repoPath?: string; repoId?: string; siteUrl: string }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      const result = await scanSeoAndGeo({ repoPath: absRepo });
      const assets = await generateSeoGeoAssetsForRepo(absRepo, siteUrl);
      return { content: [{ type: 'text', text: JSON.stringify({ ...result, assets }, null, 2) }] };
    }
  );

  registerTool(
    'get_security_trends',
    async ({ repoPath, repoId, days }: { repoPath?: string; repoId?: string; days: number }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const trends = db.getSecurityTrends(repo.id, days);
      const nodes = db.getAstNodesForRepo(repo.id);
      const hotspots = await computeHotspotMatrix(absRepo, nodes, 15).catch(() => []);
      const baseline = await verifyTeamBaseline(absRepo).catch(() => null);
      return { content: [{ type: 'text', text: JSON.stringify({ repoId: repo.id, days, trends, hotspots, baseline }, null, 2) }] };
    }
  );

  registerTool(
    'simulate_blast_radius',
    async ({ file, symbol, repoPath, repoId }: { file: string; symbol?: string; repoPath?: string; repoId?: string }) => {
      const repo = resolveRepo(repoPath, repoId);
      const absRepo = repo.localPath ?? defaultRepoPath;
      await ensureGraphIndexed(repo.id, absRepo);
      const indexer = new TreeSitterGraphIndexer(db);
      const blast = indexer.queryBlastRadius(repo.id, [file], symbol ? [symbol] : []);
      const affectedSet = new Set([file, ...blast.dependents]);
      const affectedRoutes = db
        .getAstNodesForRepo(repo.id)
        .filter((n) => n.kind === 'route' && affectedSet.has(n.file))
        .map((n) => ({ file: n.file, route: n.name, line: n.lineStart }));
      return {
        content: [{ type: 'text', text: JSON.stringify({ targetFile: file, symbol: symbol ?? null, ...blast, affectedRoutes }, null, 2) }]
      };
    }
  );

  registerTool(
    'codepulse_cross_layer_audit',
    async ({ repoPath, repoId, linkedRepoPaths }: { repoPath?: string; repoId?: string; linkedRepoPaths?: string[] }) => {
      try {
        const repo = resolveRepo(repoPath, repoId);
        const absRepo = repo.localPath ?? defaultRepoPath;
        await ensureGraphIndexed(repo.id, absRepo);
        const nodes = db.getAstNodesForRepo(repo.id);

        const scopes = [
          { repoId: repo.id, repoPath: absRepo, astNodes: nodes }
        ];
        if (Array.isArray(linkedRepoPaths)) {
          for (const extra of linkedRepoPaths.slice(0, 6)) {
            const extraRepo = resolveRepo(extra);
            const extraAbs = extraRepo.localPath ?? path.resolve(extra);
            await ensureGraphIndexed(extraRepo.id, extraAbs);
            scopes.push({
              repoId: extraRepo.id,
              repoPath: extraAbs,
              astNodes: db.getAstNodesForRepo(extraRepo.id)
            });
          }
        }

        const driftFindings = await runCrossLayerDriftRadar(scopes.length > 1 ? scopes : absRepo, nodes);
        const files = Array.from(new Set(nodes.map((n) => n.file)));
        const oracleFindings = await runPolicyVsCodeOracle({ repoPath: absRepo, files });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  repoId: repo.id,
                  repoPath: absRepo,
                  scopesAnalyzed: scopes.length,
                  driftCount: driftFindings.length,
                  oracleCount: oracleFindings.length,
                  findings: [...driftFindings, ...oracleFindings]
                },
                null,
                2
              )
            }
          ]
        };
      } catch (err) {
        return mcpError(maskSecrets((err as Error).message));
      }
    }
  );
}
