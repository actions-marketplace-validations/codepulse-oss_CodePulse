import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import graphologyPkg from 'graphology';
import type { DetailedLouvainOutput } from 'graphology-communities-louvain';
import type { AstEdgeRecord, AstNodeRecord, CodePulseDatabase, SliceRecord } from '../index.js';
import { buildSharedModuleGraph } from '../graph/module-resolver.js';
import { computeLouvainModularity } from '../math/math-engine.js';
import { sha256, toPosixPath } from '../utils/platform.js';

const require = createRequire(import.meta.url);

export interface SemanticSliceSpec {
  id: string;
  name: string;
  domain: string;
  files: string[];
  treeSha: string;
  riskScore: number;
  modularity?: number;
}

export function isTestSliceFile(filePath: string): boolean {
  const p = toPosixPath(filePath).toLowerCase();
  return /(?:^|\/)(?:__tests__|tests?|e2e|spec)\/|\.(?:test|spec)\.[^.]+$/i.test(p);
}

export function classifySliceDomain(filePath: string): { domain: string; riskWeight: number } {
  const p = toPosixPath(filePath).toLowerCase();
  if (isTestSliceFile(p)) {
    return { domain: 'tests', riskWeight: 20 };
  }
  if (/(auth|rbac|session|jwt|oauth|permission|login|acl)/.test(p)) {
    return { domain: 'auth', riskWeight: 90 };
  }
  if (/(billing|payment|stripe|wallet|invoice|checkout|ledger|price|tax|payout)/.test(p)) {
    return { domain: 'payments', riskWeight: 95 };
  }
  if (/(migration|schema|prisma|\.sql$|db\/|database)/.test(p)) {
    return { domain: 'db-migrations', riskWeight: 85 };
  }
  if (/(cron|worker|queue|job|webhook|scheduler)/.test(p)) {
    return { domain: 'jobs-crons', riskWeight: 80 };
  }
  if (/(route|controller|api\/|endpoint|handler|server)/.test(p)) {
    return { domain: 'routes', riskWeight: 75 };
  }
  if (/(component|page|app\/|ui\/|\.tsx$|\.jsx$)/.test(p)) {
    return { domain: 'ui', riskWeight: 40 };
  }
  return { domain: 'core', riskWeight: 60 };
}

/**
 * Partition a repository into resumable semantic feature slices using weighted
 * Graphology Louvain community detection over import + call edges (paired with
 * domain risk hints) and deterministic SHA-256 caching.
 */
export async function buildAndPersistSemanticSlices(options: {
  db: CodePulseDatabase;
  repoId: string;
  repoPath: string;
  jobId: string | null;
  files: string[];
  astNodes?: AstNodeRecord[];
  astEdges?: AstEdgeRecord[];
}): Promise<SliceRecord[]> {
  const { db, repoId, repoPath, jobId, files } = options;
  const normalizedFiles = Array.from(new Set(files.map(toPosixPath))).sort();
  if (normalizedFiles.length === 0) return [];

  const astNodes = options.astNodes ?? db.getAstNodesForRepo(repoId);
  const astEdges = options.astEdges ?? db.getAstEdgesForRepo(repoId);

  const UndirectedGraphCtor = (graphologyPkg as unknown as {
    UndirectedGraph: new () => {
      hasNode: (k: string) => boolean;
      addNode: (k: string, attrs?: Record<string, unknown>) => void;
      hasEdge: (u: string, v: string) => boolean;
      addEdge: (u: string, v: string, attrs?: Record<string, unknown>) => void;
      getEdgeAttribute: (u: string, v: string, attr: string) => number | undefined;
      setEdgeAttribute: (u: string, v: string, attr: string, val: number) => void;
    };
  }).UndirectedGraph;

  const undirected = new UndirectedGraphCtor();
  for (const f of normalizedFiles) {
    if (!undirected.hasNode(f)) {
      undirected.addNode(f, { file: f });
    }
  }

  const weightedEdgeList: Array<{ source: string; target: string; weight: number }> = [];
  if (astEdges.length > 0 && normalizedFiles.length >= 2) {
    const { graph: dirGraph } = buildSharedModuleGraph(astNodes, astEdges, {
      repoPath,
      extraFiles: normalizedFiles
    });
    dirGraph.forEachEdge((_eid, attrs, source, target) => {
      if (source === target) return;
      if (!undirected.hasNode(source) || !undirected.hasNode(target)) return;
      const w = Math.max(1, Number(attrs?.weight ?? 1));
      if (undirected.hasEdge(source, target)) {
        const prevW = undirected.getEdgeAttribute(source, target, 'weight') ?? 1;
        undirected.setEdgeAttribute(source, target, 'weight', prevW + w);
      } else {
        undirected.addEdge(source, target, { weight: w });
      }
      weightedEdgeList.push({ source, target, weight: w });
    });
  }

  const groups = new Map<string, { files: string[]; riskWeight: number }>();

  let louvainCommunities: Map<string, number> | null = null;
  let modularityQ = 0;

  if (weightedEdgeList.length > 0) {
    try {
      const louvainMod = require('graphology-communities-louvain') as {
        detailed: (g: unknown, opts?: { getEdgeWeight?: string }) => DetailedLouvainOutput;
      };
      const detailed = louvainMod.detailed(undirected, { getEdgeWeight: 'weight' });
      const commMap = new Map<string, number>();
      for (const [node, cid] of Object.entries(detailed.communities)) {
        commMap.set(node, Number(cid));
      }
      modularityQ = computeLouvainModularity(weightedEdgeList, commMap);
      louvainCommunities = commMap;
    } catch {
      louvainCommunities = null;
    }
  }

  if (louvainCommunities && modularityQ >= 0.05) {
    const commBuckets = new Map<number, string[]>();
    const isolatedFiles: string[] = [];
    for (const file of normalizedFiles) {
      const cid = louvainCommunities.get(file);
      const hasEdge = weightedEdgeList.some((e) => e.source === file || e.target === file);
      if (cid !== undefined && hasEdge) {
        const list = commBuckets.get(cid) ?? [];
        list.push(file);
        commBuckets.set(cid, list);
      } else {
        isolatedFiles.push(file);
      }
    }

    const usedDomains = new Map<string, number>();
    for (const [, commFiles] of commBuckets.entries()) {
      const counts = new Map<string, { n: number; maxRisk: number }>();
      let topRisk = 60;
      for (const f of commFiles) {
        const info = classifySliceDomain(f);
        topRisk = Math.max(topRisk, info.riskWeight);
        const cur = counts.get(info.domain) ?? { n: 0, maxRisk: info.riskWeight };
        cur.n += 1;
        cur.maxRisk = Math.max(cur.maxRisk, info.riskWeight);
        counts.set(info.domain, cur);
      }
      const dominant =
        Array.from(counts.entries()).sort((a, b) => b[1].n - a[1].n || b[1].maxRisk - a[1].maxRisk)[0]?.[0] ?? 'core';
      const occ = (usedDomains.get(dominant) ?? 0) + 1;
      usedDomains.set(dominant, occ);
      const key = occ === 1 ? dominant : `${dominant}-c${occ}`;
      const existing = groups.get(key) ?? { files: [], riskWeight: topRisk };
      existing.files.push(...commFiles);
      existing.riskWeight = Math.max(existing.riskWeight, topRisk);
      groups.set(key, existing);
    }

    for (const file of isolatedFiles) {
      const { domain, riskWeight } = classifySliceDomain(file);
      const existing = groups.get(domain) ?? { files: [], riskWeight };
      existing.files.push(file);
      existing.riskWeight = Math.max(existing.riskWeight, riskWeight);
      groups.set(domain, existing);
    }
  } else {
    for (const file of normalizedFiles) {
      const { domain, riskWeight } = classifySliceDomain(file);
      const existing = groups.get(domain) ?? { files: [], riskWeight };
      existing.files.push(file);
      existing.riskWeight = Math.max(existing.riskWeight, riskWeight);
      groups.set(domain, existing);
    }
  }

  const persisted: SliceRecord[] = [];
  const previousSlices = new Map(db.listSlices(repoId).map((s) => [s.domain, s]));

  for (const [domain, data] of groups.entries()) {
    const sortedFiles = Array.from(new Set(data.files)).sort();
    const hashes: string[] = [];

    for (const rel of sortedFiles) {
      try {
        const content = await fs.readFile(path.join(repoPath, rel), 'utf8');
        hashes.push(`${rel}:${sha256(content)}`);
      } catch {
        hashes.push(`${rel}:missing`);
      }
    }
    const treeSha = sha256(hashes.join('\n'));
    const prev = previousSlices.get(domain);
    const unchanged = prev && prev.treeSha === treeSha && prev.status === 'completed';

    const sliceId = `${repoId}:slice:${domain}`;
    const qNote = weightedEdgeList.length > 0 ? `, Q=${modularityQ.toFixed(2)}` : '';
    const record = db.upsertSlice({
      id: sliceId,
      repoId,
      jobId,
      name: `${domain} (${sortedFiles.length} files${qNote})`,
      domain,
      files: sortedFiles,
      treeSha,
      status: unchanged ? 'completed' : 'pending',
      riskScore: data.riskWeight,
      summary: unchanged ? prev.summary : null
    });
    persisted.push(record);
  }

  return persisted.sort((a, b) => b.riskScore - a.riskScore);
}
