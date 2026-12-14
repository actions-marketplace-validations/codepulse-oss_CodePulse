import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import { DirectedGraph } from 'graphology';
import * as toml from 'smol-toml';
import YAML from 'yaml';
import type { CodePulseDatabase } from '../db/database.js';
import type { AstEdgeRecord, AstNodeRecord } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

const require = createRequire(import.meta.url);
const picomatch = require('picomatch') as (glob: string) => (path: string) => boolean;

export type WorkspaceEcosystem = 'npm' | 'pnpm' | 'cargo' | 'go' | 'git-submodule' | 'repo-group';

export interface MonorepoWorkspaceNode {
  id: string;
  name: string;
  relPath: string;
  ecosystem: WorkspaceEcosystem;
  dependencies: string[];
}

export interface GitSubmoduleNode {
  name: string;
  relPath: string;
  url: string;
}

export interface CrossRepoServiceSpec {
  repoId: string;
  name: string;
  role?: string;
  routes?: string[];
  events?: string[];
  consumesEndpoints?: string[];
}

export interface WorkspaceTopologySummary {
  repoPath: string;
  workspaces: MonorepoWorkspaceNode[];
  submodules: GitSubmoduleNode[];
  edges: Array<{ from: string; to: string; kind: 'workspace-dep' | 'ast-import' | 'submodule' | 'service-api' }>;
}

export interface CrossWorkspaceBlastRadiusResult {
  modifiedFiles: string[];
  modifiedWorkspaces: string[];
  impactedWorkspaces: string[];
  topologicalImpactOrder: string[];
  impactedSubmodules: string[];
  impactedServices: Array<{ repoId: string; name: string; via: string }>;
  affectedEndpoints: string[];
  riskScore: number;
}

async function expandWorkspacePatterns(safeRoot: string, patterns: string[]): Promise<string[]> {
  const dirs = new Set<string>();
  const cleanPatterns = patterns
    .map((p) => toPosixPath(p.trim()).replace(/\/+$/, ''))
    .filter((p) => p && !p.startsWith('!'));

  for (const pat of cleanPatterns) {
    if (!pat.includes('*')) {
      const candidate = safeResolveInside(safeRoot, pat);
      const st = await fs.stat(candidate).catch(() => null);
      if (st?.isDirectory()) dirs.add(pat);
      continue;
    }

    const prefix = pat.split('*')[0]?.replace(/\/+$/, '') || '.';
    const matcher = picomatch(pat);
    try {
      const baseAbs = prefix === '.' ? safeRoot : safeResolveInside(safeRoot, prefix);
      const entries = await fs.readdir(baseAbs, { withFileTypes: true });
      for (const ent of entries) {
        if (!ent.isDirectory() || ent.name === 'node_modules' || ent.name.startsWith('.')) continue;
        const rel = prefix === '.' ? ent.name : `${prefix}/${ent.name}`;
        if (matcher(rel) || matcher(`${rel}/`)) {
          dirs.add(rel);
        }
      }
    } catch {
      // Optional missing parent folder
    }
  }
  return Array.from(dirs).sort();
}

export function parseGitmodulesText(raw: string): GitSubmoduleNode[] {
  const out: GitSubmoduleNode[] = [];
  let current: Partial<GitSubmoduleNode> | null = null;
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    const header = /^\[submodule\s+"([^"]+)"\]/i.exec(line);
    if (header?.[1]) {
      if (current?.name && current.relPath) {
        out.push({ name: current.name, relPath: toPosixPath(current.relPath), url: current.url || '' });
      }
      current = { name: header[1] };
      continue;
    }
    if (!current) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx > 0) {
      const key = line.slice(0, eqIdx).trim().toLowerCase();
      const val = line.slice(eqIdx + 1).trim();
      if (/^[A-Za-z0-9_-]+$/.test(key) && val) {
        if (key === 'path') {
          let cleanPath = toPosixPath(val);
          while (cleanPath.endsWith('/')) cleanPath = cleanPath.slice(0, -1);
          current.relPath = cleanPath;
        } else if (key === 'url') {
          current.url = val;
        }
      }
    }
  }
  if (current?.name && current.relPath) {
    out.push({ name: current.name, relPath: toPosixPath(current.relPath), url: current.url || '' });
  }
  return out;
}

/**
 * Discover monorepo workspaces (`package.json`, `pnpm-workspace.yaml`, `Cargo.toml`, `go.work`)
 * and `.gitmodules` submodules deterministically (`B10`).
 */
export async function discoverMonorepoWorkspacesAndSubmodules(
  repoPath: string
): Promise<WorkspaceTopologySummary> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const workspaces: MonorepoWorkspaceNode[] = [];
  const byRel = new Map<string, MonorepoWorkspaceNode>();

  const registerWs = (node: MonorepoWorkspaceNode) => {
    const rel = toPosixPath(node.relPath).replace(/\/+$/, '') || '.';
    if (!byRel.has(rel)) {
      byRel.set(rel, { ...node, relPath: rel });
      workspaces.push(byRel.get(rel)!);
    }
  };

  // 1. npm / yarn / pnpm JS workspaces
  const jsPatterns: string[] = [];
  let jsEco: WorkspaceEcosystem = 'npm';
  const rootPkgRaw = await fs.readFile(safeResolveInside(safeRoot, 'package.json'), 'utf8').catch(() => '');
  if (rootPkgRaw) {
    try {
      const rootPkg = JSON.parse(rootPkgRaw) as { workspaces?: string[] | { packages?: string[] } };
      if (Array.isArray(rootPkg.workspaces)) jsPatterns.push(...rootPkg.workspaces);
      else if (Array.isArray(rootPkg.workspaces?.packages)) jsPatterns.push(...rootPkg.workspaces.packages);
    } catch {
      // Ignore invalid JSON
    }
  }
  const pnpmRaw = await fs.readFile(safeResolveInside(safeRoot, 'pnpm-workspace.yaml'), 'utf8').catch(() => '');
  if (pnpmRaw) {
    try {
      const parsed = YAML.parse(pnpmRaw) as { packages?: string[] } | null;
      if (Array.isArray(parsed?.packages)) {
        jsEco = 'pnpm';
        jsPatterns.push(...parsed.packages);
      }
    } catch {
      // Ignore malformed YAML
    }
  }

  for (const relDir of await expandWorkspacePatterns(safeRoot, jsPatterns)) {
    const pkgRaw = await fs.readFile(safeResolveInside(safeRoot, `${relDir}/package.json`), 'utf8').catch(() => '');
    if (!pkgRaw) continue;
    try {
      const pj = JSON.parse(pkgRaw) as {
        name?: string;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        peerDependencies?: Record<string, string>;
      };
      const deps = Array.from(
        new Set([
          ...Object.keys(pj.dependencies ?? {}),
          ...Object.keys(pj.devDependencies ?? {}),
          ...Object.keys(pj.peerDependencies ?? {})
        ])
      );
      registerWs({
        id: pj.name || relDir,
        name: pj.name || relDir,
        relPath: relDir,
        ecosystem: jsEco,
        dependencies: deps
      });
    } catch {
      // Skip unparseable member package.json
    }
  }

  // 2. Cargo [workspace]
  const cargoRaw = await fs.readFile(safeResolveInside(safeRoot, 'Cargo.toml'), 'utf8').catch(() => '');
  if (cargoRaw) {
    try {
      const parsed = toml.parse(cargoRaw) as { workspace?: { members?: string[] } };
      const members = Array.isArray(parsed.workspace?.members) ? parsed.workspace.members : [];
      for (const relDir of await expandWorkspacePatterns(safeRoot, members)) {
        const memRaw = await fs.readFile(safeResolveInside(safeRoot, `${relDir}/Cargo.toml`), 'utf8').catch(() => '');
        let crateName = path.posix.basename(relDir);
        const deps: string[] = [];
        if (memRaw) {
          try {
            const memToml = toml.parse(memRaw) as { package?: { name?: string }; dependencies?: Record<string, unknown> };
            if (memToml.package?.name) crateName = memToml.package.name;
            deps.push(...Object.keys(memToml.dependencies ?? {}));
          } catch {
            // Keep default crateName
          }
        }
        registerWs({ id: `cargo:${crateName}`, name: crateName, relPath: relDir, ecosystem: 'cargo', dependencies: deps });
      }
    } catch {
      // Ignore invalid Cargo.toml
    }
  }

  // 3. Go workspaces (`go.work`)
  const goWorkRaw = await fs.readFile(safeResolveInside(safeRoot, 'go.work'), 'utf8').catch(() => '');
  if (goWorkRaw) {
    const useMatches = Array.from(goWorkRaw.matchAll(/(?:use\s+\(([\s\S]*?)\)|^\s*use\s+(\S+))/gm));
    const relPaths: string[] = [];
    for (const m of useMatches) {
      if (m[1]) {
        for (const line of m[1].split(/\r?\n/)) {
          const clean = line.trim().replace(/\/\/.*$/, '').replace(/^["']|["']$/g, '').replace(/^\.\//, '');
          if (clean) relPaths.push(clean);
        }
      } else if (m[2]) {
        relPaths.push(m[2].replace(/^["']|["']$/g, '').replace(/^\.\//, ''));
      }
    }
    for (const relDir of relPaths) {
      const goMod = await fs.readFile(safeResolveInside(safeRoot, `${relDir}/go.mod`), 'utf8').catch(() => '');
      const modName = /^\s*module\s+(\S+)/m.exec(goMod)?.[1] || relDir;
      const reqs = Array.from(goMod.matchAll(/^\s*([A-Za-z0-9_./-]+)\s+v[0-9]/gm)).map((x) => x[1]!);
      registerWs({ id: `go:${modName}`, name: modName, relPath: relDir, ecosystem: 'go', dependencies: reqs });
    }
  }

  // 4. Git submodules (`.gitmodules`)
  const gitmodulesRaw = await fs.readFile(safeResolveInside(safeRoot, '.gitmodules'), 'utf8').catch(() => '');
  const submodules = gitmodulesRaw ? parseGitmodulesText(gitmodulesRaw) : [];

  const wsByName = new Map(workspaces.map((w) => [w.name, w]));
  const edges: WorkspaceTopologySummary['edges'] = [];
  for (const ws of workspaces) {
    for (const dep of ws.dependencies) {
      const target = wsByName.get(dep);
      if (target && target.id !== ws.id) {
        edges.push({ from: ws.id, to: target.id, kind: 'workspace-dep' });
      }
    }
  }

  return { repoPath: safeRoot, workspaces, submodules, edges };
}

/**
 * Compute topological downstream blast radius across monorepo packages, submodules,
 * and cross-repository `repo_groups` services using `graphology` (`B10`).
 */
export async function computeCrossWorkspaceBlastRadius(options: {
  repoPath: string;
  modifiedFiles: string[];
  astNodes?: AstNodeRecord[];
  astEdges?: AstEdgeRecord[];
  db?: CodePulseDatabase;
  crossServices?: CrossRepoServiceSpec[];
}): Promise<CrossWorkspaceBlastRadiusResult> {
  const topology = await discoverMonorepoWorkspacesAndSubmodules(options.repoPath);
  const modifiedPosix = options.modifiedFiles.map((f) => toPosixPath(f).replace(/^\.\//, ''));

  const g = new DirectedGraph<{ kind: string; relPath?: string; name: string }>();
  for (const ws of topology.workspaces) {
    if (!g.hasNode(ws.id)) g.addNode(ws.id, { kind: ws.ecosystem, relPath: ws.relPath, name: ws.name });
  }
  for (const sub of topology.submodules) {
    const id = `sub:${sub.relPath}`;
    if (!g.hasNode(id)) g.addNode(id, { kind: 'git-submodule', relPath: sub.relPath, name: sub.name });
  }
  for (const e of topology.edges) {
    if (g.hasNode(e.from) && g.hasNode(e.to) && !g.hasEdge(e.from, e.to)) {
      // Directed edge target -> consumer so BFS outbound follows impacted dependents!
      g.addEdge(e.to, e.from, { kind: e.kind });
    }
  }

  const findOwningWorkspace = (fileRel: string): string | null => {
    const matches = topology.workspaces
      .filter((w) => fileRel === w.relPath || fileRel.startsWith(`${w.relPath}/`))
      .sort((a, b) => b.relPath.length - a.relPath.length);
    if (matches[0]) return matches[0].id;
    const subMatch = topology.submodules.find((s) => fileRel === s.relPath || fileRel.startsWith(`${s.relPath}/`));
    return subMatch ? `sub:${subMatch.relPath}` : null;
  };

  // Augment graph with AST cross-package or submodule import edges
  if (options.astEdges?.length) {
    for (const edge of options.astEdges) {
      if (edge.kind !== 'imports') continue;
      const consumerWs = findOwningWorkspace(toPosixPath(edge.file));
      if (!consumerWs) continue;
      const targetWs =
        topology.workspaces.find((w) => edge.targetName === w.name || edge.targetName.startsWith(`${w.name}/`))?.id ??
        (() => {
          const sub = topology.submodules.find((s) => edge.targetName.includes(s.relPath));
          return sub ? `sub:${sub.relPath}` : null;
        })();
      if (targetWs && targetWs !== consumerWs && g.hasNode(targetWs) && g.hasNode(consumerWs) && !g.hasEdge(targetWs, consumerWs)) {
        g.addEdge(targetWs, consumerWs, { kind: 'ast-import' });
      }
    }
  }

  // Match touched workspaces & submodules
  const modifiedWorkspaceSet = new Set<string>();
  const touchedSubmodules = new Set<string>();
  for (const fileRel of modifiedPosix) {
    const owner = findOwningWorkspace(fileRel);
    if (owner) {
      if (owner.startsWith('sub:')) touchedSubmodules.add(owner.slice(4));
      else modifiedWorkspaceSet.add(owner);
    }
    for (const sub of topology.submodules) {
      if (fileRel === sub.relPath || fileRel.startsWith(`${sub.relPath}/`)) {
        touchedSubmodules.add(sub.relPath);
      }
    }
  }

  // BFS topological impact traversal across dependency consumers
  const queue = [...modifiedWorkspaceSet, ...Array.from(touchedSubmodules).map((s) => `sub:${s}`)];
  const visited = new Set<string>(queue);
  const topologicalImpactOrder: string[] = [];
  const impactedWorkspaces = new Set<string>();

  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const next of g.outNeighbors(cur)) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
        topologicalImpactOrder.push(next);
        if (next.startsWith('sub:')) touchedSubmodules.add(next.slice(4));
        else impactedWorkspaces.add(next);
      }
    }
  }

  // Collect modified API routes & check cross-repo / repo_group service consumers
  const modifiedFileSet = new Set(modifiedPosix);
  const affectedEndpoints = Array.from(
    new Set(
      (options.astNodes ?? [])
        .filter((n) => n.kind === 'route' && modifiedFileSet.has(toPosixPath(n.file)))
        .map((n) => n.name)
    )
  );

  const impactedServices: CrossWorkspaceBlastRadiusResult['impactedServices'] = [];
  const candidateServices: CrossRepoServiceSpec[] = [...(options.crossServices ?? [])];
  if (options.db) {
    const groups = options.db.listRepoGroups();
    for (const grp of groups) {
      for (const rid of grp.repoIds) {
        const rec = options.db.getRepo(rid);
        if (!rec) continue;
        const nodes = options.db.getAstNodesForRepo(rid);
        const routes = nodes.filter((n) => n.kind === 'route').map((n) => n.name);
        candidateServices.push({ repoId: rid, name: rec.name, role: grp.name, routes });
      }
    }
  }

  for (const svc of candidateServices) {
    for (const ep of affectedEndpoints) {
      const epPath = ep.split(/\s+/).pop() || ep;
      if (svc.consumesEndpoints?.some((c) => c.includes(epPath) || epPath.includes(c))) {
        impactedServices.push({ repoId: svc.repoId, name: svc.name, via: `endpoint ${ep}` });
        break;
      }
    }
  }

  const riskScore = Math.min(
    100,
    modifiedWorkspaceSet.size * 15 +
      impactedWorkspaces.size * 22 +
      touchedSubmodules.size * 18 +
      impactedServices.length * 25 +
      affectedEndpoints.length * 10
  );

  return {
    modifiedFiles: modifiedPosix,
    modifiedWorkspaces: Array.from(modifiedWorkspaceSet),
    impactedWorkspaces: Array.from(impactedWorkspaces),
    topologicalImpactOrder,
    impactedSubmodules: Array.from(touchedSubmodules),
    impactedServices,
    affectedEndpoints,
    riskScore
  };
}
