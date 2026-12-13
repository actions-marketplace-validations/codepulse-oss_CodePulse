import fs from 'node:fs/promises';
import path from 'node:path';
import Parser from 'web-tree-sitter';
import { LRUCache } from 'lru-cache';
import type { AstEdgeRecord, AstNodeRecord, BlastRadiusQueryResult } from '../types/review.js';
import type { CodePulseDatabase } from '../db/database.js';
import {
  extractSfcScriptPreservingLines,
  resolveSafeDirectory,
  safeResolveInside,
  sha256,
  toPosixPath
} from '../utils/platform.js';
import { EXT_TO_LANGUAGE, WasmParserPool } from './wasm-pool.js';
import { loadIgnoreMatcher, walkIndexableSourceFiles } from './linguist-filter.js';
import { extractAstFromSyntaxTree, extractFallbackAst } from './extractors.js';

export interface IndexSummary {
  totalFilesScanned: number;
  reindexedFiles: number;
  removedFiles: number;
  skippedUnchanged: number;
  totalNodes: number;
  totalEdges: number;
}

export class TreeSitterGraphIndexer {
  private static repoLocks = new Map<string, Promise<unknown>>();
  private static astFileCache = new LRUCache<string, { nodes: AstNodeRecord[]; edges: AstEdgeRecord[] }>({
    max: 600,
    maxSize: 32 * 1024 * 1024,
    sizeCalculation: (val) => Math.max(128, (val.nodes.length + val.edges.length) * 160)
  });

  constructor(private readonly db: CodePulseDatabase) {}

  static async ensureInitialized(): Promise<void> {
    return WasmParserPool.ensureInit();
  }

  static resolveWasmDir(): string | null {
    return WasmParserPool.resolveWasmDir();
  }

  static async loadLanguageForExt(ext: string): Promise<{ lang: string; language: Parser.Language } | null> {
    return WasmParserPool.loadLanguageForExt(ext);
  }

  /**
   * Incrementally index a repository using `web-tree-sitter` WASM grammars.
   * Serialized per `repoId` to avoid SQLite write collisions, yields cleanly to the event loop,
   * and supports cooperative `AbortSignal` cancellation.
   */
  async indexRepository(
    repoId: string,
    repoPath: string,
    onlyFiles?: string[],
    signal?: AbortSignal
  ): Promise<IndexSummary> {
    if (signal?.aborted) {
      throw new DOMException('AST indexing aborted', 'AbortError');
    }

    const previous = TreeSitterGraphIndexer.repoLocks.get(repoId) ?? Promise.resolve();
    let releaseLock: () => void = () => {};
    const myGate = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    const chained = previous.catch(() => undefined).then(() => myGate);
    TreeSitterGraphIndexer.repoLocks.set(repoId, chained);

    await previous.catch(() => undefined);
    try {
      return await this.runIndexRepository(repoId, repoPath, onlyFiles, signal);
    } finally {
      releaseLock();
      if (TreeSitterGraphIndexer.repoLocks.get(repoId) === chained) {
        TreeSitterGraphIndexer.repoLocks.delete(repoId);
      }
    }
  }

  private async runIndexRepository(
    repoId: string,
    repoPath: string,
    onlyFiles?: string[],
    signal?: AbortSignal
  ): Promise<IndexSummary> {
    if (signal?.aborted) {
      throw new DOMException('AST indexing aborted', 'AbortError');
    }

    const safeRoot = resolveSafeDirectory(repoPath);
    await WasmParserPool.ensureInit();
    const ig = await loadIgnoreMatcher(safeRoot);
    const cache = this.db.getFileCacheMap(repoId);

    const candidateFiles = onlyFiles
      ? onlyFiles.map(toPosixPath)
      : await walkIndexableSourceFiles(safeRoot, ig);

    const candidateSet = new Set(candidateFiles);
    let reindexedFiles = 0;
    let skippedUnchanged = 0;
    let removedFiles = 0;

    if (!onlyFiles) {
      for (const cachedFile of cache.keys()) {
        if (!candidateSet.has(cachedFile)) {
          this.db.removeFileAst(repoId, cachedFile);
          removedFiles++;
        }
      }
    }

    const parser = new Parser();

    try {
      for (let i = 0; i < candidateFiles.length; i++) {
        if (signal?.aborted) {
          throw new DOMException('AST indexing aborted', 'AbortError');
        }
        if (i > 0 && i % 5 === 0) {
          await new Promise<void>((r) => setImmediate(r));
        }

        const relFile = candidateFiles[i]!;
        let content: string;
        let fileSizeBytes = 0;
        try {
          const absFile = safeResolveInside(safeRoot, relFile);
          const stat = await fs.stat(absFile);
          if (!stat.isFile() || stat.size > 4_000_000) continue;
          fileSizeBytes = stat.size;
          content = await fs.readFile(absFile, 'utf8');
        } catch {
          if (cache.has(relFile)) {
            this.db.removeFileAst(repoId, relFile);
            removedFiles++;
          }
          continue;
        }

        const firstNewline = content.indexOf('\n');
        const firstLineLen = firstNewline >= 0 ? firstNewline : content.length;
        if (firstLineLen > 10_000) continue;

        const fileSha = sha256(content);
        if (cache.get(relFile) === fileSha) {
          skippedUnchanged++;
          continue;
        }

        const ext = path.extname(relFile).toLowerCase();
        const langMeta = EXT_TO_LANGUAGE[ext] ?? { lang: 'generic', wasm: '' };
        const useWasm = Boolean(langMeta.wasm) && fileSizeBytes <= 524_288;
        const language = useWasm ? await WasmParserPool.loadLanguage(langMeta.wasm) : null;

        let nodes: AstNodeRecord[] = [];
        let edges: AstEdgeRecord[] = [];

        const sfc = extractSfcScriptPreservingLines(relFile, content);
        if (sfc?.hasScript) {
          if (language) {
            parser.setLanguage(language);
            const sfcTree = parser.parse(content);
            if (sfcTree) {
              ({ nodes, edges } = extractAstFromSyntaxTree(repoId, relFile, langMeta.lang, content, sfcTree));
              sfcTree.delete();
            }
          }
          const tsxLang = useWasm
            ? await WasmParserPool.loadLanguage(
                sfc.virtualExt === '.tsx' ? 'tree-sitter-tsx.wasm' : 'tree-sitter-typescript.wasm'
              )
            : null;
          let scriptRes: { nodes: AstNodeRecord[]; edges: AstEdgeRecord[] };
          if (tsxLang) {
            parser.setLanguage(tsxLang);
            const tree = parser.parse(sfc.projectedContent);
            if (tree) {
              scriptRes = extractAstFromSyntaxTree(repoId, relFile, langMeta.lang, sfc.projectedContent, tree);
              tree.delete();
            } else {
              scriptRes = { nodes: [], edges: [] };
            }
          } else {
            scriptRes = extractFallbackAst(repoId, relFile, 'typescript', sfc.projectedContent);
          }
          const seenNodeIds = new Set(nodes.map((n) => n.id));
          for (const sn of scriptRes.nodes) {
            if (!seenNodeIds.has(sn.id)) {
              seenNodeIds.add(sn.id);
              nodes.push(sn);
            }
          }
          edges.push(...scriptRes.edges);
        } else if (language) {
          parser.setLanguage(language);
          const tree = parser.parse(content);
          if (tree) {
            ({ nodes, edges } = extractAstFromSyntaxTree(repoId, relFile, langMeta.lang, content, tree));
            tree.delete();
          }
        } else {
          ({ nodes, edges } = extractFallbackAst(repoId, relFile, langMeta.lang, content));
        }

        TreeSitterGraphIndexer.astFileCache.set(`${repoId}:${fileSha}`, { nodes, edges });
        this.db.replaceFileAst(repoId, relFile, fileSha, langMeta.lang, nodes, edges);
        reindexedFiles++;
      }
    } finally {
      parser.delete();
    }

    const allNodes = this.db.getAstNodesForRepo(repoId);
    const allEdges = this.db.getAstEdgesForRepo(repoId);

    return {
      totalFilesScanned: candidateFiles.length,
      reindexedFiles,
      removedFiles,
      skippedUnchanged,
      totalNodes: allNodes.length,
      totalEdges: allEdges.length
    };
  }

  /**
   * Compute blast radius and minimal-context slices for a set of modified files/symbols.
   */
  queryBlastRadius(
    repoId: string,
    changedFiles: string[],
    changedSymbols: string[] = []
  ): BlastRadiusQueryResult {
    const nodes = this.db.getAstNodesForRepo(repoId);
    const edges = this.db.getAstEdgesForRepo(repoId);

    const changedFileSet = new Set(changedFiles.map(toPosixPath));
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    const modifiedNodes = nodes.filter(
      (n) =>
        changedFileSet.has(n.file) &&
        n.kind !== 'module' &&
        (changedSymbols.length === 0 || changedSymbols.includes(n.name))
    );
    const modifiedNames = new Set([
      ...modifiedNodes.map((n) => n.name),
      ...changedSymbols
    ]);

    const directCallers: Array<{ file: string; name: string; line: number }> = [];
    const dependentSet = new Set<string>();
    const testSet = new Set<string>();
    const contextSlices: Array<{ file: string; lineStart: number; lineEnd: number; reason: string }> = [];

    for (const edge of edges) {
      const sourceNode = nodeById.get(edge.sourceNodeId);
      if (!sourceNode) continue;

      const isMatchingSymbolCall =
        (edge.kind === 'calls' || edge.kind === 'tests' || edge.kind === 'inherits') &&
        modifiedNames.has(edge.targetName);

      const isMatchingFileImport =
        edge.kind === 'imports' &&
        changedFiles.some((cf) => {
          const base = path.basename(cf, path.extname(cf));
          return edge.targetName.endsWith(base) || edge.targetName.includes(cf.replace(/\.[^.]+$/, ''));
        });

      if (!isMatchingSymbolCall && !isMatchingFileImport) continue;
      if (changedFileSet.has(sourceNode.file)) continue;

      dependentSet.add(sourceNode.file);
      if (sourceNode.kind === 'test' || edge.kind === 'tests') {
        testSet.add(sourceNode.file);
      } else {
        directCallers.push({
          file: sourceNode.file,
          name: sourceNode.name,
          line: edge.line
        });
      }

      contextSlices.push({
        file: sourceNode.file,
        lineStart: sourceNode.lineStart,
        lineEnd: Math.min(sourceNode.lineEnd, sourceNode.lineStart + 40),
        reason: `${edge.kind} -> ${edge.targetName}`
      });
    }

    let riskScore = Math.min(35, changedFiles.length * 6);
    riskScore += Math.min(35, directCallers.length * 7);
    riskScore += Math.min(20, dependentSet.size * 4);
    const touchesSensitiveDomain = changedFiles.some((f) =>
      /(auth|rbac|payment|billing|stripe|wallet|checkout|migration|sql|crypto|security|admin|webhook)/i.test(f)
    );
    if (touchesSensitiveDomain) riskScore += 18;
    if (testSet.size === 0 && directCallers.length > 0) riskScore += 10;
    riskScore = Math.max(0, Math.min(100, riskScore));

    return {
      riskScore,
      directCallers: directCallers.slice(0, 30),
      dependents: Array.from(dependentSet).slice(0, 30),
      affectedTests: Array.from(testSet).slice(0, 20),
      contextSlices: contextSlices.slice(0, 25)
    };
  }
}
