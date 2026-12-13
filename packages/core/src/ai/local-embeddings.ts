import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { isStrictOfflineMode } from '../utils/platform.js';

export const LOCAL_EMBEDDING_DIM = 384;
export const DEFAULT_LOCAL_EMBEDDING_MODEL = 'Xenova/all-MiniLM-L6-v2';

type FeatureExtractionPipeline = (
  text: string | string[],
  options?: { pooling?: 'mean' | 'cls' | 'none'; normalize?: boolean }
) => Promise<{ data: Float32Array | number[] }>;

let cachedPipelinePromise: Promise<FeatureExtractionPipeline | null> | null = null;

function resolveModelsCacheDir(customDir?: string): string {
  if (customDir && customDir.trim()) return path.resolve(customDir.trim());
  if (process.env.CODEPULSE_MODELS_DIR) return path.resolve(process.env.CODEPULSE_MODELS_DIR);
  if (process.platform === 'win32' && process.env.APPDATA) {
    return path.join(process.env.APPDATA, 'CodePulse', 'models');
  }
  return path.join(os.homedir(), '.codepulse', 'models');
}

function splitIdentifierTerms(text: string): string[] {
  const spaced = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[^a-zA-Z0-9_]+/g, ' ')
    .toLowerCase();
  const words = spaced.split(/\s+/).filter((w) => w.length >= 2);
  const tokens: string[] = [];
  for (const w of words) {
    tokens.push(w);
    if (w.length >= 4) {
      for (let i = 0; i <= w.length - 3; i++) {
        tokens.push(`~${w.slice(i, i + 3)}`);
      }
    }
  }
  return tokens;
}

/**
 * Deterministic zero-network 384-d L2-normalized embedding vector (Air-Gap / CI / Offline fallback).
 * Preserves lexical, camelCase/snake_case identifier, and subword trigram similarity cleanly.
 */
export function computeDeterministicEmbedding(text: string): Float32Array {
  const vec = new Float32Array(LOCAL_EMBEDDING_DIM);
  const clean = String(text || '').slice(0, 12_000);
  if (!clean.trim()) {
    vec[0] = 1;
    return vec;
  }

  const tokens = splitIdentifierTerms(clean);
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const digest = crypto.createHash('sha1').update(tok).digest();
    const bucketA = digest.readUInt16BE(0) % LOCAL_EMBEDDING_DIM;
    const signA = (digest[2]! & 1) === 0 ? 1 : -1;
    const bucketB = digest.readUInt16BE(4) % LOCAL_EMBEDDING_DIM;
    const signB = (digest[6]! & 1) === 0 ? 1 : -1;
    const weight = tok.startsWith('~') ? 0.45 : 1.0;
    vec[bucketA] = (vec[bucketA] ?? 0) + signA * weight;
    vec[bucketB] = (vec[bucketB] ?? 0) + signB * weight * 0.5;
    if (i + 1 < tokens.length && !tok.startsWith('~') && !tokens[i + 1]!.startsWith('~')) {
      const bigramDigest = crypto.createHash('sha1').update(`${tok}:${tokens[i + 1]}`).digest();
      const bBucket = bigramDigest.readUInt16BE(0) % LOCAL_EMBEDDING_DIM;
      const bSign = (bigramDigest[2]! & 1) === 0 ? 1 : -1;
      vec[bBucket] = (vec[bBucket] ?? 0) + bSign * 0.75;
    }
  }

  let norm = 0;
  for (let i = 0; i < vec.length; i++) norm += vec[i]! * vec[i]!;
  norm = Math.sqrt(norm);
  if (norm > 0) {
    for (let i = 0; i < vec.length; i++) vec[i] = vec[i]! / norm;
  } else {
    vec[0] = 1;
  }
  return vec;
}

export function cosineSimilarityFloat32(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < len; i++) {
    const va = a[i]!;
    const vb = b[i]!;
    dot += va * vb;
    na += va * va;
    nb += vb * vb;
  }
  if (na <= 0 || nb <= 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

async function hasCachedNeuralModel(cacheDir: string): Promise<boolean> {
  try {
    const modelDir = path.join(cacheDir, 'Xenova', 'all-MiniLM-L6-v2');
    const st = await fs.stat(modelDir);
    return st.isDirectory();
  } catch {
    return false;
  }
}

async function getNeuralWasmPipeline(options: {
  allowModelDownload?: boolean;
  airGapMode?: boolean;
  cacheDir?: string;
}): Promise<FeatureExtractionPipeline | null> {
  if (process.env.CODEPULSE_DISABLE_NEURAL_EMBEDDINGS === '1') return null;
  const cacheDir = resolveModelsCacheDir(options.cacheDir);
  const canDownload = Boolean(options.allowModelDownload && !isStrictOfflineMode(options.airGapMode));
  const isCached = await hasCachedNeuralModel(cacheDir);
  if (!isCached && !canDownload) return null;

  if (!cachedPipelinePromise) {
    cachedPipelinePromise = (async () => {
      try {
        await fs.mkdir(cacheDir, { recursive: true });
        const transformers = await import('@huggingface/transformers');
        const env = transformers.env;
        if (env) {
          env.cacheDir = cacheDir;
          env.allowLocalModels = true;
          env.allowRemoteModels = canDownload;
          if (env.backends?.onnx?.wasm) {
            env.backends.onnx.wasm.numThreads = 1;
          }
        }
        const pipe = await (transformers.pipeline as unknown as (
          task: string,
          model: string,
          opts: Record<string, unknown>
        ) => Promise<FeatureExtractionPipeline>)('feature-extraction', DEFAULT_LOCAL_EMBEDDING_MODEL, {
          device: 'wasm',
          dtype: 'q8'
        });
        return pipe;
      } catch {
        return null;
      }
    })();
  }
  return cachedPipelinePromise;
}

/**
 * Generate a 384-d L2-normalized embedding vector for code slices, queries, or Project Brain entries.
 * Uses quantized ONNX WASM (`@huggingface/transformers` + `Xenova/all-MiniLM-L6-v2`) when cached or
 * explicitly enabled, and falls back deterministically in Air-Gap/CI/offline environments.
 */
export async function generateLocalEmbedding(
  text: string,
  options: {
    useNeural?: boolean;
    allowModelDownload?: boolean;
    airGapMode?: boolean;
    cacheDir?: string;
  } = {}
): Promise<{ vector: Float32Array; backend: 'transformers-wasm' | 'deterministic-384' }> {
  const snippet = String(text || '').trim().slice(0, 6000);
  if (!snippet) {
    return { vector: computeDeterministicEmbedding(''), backend: 'deterministic-384' };
  }

  if (options.useNeural !== false) {
    const pipe = await getNeuralWasmPipeline(options);
    if (pipe) {
      try {
        const out = await pipe(snippet, { pooling: 'mean', normalize: true });
        if (out?.data && out.data.length === LOCAL_EMBEDDING_DIM) {
          return {
            vector: out.data instanceof Float32Array ? out.data : new Float32Array(out.data),
            backend: 'transformers-wasm'
          };
        }
      } catch {
        // Cleanly fall back to deterministic 384-d embedding
      }
    }
  }

  return {
    vector: computeDeterministicEmbedding(snippet),
    backend: 'deterministic-384'
  };
}
