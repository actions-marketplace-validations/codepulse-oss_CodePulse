import fs from 'node:fs/promises';
import path from 'node:path';
import envPaths from 'env-paths';
import { isStrictOfflineMode } from '../utils/platform.js';
import {
  PROVIDER_REGISTRY,
  classifyModelFreeTier,
  compareNaturalAlpha,
  getRegisteredProvidersSorted,
  isChatCodeCapableModelId,
  resolveProviderDescriptor,
  type FreeTierKind,
  type ProviderRegistryEntry
} from './provider-registry.js';

export interface DiscoveredModel {
  id: string;
  fullId: string;
  displayName: string;
  providerId: string;
  providerName: string;
  isFree: boolean;
  freeTierKind: FreeTierKind;
  contextWindow?: number;
  supportsVision?: boolean;
  supportsReasoning?: boolean;
  source: 'live' | 'cache' | 'fallback';
}

export interface DiscoveredCatalog {
  providers: ProviderRegistryEntry[];
  freeModels: DiscoveredModel[];
  paidModels: DiscoveredModel[];
  allModels: DiscoveredModel[];
  cacheUpdatedAt?: string;
  fromCache: boolean;
}

const DEFAULT_CACHE_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

function getDefaultCachePath(): string {
  const paths = envPaths('CodePulse', { suffix: '' });
  return path.join(paths.cache, 'models-catalog-v1.json');
}

function isLocalUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  } catch {
    return false;
  }
}

function humanizeModelId(id: string): string {
  const bare = id.includes('/') ? id.split('/').slice(-1)[0]! : id;
  return bare.replace(/:free$/i, ' (Free)').replace(/-free$/i, ' (Free)');
}

/**
 * Parse live provider `/models` (or Ollama `/api/tags`, Gemini `/v1beta/models`) JSON payloads
 * into normalized, chat/code-capable `DiscoveredModel[]`.
 */
export function parseProviderModelsResponse(
  provider: ProviderRegistryEntry,
  payload: unknown
): DiscoveredModel[] {
  const rawItems: Array<Record<string, unknown>> = [];
  if (Array.isArray(payload)) {
    for (const x of payload) if (x && typeof x === 'object') rawItems.push(x as Record<string, unknown>);
  } else if (payload && typeof payload === 'object') {
    const obj = payload as Record<string, unknown>;
    const list = Array.isArray(obj.data)
      ? obj.data
      : Array.isArray(obj.models)
        ? obj.models
        : [];
    for (const x of list) if (x && typeof x === 'object') rawItems.push(x as Record<string, unknown>);
  }

  const out: DiscoveredModel[] = [];
  const seen = new Set<string>();

  for (const item of rawItems) {
    // Gemini native shape: { name: "models/gemini-2.5-flash", supportedGenerationMethods: ["generateContent"], ... }
    if (provider.protocol === 'gemini-native') {
      const methods = Array.isArray(item.supportedGenerationMethods)
        ? item.supportedGenerationMethods.map(String)
        : [];
      if (methods.length > 0 && !methods.includes('generateContent')) continue;
      const rawName = String(item.name ?? item.id ?? '').replace(/^models\//, '').trim();
      if (!rawName || seen.has(rawName) || !isChatCodeCapableModelId(rawName)) continue;
      seen.add(rawName);
      const displayName = String(item.displayName ?? humanizeModelId(rawName)).trim();
      const { isFree, freeTierKind } = classifyModelFreeTier({
        id: rawName,
        displayName,
        providerId: provider.id,
        hasFreeTier: provider.hasFreeTier
      });
      out.push({
        id: rawName,
        fullId: `${provider.id}/${rawName}`,
        displayName,
        providerId: provider.id,
        providerName: provider.name,
        isFree,
        freeTierKind,
        contextWindow: typeof item.inputTokenLimit === 'number' ? item.inputTokenLimit : undefined,
        supportsVision: /gemini-(?:1\.5|2\.|3\.)/i.test(rawName),
        supportsReasoning: /thinking|2\.5|3\./i.test(rawName),
        source: 'live'
      });
      continue;
    }

    // Ollama `/api/tags` shape: { models: [{ name: "qwen2.5-coder:14b", ... }] }
    const rawId = String(item.id ?? item.name ?? item.model ?? '').trim();
    if (!rawId || seen.has(rawId)) continue;

    const arch = item.architecture && typeof item.architecture === 'object'
      ? (item.architecture as Record<string, unknown>)
      : undefined;
    const outputModalities = Array.isArray(arch?.output_modalities)
      ? arch.output_modalities.map(String)
      : undefined;
    const inputModalities = Array.isArray(arch?.input_modalities)
      ? arch.input_modalities.map(String)
      : undefined;

    if (!isChatCodeCapableModelId(rawId, outputModalities)) continue;
    seen.add(rawId);

    const pricing = item.pricing && typeof item.pricing === 'object'
      ? (item.pricing as Record<string, unknown>)
      : undefined;
    const displayName = String(item.display_name ?? item.displayName ?? item.name ?? humanizeModelId(rawId)).trim();
    const { isFree, freeTierKind } = classifyModelFreeTier({
      id: rawId,
      displayName,
      providerId: provider.id,
      isLocal: provider.isLocal,
      hasFreeTier: provider.hasFreeTier,
      pricingPrompt: pricing?.prompt as number | string | null | undefined,
      pricingCompletion: pricing?.completion as number | string | null | undefined
    });

    const ctxVal =
      typeof item.context_length === 'number'
        ? item.context_length
        : typeof item.context_window === 'number'
          ? item.context_window
          : typeof item.max_model_len === 'number'
            ? item.max_model_len
            : undefined;
    const supportedParams = Array.isArray(item.supported_parameters)
      ? item.supported_parameters.map((x) => String(x).toLowerCase())
      : [];
    const supportsVision = Boolean(
      inputModalities?.some((m) => m.toLowerCase() === 'image') ||
      /\b(?:vision|vl|4o|gemini-2|claude-sonnet-4|claude-3\.|pixtral)\b/i.test(rawId)
    );
    const supportsReasoning = Boolean(
      supportedParams.includes('reasoning') ||
      supportedParams.includes('include_reasoning') ||
      /\b(?:r1|o1|o3|o4|reasoner|thinking|deepseek-v3|sonnet-4|opus-4|qwq)\b/i.test(rawId)
    );

    out.push({
      id: rawId,
      fullId: `${provider.id}/${rawId}`,
      displayName,
      providerId: provider.id,
      providerName: provider.name,
      isFree,
      freeTierKind,
      ...(ctxVal ? { contextWindow: ctxVal } : {}),
      supportsVision,
      supportsReasoning,
      source: 'live'
    });
  }

  return out;
}

function buildFallbackModelsForProvider(provider: ProviderRegistryEntry): DiscoveredModel[] {
  return provider.defaultModels
    .filter((id) => isChatCodeCapableModelId(id))
    .map((id) => {
      const displayName = humanizeModelId(id);
      const { isFree, freeTierKind } = classifyModelFreeTier({
        id,
        displayName,
        providerId: provider.id,
        isLocal: provider.isLocal,
        hasFreeTier: provider.hasFreeTier
      });
      return {
        id,
        fullId: `${provider.id}/${id}`,
        displayName,
        providerId: provider.id,
        providerName: provider.name,
        isFree,
        freeTierKind,
        supportsVision: /\b(?:vision|vl|4o|gemini-2|claude-sonnet-4|claude-3\.)\b/i.test(id),
        supportsReasoning: provider.supportsReasoningParam || /\b(?:r1|o1|o3|o4|reasoner|thinking|qwq)\b/i.test(id),
        source: 'fallback' as const
      };
    });
}

function sortModelsAlpha(models: DiscoveredModel[]): DiscoveredModel[] {
  return [...models].sort(
    (a, b) =>
      compareNaturalAlpha(a.displayName, b.displayName) ||
      compareNaturalAlpha(a.id, b.id) ||
      compareNaturalAlpha(a.providerName, b.providerName)
  );
}

/**
 * Partition models into dedicated `freeModels` and `paidModels` arrays,
 * strictly sorted A -> Z everywhere.
 */
export function partitionAndSortModels(models: DiscoveredModel[]): {
  freeModels: DiscoveredModel[];
  paidModels: DiscoveredModel[];
  allModels: DiscoveredModel[];
} {
  const free = sortModelsAlpha(models.filter((m) => m.isFree));
  const paid = sortModelsAlpha(models.filter((m) => !m.isFree));
  return {
    freeModels: free,
    paidModels: paid,
    allModels: sortModelsAlpha(models)
  };
}

function fuzzyMatch(haystack: string, needle: string): boolean {
  if (!needle) return true;
  if (haystack.includes(needle)) return true;
  if (needle.length < 3) return false;
  // Compact subsequence match strictly within a single token (prevents cross-word noise like `l...a...m...a`)
  const parts = haystack.split(/[\s/:_.-]+/);
  for (const part of parts) {
    if (!part || part.length < needle.length || part.length > needle.length * 2) continue;
    let ni = 0;
    for (let hi = 0; hi < part.length && ni < needle.length; hi++) {
      if (part[hi] === needle[ni]) ni++;
    }
    if (ni === needle.length) return true;
  }
  return false;
}

/**
 * Fast real-time search across models & providers preserving the dedicated
 * `Free Models` section and strict A -> Z sorting inside every bucket.
 */
export function searchProvidersAndModels(
  catalog: Pick<DiscoveredCatalog, 'providers' | 'allModels'>,
  query: string,
  options: { providerId?: string; freeOnly?: boolean } = {}
): {
  providers: ProviderRegistryEntry[];
  freeModels: DiscoveredModel[];
  paidModels: DiscoveredModel[];
  allModels: DiscoveredModel[];
} {
  const rawQ = String(query ?? '').trim().toLowerCase();
  const tokens = rawQ ? rawQ.split(/\s+/).filter(Boolean) : [];
  const filterProvider = options.providerId
    ? resolveProviderDescriptor(options.providerId)?.id ?? options.providerId.toLowerCase()
    : '';

  const matchingModels = catalog.allModels.filter((m) => {
    if (filterProvider && m.providerId.toLowerCase() !== filterProvider) return false;
    if (options.freeOnly && !m.isFree) return false;
    if (tokens.length === 0) return true;
    const hay = `${m.id} ${m.fullId} ${m.displayName} ${m.providerId} ${m.providerName} ${m.isFree ? 'free' : 'paid'} ${m.freeTierKind === 'local' ? 'local' : ''} ${m.supportsVision ? 'vision' : ''} ${m.supportsReasoning ? 'reasoning' : ''} code`.toLowerCase();
    return tokens.every((tok) => {
      if (tok === 'free') return m.isFree;
      if (tok === 'local') return m.freeTierKind === 'local';
      if (tok === 'vision') return Boolean(m.supportsVision);
      if (tok === 'reasoning') return Boolean(m.supportsReasoning);
      return hay.includes(tok) || (tok.length >= 3 && fuzzyMatch(hay, tok));
    });
  });

  const matchingProviders = [...catalog.providers]
    .filter((p) => {
      if (options.freeOnly && !p.hasFreeTier && !p.isLocal) return false;
      if (tokens.length === 0) return true;
      const hay = `${p.id} ${p.name} ${p.hasFreeTier ? 'free' : ''} ${p.isLocal ? 'local' : ''}`.toLowerCase();
      return tokens.every((tok) => hay.includes(tok) || (tok.length >= 3 && fuzzyMatch(hay, tok)));
    })
    .sort((a, b) => compareNaturalAlpha(a.name, b.name));

  return {
    providers: matchingProviders,
    ...partitionAndSortModels(matchingModels)
  };
}

export interface DiscoverModelsOptions {
  apiKeys?: Record<string, string | undefined>;
  providerIds?: string[];
  refresh?: boolean;
  cachePath?: string;
  cacheTtlMs?: number;
  airGapMode?: boolean;
  fetchImpl?: typeof fetch;
  remoteTimeoutMs?: number;
  localTimeoutMs?: number;
}

interface CachePayload {
  updatedAt: string;
  models: DiscoveredModel[];
}

async function readCache(cachePath: string, ttlMs: number): Promise<CachePayload | null> {
  try {
    const raw = await fs.readFile(cachePath, 'utf8');
    const parsed = JSON.parse(raw) as CachePayload;
    if (!parsed?.updatedAt || !Array.isArray(parsed.models)) return null;
    const age = Date.now() - Date.parse(parsed.updatedAt);
    if (!Number.isFinite(age) || age > ttlMs) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function writeCache(cachePath: string, models: DiscoveredModel[]): Promise<void> {
  try {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    const payload: CachePayload = { updatedAt: new Date().toISOString(), models };
    await fs.writeFile(cachePath, JSON.stringify(payload, null, 2), 'utf8');
  } catch {
    // Non-fatal cache write failure
  }
}

/**
 * Concurrent, non-blocking live model discovery across the 74-provider registry
 * with 12-hour TTL local caching, strict local/remote timeouts, Air-Gap safety,
 * non-chat filtering, Free Models separation, and A -> Z sorting.
 */
export async function discoverModels(options: DiscoverModelsOptions = {}): Promise<DiscoveredCatalog> {
  const providers = getRegisteredProvidersSorted();
  const cachePath = options.cachePath ?? getDefaultCachePath();
  const ttlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const remoteTimeoutMs = options.remoteTimeoutMs ?? 4000;
  const localTimeoutMs = options.localTimeoutMs ?? 1500;
  const strictOffline = isStrictOfflineMode(options.airGapMode);

  if (!options.refresh) {
    const cached = await readCache(cachePath, ttlMs);
    if (cached && cached.models.length > 0) {
      const normalized = cached.models.map((m) => ({ ...m, source: 'cache' as const }));
      return {
        providers,
        ...partitionAndSortModels(normalized),
        cacheUpdatedAt: cached.updatedAt,
        fromCache: true
      };
    }
  }

  const targetIds = options.providerIds?.length
    ? new Set(options.providerIds.map((id) => resolveProviderDescriptor(id)?.id ?? id))
    : null;

  const discovered: DiscoveredModel[] = [];
  const tasks = PROVIDER_REGISTRY.map(async (provider): Promise<DiscoveredModel[]> => {
    if (targetIds && !targetIds.has(provider.id)) {
      return buildFallbackModelsForProvider(provider);
    }
    const apiKey = options.apiKeys?.[provider.id] ?? process.env[provider.envKeyName];
    const hasEndpoint = Boolean(provider.modelsEndpoint && /^https?:\/\//i.test(provider.modelsEndpoint) && !provider.modelsEndpoint.includes('YOUR-RESOURCE') && !provider.modelsEndpoint.includes('ACCOUNT_ID'));
    const canProbeLive =
      hasEndpoint &&
      (provider.isLocal || provider.id === 'pollinations-free' || provider.id === 'open_router' || provider.id === 'kilo' || Boolean(apiKey?.trim())) &&
      (!strictOffline || isLocalUrl(provider.modelsEndpoint));

    if (!canProbeLive || typeof fetchImpl !== 'function') {
      return buildFallbackModelsForProvider(provider);
    }

    const headers: Record<string, string> = { ...(provider.extraHeaders ?? {}) };
    if (apiKey?.trim()) {
      if (provider.authHeader === 'x-api-key') headers['x-api-key'] = apiKey.trim();
      else headers.Authorization = `Bearer ${apiKey.trim()}`;
    }

    const url =
      provider.protocol === 'gemini-native' && apiKey?.trim()
        ? `${provider.modelsEndpoint}?key=${encodeURIComponent(apiKey.trim())}`
        : provider.modelsEndpoint;

    try {
      const res = await fetchImpl(url, {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(provider.isLocal ? localTimeoutMs : remoteTimeoutMs)
      });
      if (!res.ok) return buildFallbackModelsForProvider(provider);
      const json = (await res.json()) as unknown;
      const parsed = parseProviderModelsResponse(provider, json);
      return parsed.length > 0 ? parsed : buildFallbackModelsForProvider(provider);
    } catch {
      return buildFallbackModelsForProvider(provider);
    }
  });

  const results = await Promise.all(tasks);
  for (const list of results) discovered.push(...list);

  // Save cache only when doing full-registry discovery
  if (!targetIds && discovered.some((m) => m.source === 'live')) {
    await writeCache(cachePath, discovered);
  }

  return {
    providers,
    ...partitionAndSortModels(discovered),
    cacheUpdatedAt: new Date().toISOString(),
    fromCache: false
  };
}
