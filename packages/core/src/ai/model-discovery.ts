import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import envPaths from 'env-paths';
import { isBlockedPrivateOrMetadataIp, isExplicitLoopbackHostname, safeFetchWithSsrfPinning } from '../audit/ssrf-fetch.js';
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
  liveProviders?: string[];
  fallbackProviders?: string[];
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
    const itemTier = typeof item.tier === 'string' ? item.tier.toLowerCase() : '';
    const { isFree, freeTierKind } =
      provider.id === 'llm7' && itemTier === 'pro'
        ? { isFree: false, freeTierKind: 'paid' as const }
        : classifyModelFreeTier({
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
  baseUrls?: Record<string, string | undefined>;
  providerIds?: string[];
  refresh?: boolean;
  cacheOnly?: boolean;
  cachePath?: string;
  cacheTtlMs?: number;
  airGapMode?: boolean;
  fetchImpl?: typeof fetch;
  remoteTimeoutMs?: number;
  localTimeoutMs?: number;
}

export interface DiscoverProviderModelsResult {
  ok: boolean;
  providerId: string;
  providerName: string;
  models: DiscoveredModel[];
  freeModels: DiscoveredModel[];
  paidModels: DiscoveredModel[];
  source: 'live' | 'fallback';
  error?: string;
  endpointTried?: string;
}

interface CachePayload {
  updatedAt: string;
  keysFingerprint?: string;
  models: DiscoveredModel[];
}

function computeKeysFingerprint(
  apiKeys: Record<string, string | undefined> = {},
  baseUrls: Record<string, string | undefined> = {}
): string {
  const keysEntries: Array<[string, string]> = [];
  for (const p of PROVIDER_REGISTRY) {
    const k = (apiKeys[p.id] ?? process.env[p.envKeyName] ?? '').trim();
    const b = (baseUrls[p.id] ?? '').trim();
    if (k && k !== 'local') keysEntries.push([`k:${p.id}`, k]);
    if (b) keysEntries.push([`b:${p.id}`, b]);
  }
  if (keysEntries.length === 0) return 'nokeys';
  keysEntries.sort((a, b) => a[0].localeCompare(b[0]));
  return crypto.scryptSync(JSON.stringify(keysEntries), 'cp-catalog-cache-v1', 8).toString('hex');
}

function validateModelDiscoveryUrl(rawUrl: string, allowLoopback: boolean): URL | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (u.username || u.password) return null;
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const explicitLoopback = isExplicitLoopbackHostname(host);
    if (isBlockedPrivateOrMetadataIp(host) && !(allowLoopback && explicitLoopback)) {
      return null;
    }
    return u;
  } catch {
    return null;
  }
}

function stripTrailingSlashes(raw: string): string {
  let s = raw.trim();
  while (s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

function buildModelsEndpointsForProvider(
  provider: ProviderRegistryEntry,
  customBaseUrl?: string,
  hasRealKey = false
): string[] {
  const cleanCustom = stripTrailingSlashes(customBaseUrl ?? '');
  if (cleanCustom) {
    const stripped = cleanCustom
      .replace(/\/chat\/completions$/i, '')
      .replace(/\/messages$/i, '')
      .replace(/\/openai$/i, '');
    if (provider.protocol === 'ollama-native') {
      return [`${stripped.replace(/\/v1$/i, '')}/api/tags`, `${stripped}/models`];
    }
    if (provider.protocol === 'gemini-native') {
      return [`${stripped}/models`];
    }
    if (stripped.endsWith('/models')) return [stripped];
    if (stripped.endsWith('/v1') || stripped.endsWith('/v3') || stripped.endsWith('/v4') || stripped.endsWith('/api/v1')) {
      return [`${stripped}/models`];
    }
    return [`${stripped}/models`, `${stripped}/v1/models`];
  }
  if (provider.id === 'pollinations-free' && hasRealKey) {
    return ['https://gen.pollinations.ai/v1/models', 'https://text.pollinations.ai/models'];
  }
  if (provider.modelsEndpoint && /^https?:\/\//i.test(provider.modelsEndpoint)) {
    return [provider.modelsEndpoint];
  }
  return [];
}

async function readCache(cachePath: string, ttlMs: number, expectedFingerprint?: string): Promise<CachePayload | null> {
  try {
    const raw = await fs.readFile(cachePath, 'utf8');
    const parsed = JSON.parse(raw) as CachePayload;
    if (!parsed?.updatedAt || !Array.isArray(parsed.models)) return null;
    if (expectedFingerprint !== undefined && parsed.keysFingerprint !== expectedFingerprint) {
      return null;
    }
    const age = Date.now() - Date.parse(parsed.updatedAt);
    if (!Number.isFinite(age) || age > ttlMs) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function writeCache(cachePath: string, models: DiscoveredModel[], keysFingerprint: string): Promise<void> {
  try {
    await fs.mkdir(path.dirname(cachePath), { recursive: true });
    const payload: CachePayload = { updatedAt: new Date().toISOString(), keysFingerprint, models };
    await fs.writeFile(cachePath, JSON.stringify(payload, null, 2), 'utf8');
  } catch {
    // Non-fatal cache write failure
  }
}

/**
 * Directly fetch live models for a single provider using the user's API key (or anonymous/local endpoint).
 * Never serves a stale global cache — returns exact `{ source: 'live' | 'fallback', error? }`.
 */
export async function discoverProviderModels(
  providerId: string,
  options: {
    apiKey?: string;
    baseUrl?: string;
    airGapMode?: boolean;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  } = {}
): Promise<DiscoverProviderModelsResult> {
  const provider = resolveProviderDescriptor(providerId);
  if (!provider) {
    return {
      ok: false,
      providerId,
      providerName: providerId,
      models: [],
      freeModels: [],
      paidModels: [],
      source: 'fallback',
      error: `Unknown provider "${providerId}".`
    };
  }
  const injectedFetch = options.fetchImpl;
  const strictOffline = isStrictOfflineMode(options.airGapMode);
  const rawKey = (options.apiKey ?? process.env[provider.envKeyName] ?? '').trim();
  const apiKey = rawKey === 'local' ? '' : rawKey;
  const hasRealKey = apiKey.length > 0;
  const endpoints = buildModelsEndpointsForProvider(provider, options.baseUrl, hasRealKey).filter(
    (u) => !u.includes('YOUR-RESOURCE') && !u.includes('YOUR-WORKSPACE') && !u.includes('ACCOUNT_ID')
  );
  const fallbackList = buildFallbackModelsForProvider(provider);

  const canProbeWithoutKey =
    provider.isLocal ||
    Boolean(options.baseUrl?.trim()) ||
    provider.id === 'pollinations-free' ||
    provider.id === 'open_router' ||
    provider.id === 'kilo' ||
    provider.id === 'llm7';

  if (endpoints.length === 0) {
    const part = partitionAndSortModels(fallbackList);
    return {
      ok: true,
      providerId: provider.id,
      providerName: provider.name,
      models: part.allModels,
      freeModels: part.freeModels,
      paidModels: part.paidModels,
      source: 'fallback',
      error: `${provider.name} does not expose a live /models endpoint${provider.baseUrl.includes('YOUR-') ? ' until you enter your custom Base URL' : ''}.`
    };
  }
  if (!hasRealKey && !canProbeWithoutKey) {
    const part = partitionAndSortModels(fallbackList);
    return {
      ok: true,
      providerId: provider.id,
      providerName: provider.name,
      models: part.allModels,
      freeModels: part.freeModels,
      paidModels: part.paidModels,
      source: 'fallback',
      error: `Add a ${provider.name} API key (${provider.envKeyName}) to pull live models automatically.`
    };
  }
  if (strictOffline && !endpoints.some((u) => isLocalUrl(u))) {
    const part = partitionAndSortModels(fallbackList);
    return {
      ok: true,
      providerId: provider.id,
      providerName: provider.name,
      models: part.allModels,
      freeModels: part.freeModels,
      paidModels: part.paidModels,
      source: 'fallback',
      error: 'Air-Gap / Offline mode blocked remote live model discovery.'
    };
  }

  const headers: Record<string, string> = { ...(provider.extraHeaders ?? {}) };
  if (hasRealKey) {
    if (provider.protocol === 'gemini-native') {
      headers['x-goog-api-key'] = apiKey;
    } else if (provider.authHeader === 'x-api-key') {
      headers['x-api-key'] = apiKey;
    } else {
      headers.Authorization = `Bearer ${apiKey}`;
    }
  }

  const timeoutMs = options.timeoutMs ?? (provider.isLocal ? 2000 : 8000);
  let lastError = '';
  let lastEndpoint = endpoints[0];

  for (const baseEndpoint of endpoints) {
    if (strictOffline && !isLocalUrl(baseEndpoint)) continue;
    const allowLoopback = provider.isLocal || Boolean(provider.isCustom) || isLocalUrl(baseEndpoint);
    const validatedUrl = validateModelDiscoveryUrl(baseEndpoint, allowLoopback);
    if (!validatedUrl) {
      lastError = `Blocked unsafe model discovery URL: ${baseEndpoint}`;
      continue;
    }
    lastEndpoint = validatedUrl.origin + validatedUrl.pathname;
    try {
      let status: number;
      let bodyText = '';
      if (injectedFetch) {
        const res = await injectedFetch(validatedUrl.href, {
          method: 'GET',
          headers,
          signal: AbortSignal.timeout(timeoutMs)
        });
        status = res.status;
        bodyText = await res.text().catch(() => '');
      } else {
        const res = await safeFetchWithSsrfPinning(validatedUrl.href, {
          method: 'GET',
          headers,
          timeoutMs,
          allowExplicitLoopback: allowLoopback,
          airGapMode: strictOffline,
          maxBodyBytes: 4_000_000
        });
        status = res.status;
        bodyText = await res.text(4_000_000).catch(() => '');
      }
      if (status < 200 || status >= 300) {
        lastError = `HTTP ${status} from ${lastEndpoint}${bodyText ? `: ${bodyText.slice(0, 140)}` : ''}`;
        if (status === 401 || status === 403) break;
        continue;
      }
      const json = JSON.parse(bodyText) as unknown;
      const parsed = parseProviderModelsResponse(provider, json);
      if (parsed.length > 0) {
        const part = partitionAndSortModels(parsed);
        return {
          ok: true,
          providerId: provider.id,
          providerName: provider.name,
          models: part.allModels,
          freeModels: part.freeModels,
          paidModels: part.paidModels,
          source: 'live',
          endpointTried: lastEndpoint
        };
      }
      lastError = `${lastEndpoint} returned 0 chat/code-capable models.`;
    } catch (err) {
      lastError = (err as Error)?.message || `Failed to reach ${lastEndpoint}`;
    }
  }

  const part = partitionAndSortModels(fallbackList);
  return {
    ok: false,
    providerId: provider.id,
    providerName: provider.name,
    models: part.allModels,
    freeModels: part.freeModels,
    paidModels: part.paidModels,
    source: 'fallback',
    error: lastError || `Could not fetch live models from ${provider.name}.`,
    endpointTried: lastEndpoint
  };
}

/**
 * Concurrent, non-blocking live model discovery across the full provider registry
 * with key-fingerprinted 12-hour TTL local caching, strict local/remote timeouts,
 * Air-Gap safety, non-chat filtering, Free Models separation, and A -> Z sorting.
 */
export async function discoverModels(options: DiscoverModelsOptions = {}): Promise<DiscoveredCatalog> {
  const providers = getRegisteredProvidersSorted();
  const cachePath = options.cachePath ?? getDefaultCachePath();
  const ttlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const injectedFetch = options.fetchImpl;
  const remoteTimeoutMs = options.remoteTimeoutMs ?? 4500;
  const localTimeoutMs = options.localTimeoutMs ?? 1500;
  const keysFingerprint = computeKeysFingerprint(options.apiKeys, options.baseUrls);

  if (!options.refresh && !options.providerIds?.length) {
    const cached = await readCache(cachePath, ttlMs, keysFingerprint);
    if (cached && cached.models.length > 0) {
      const normalized = cached.models.map((m) => ({
        ...m,
        source: m.source === 'fallback' ? ('fallback' as const) : ('cache' as const)
      }));
      const liveProvs = Array.from(new Set(normalized.filter((m) => m.source !== 'fallback').map((m) => m.providerId))).sort();
      const fbProvs = providers.map((p) => p.id).filter((id) => !liveProvs.includes(id));
      return {
        providers,
        ...partitionAndSortModels(normalized),
        liveProviders: liveProvs,
        fallbackProviders: fbProvs,
        cacheUpdatedAt: cached.updatedAt,
        fromCache: true
      };
    }
    if (options.cacheOnly) {
      const fallbackAll = PROVIDER_REGISTRY.flatMap((p) => buildFallbackModelsForProvider(p));
      return {
        providers,
        ...partitionAndSortModels(fallbackAll),
        liveProviders: [],
        fallbackProviders: providers.map((p) => p.id),
        fromCache: false
      };
    }
  }

  const targetIds = options.providerIds?.length
    ? new Set(options.providerIds.map((id) => resolveProviderDescriptor(id)?.id ?? id))
    : null;

  const discovered: DiscoveredModel[] = [];
  const liveProviders: string[] = [];
  const fallbackProviders: string[] = [];
  const tasks = PROVIDER_REGISTRY.map(async (provider): Promise<DiscoveredModel[]> => {
    if (targetIds && !targetIds.has(provider.id)) {
      fallbackProviders.push(provider.id);
      return buildFallbackModelsForProvider(provider);
    }
    const suppliedKey =
      options.apiKeys?.[provider.id] ??
      Object.entries(options.apiKeys ?? {}).find(([k]) => resolveProviderDescriptor(k)?.id === provider.id)?.[1];
    const suppliedBase =
      options.baseUrls?.[provider.id] ??
      Object.entries(options.baseUrls ?? {}).find(([k]) => resolveProviderDescriptor(k)?.id === provider.id)?.[1];
    const res = await discoverProviderModels(provider.id, {
      apiKey: suppliedKey,
      baseUrl: suppliedBase,
      airGapMode: options.airGapMode,
      fetchImpl: injectedFetch,
      timeoutMs: provider.isLocal ? localTimeoutMs : remoteTimeoutMs
    });
    if (res.source === 'live') liveProviders.push(provider.id);
    else fallbackProviders.push(provider.id);
    return res.models;
  });

  const results = await Promise.all(tasks);
  for (const list of results) discovered.push(...list);

  // Save cache only when doing full-registry discovery
  if (!targetIds && discovered.some((m) => m.source === 'live')) {
    await writeCache(cachePath, discovered, keysFingerprint);
  }

  return {
    providers,
    ...partitionAndSortModels(discovered),
    liveProviders: liveProviders.sort(),
    fallbackProviders: fallbackProviders.sort(),
    cacheUpdatedAt: new Date().toISOString(),
    fromCache: false
  };
}
