import net from 'node:net';
import { createRequire } from 'node:module';
import {
  ConsecutiveBreaker,
  circuitBreaker,
  handleWhen,
  type CircuitBreakerPolicy
} from 'cockatiel';
import PQueue from 'p-queue';
import { jsonrepair } from 'jsonrepair';
import { getFlightRecorder } from '../telemetry/flight-recorder.js';
import { isStrictOfflineMode } from '../utils/platform.js';
import { streamSseEvents } from '../utils/sse-stream.js';

const requireCore = createRequire(import.meta.url);
let cachedCountTokens: ((text: string) => number) | null | undefined;
function getCountTokensFn(): ((text: string) => number) | null {
  if (cachedCountTokens !== undefined) return cachedCountTokens;
  try {
    const mod = requireCore('gpt-tokenizer') as { countTokens?: (s: string) => number };
    cachedCountTokens = typeof mod.countTokens === 'function' ? mod.countTokens : null;
  } catch {
    cachedCountTokens = null;
  }
  return cachedCountTokens;
}
import { maskSecrets } from '../utils/platform.js';
import { PrivacyFirewall } from './privacy-firewall.js';
import {
  PROVIDER_REGISTRY,
  getProviderEnvKeyName,
  resolveCanonicalProviderId,
  resolveProviderDescriptor
} from './provider-registry.js';
import { isDeepAuditDepth, type AuditDepth, type ReviewMode } from '../types/review.js';

/**
 * Parse potentially malformed/fenced LLM JSON outputs deterministically via `jsonrepair`.
 */
export function parseRepairedJson<T = unknown>(raw: string): T {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/```\s*$/i, '')
    .trim();
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    return JSON.parse(jsonrepair(cleaned)) as T;
  }
}

export const DEFAULT_POLLINATIONS_PACE_MS = 46_000;
const sharedPollinationsQueues = new Map<number, { queue: PQueue; lastDispatchedAt: number }>();

function getPollinationsPacerEntry(intervalMs: number): { queue: PQueue; lastDispatchedAt: number } {
  const normalized = Math.max(50, Math.round(intervalMs));
  let entry = sharedPollinationsQueues.get(normalized);
  if (!entry) {
    entry = {
      queue: new PQueue({ concurrency: 1, interval: normalized, intervalCap: 1 }),
      lastDispatchedAt: 0
    };
    sharedPollinationsQueues.set(normalized, entry);
  }
  return entry;
}

function createAbortError(message = 'Request cancelled'): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError(typeof signal.reason === 'string' ? signal.reason : 'Operation aborted');
  }
}

async function abortableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    throwIfAborted(signal);
    return;
  }
  throwIfAborted(signal);
  await new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function combineAbortSignals(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeoutSig = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timeoutSig]) : timeoutSig;
}

export type ProviderFailureCategory =
  | 'hard_auth_billing'
  | 'transient'
  | 'capability_or_safety'
  | 'other';

export interface ClassifiedProviderFailure {
  category: ProviderFailureCategory;
  status?: number;
  retryable: boolean;
  disableProviderForRun: boolean;
  stripOptionalFields: boolean;
  shouldFailover: boolean;
  reason: string;
}

/**
 * FCC-aligned HTTP failure classifier for multi-provider circuit breaker & failover:
 * - `401`, `402` (hard billing), `403`: skip retries immediately, disable provider for run, fail over instantly.
 * - `429`, `502`, `503`, `504`, `529`, `ReadTimeout` / timeouts: retryable transient outage (honor Retry-After + failover).
 * - `422` content safety screening, `400` unsupported `reasoning_content`, `404` no vision endpoint:
 *   strip optional reasoning/format fields and fail over seamlessly without aborting the audit.
 */
export function classifyProviderHttpFailure(err: unknown): ClassifiedProviderFailure {
  const status = (err as { status?: number })?.status;
  const code = (err as { code?: string })?.code;
  const msg = err instanceof Error ? err.message : String(err ?? '');
  const isPollinationsCooldown =
    status === 402 && (code === 'FREE_LIMIT' || /retry after\s+\d+s|cooldown|free tier/i.test(msg));

  if (status === 401 || status === 403 || (status === 402 && !isPollinationsCooldown)) {
    return {
      category: 'hard_auth_billing',
      status,
      retryable: false,
      disableProviderForRun: true,
      stripOptionalFields: false,
      shouldFailover: true,
      reason:
        status === 402
          ? 'Payment/billing required (402) — provider disabled for this run, failing over immediately.'
          : status === 403
            ? 'Forbidden / access denied (403) — provider disabled for this run, failing over immediately.'
            : 'Authentication failed (401) — provider disabled for this run, failing over immediately.'
    };
  }

  if (
    isPollinationsCooldown ||
    status === 429 ||
    status === 502 ||
    status === 503 ||
    status === 504 ||
    status === 529 ||
    /readtimeout|timed?\s*out|etimedout|econnreset|overloaded/i.test(msg)
  ) {
    return {
      category: 'transient',
      status,
      retryable: true,
      disableProviderForRun: false,
      stripOptionalFields: false,
      shouldFailover: true,
      reason: `Transient rate limit / outage (${status ?? 'timeout'}) — honoring backoff and failing over.`
    };
  }

  if (
    status === 422 ||
    (status === 400 && /reasoning_content|reasoning|response_format|unsupported.{0,40}(?:param|field|property)|extra inputs/i.test(msg)) ||
    (status === 404 && /image|vision|modality|no endpoint/i.test(msg))
  ) {
    return {
      category: 'capability_or_safety',
      status,
      retryable: false,
      disableProviderForRun: false,
      stripOptionalFields: true,
      shouldFailover: true,
      reason:
        status === 422
          ? 'Upstream content safety screening (422) on audit code — failing over seamlessly.'
          : status === 404
            ? 'Model endpoint capability mismatch (404) — failing over seamlessly.'
            : 'Unsupported optional request parameter (400) — stripping optional fields and failing over.'
    };
  }

  return {
    category: 'other',
    status,
    retryable: false,
    disableProviderForRun: false,
    stripOptionalFields: false,
    shouldFailover: status === undefined || status === 413,
    reason: msg.slice(0, 180)
  };
}

/**
 * Strip optional assistant fields (`reasoning_content`, `reasoning_details`, `thought`)
 * before replaying messages to another provider that may reject them with HTTP 400.
 */
export function sanitizeMessagesForFailover<T extends { role: string; content: string }>(
  messages: T[]
): Array<{ role: string; content: string }> {
  return messages.map((m) => ({
    role: m.role,
    content: m.content
  }));
}

function isRetryableProviderError(err: unknown): boolean {
  return classifyProviderHttpFailure(err).retryable;
}

const sharedProviderBreakers = new Map<string, CircuitBreakerPolicy>();

export function resetProviderCircuitBreakers(): void {
  sharedProviderBreakers.clear();
}

export type AiProviderKind =
  | 'pollinations-free'
  | 'gemini'
  | 'openai'
  | 'anthropic'
  | 'groq'
  | 'cerebras'
  | 'deepseek'
  | 'mistral'
  | 'xai'
  | 'together'
  | 'github-models'
  | 'openrouter'
  | 'ollama'
  | 'lmstudio'
  | 'openai-compatible'
  | (string & {});

export interface AiProfileRecord {
  id: string;
  name: string;
  provider: AiProviderKind;
  model: string;
  fastModel?: string;
  baseUrl?: string;
  temperature: number;
  maxOutputTokens: number;
  timeoutSec: number;
  privacyFirewall: boolean;
  hasApiKey?: boolean;
  maskedKey?: string;
  hasCustomHeaders?: boolean;
  updatedAt: string;
}

export type AiStageRole = 'discovery' | 'verifier' | 'autofix';

export interface AiStageRoutingConfig {
  discoveryProfileId?: string;
  verifierProfileId?: string;
  autofixProfileId?: string;
}

export interface AiProviderConfig {
  provider: AiProviderKind;
  apiKey?: string;
  model: string;
  fastModel?: string;
  baseUrl?: string;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  customHeaders?: Record<string, string>;
  airGapMode?: boolean;
  proxyUrl?: string;
  maxRetries?: number;
  maxTokensPerJob?: number;
  paceIntervalMs?: number;
  privacyFirewall?: boolean;
  fallbackProvider?: Omit<AiProviderConfig, 'fallbackProvider' | 'fallbackChain'>;
  fallbackChain?: Array<Omit<AiProviderConfig, 'fallbackProvider' | 'fallbackChain'>>;
  fetchImpl?: typeof fetch;
}

/**
 * Resolve safe maximum character payload per prompt batch for a given provider/model.
 * Enforces `10,000`-char ceiling for `pollinations-free` (yielding <= 11,000 byte JSON body)
 * so 100% of files review cleanly without HTTP 413 PAYLOAD_TOO_LARGE drops.
 */
export function getProviderMaxBatchChars(provider: AiProviderKind, _model?: string): number {
  switch (provider) {
    case 'pollinations-free':
      return 10_000;
    case 'groq':
    case 'cerebras':
      return 32_000;
    case 'gemini':
    case 'anthropic':
    case 'openrouter':
      return 90_000;
    default:
      return 48_000;
  }
}

/**
 * Maximum serialized JSON HTTP body byte size allowed before automatic pre-flight bisection.
 */
export function getProviderMaxPayloadBytes(provider: AiProviderKind): number {
  switch (provider) {
    case 'pollinations-free':
      return 11_000;
    case 'groq':
    case 'cerebras':
      return 40_000;
    case 'gemini':
    case 'anthropic':
    case 'openrouter':
      return 110_000;
    default:
      return 64_000;
  }
}

export function resolveAiClientForStage(
  role: AiStageRole,
  defaultClient: ByokAiClient | undefined,
  roleConfigs?: Partial<Record<AiStageRole, AiProviderConfig | undefined>>
): ByokAiClient | undefined {
  const override = roleConfigs?.[role];
  if (override) {
    return new ByokAiClient(override, defaultClient?.budgeter);
  }
  return defaultClient;
}

export interface AiDiagnosticTraceEvent {
  outcome: 'ok' | 'bisected' | 'retried' | 'fallback' | 'skipped' | 'error';
  provider: AiProviderKind;
  model: string;
  status?: number;
  payloadBytes?: number;
  detail?: string;
}

export interface AiCompletionRequest {
  systemPrompt: string;
  userPrompt: string;
  temperature?: number;
  maxOutputTokens?: number;
  jsonMode?: boolean;
  useFastModel?: boolean;
  signal?: AbortSignal;
  maxCooldownWaitMs?: number;
  onRateLimitWait?: (info: { provider: string; waitMs: number; remainingSec: number; message: string }) => void;
  onDiagnosticTrace?: (event: AiDiagnosticTraceEvent) => void;
}

export interface AiCompletionResponse {
  text: string;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  model: string;
  provider: AiProviderKind;
  redactedItemsCount?: number;
  usedFallback?: boolean;
}

export interface ScanBudgetEstimate {
  filesCount: number;
  totalBytes: number;
  estimatedSliceCount: number;
  semanticSliceCount?: number;
  estimatedBatchCount?: number;
  eligibleCodeFiles?: number;
  testFilesCount?: number;
  nonCodeFilesCount?: number;
  estimatedDurationSec?: number;
  estimatedInputTokens: number;
  estimatedOutputTokens: number;
  estimatedTotalTokens: number;
  estimatedCostUsd: number;
  discoveryCostUsd?: number;
  verifierCostUsd?: number;
  isLocalFree: boolean;
  provider: AiProviderKind;
  model: string;
  fastModel?: string;
  verifierProvider?: AiProviderKind;
  verifierModel?: string;
}

export const DEFAULT_MODELS_BY_PROVIDER: Record<string, string> = {
  ...Object.fromEntries(PROVIDER_REGISTRY.map((p) => [p.id, p.defaultModels[0] ?? 'gpt-4o-mini'])),
  'pollinations-free': 'openai-fast',
  gemini: 'gemini-2.5-pro',
  openai: 'gpt-4.1',
  anthropic: 'claude-sonnet-4-20250514',
  groq: 'llama-3.3-70b-versatile',
  cerebras: 'llama-3.3-70b',
  deepseek: 'deepseek-chat',
  mistral: 'codestral-latest',
  xai: 'grok-3-beta',
  together: 'Qwen/Qwen2.5-Coder-32B-Instruct',
  'github-models': 'gpt-4.1',
  openrouter: 'anthropic/claude-sonnet-4',
  ollama: 'qwen2.5-coder:14b',
  lmstudio: 'local-model',
  'openai-compatible': 'gpt-4o-mini'
};

export const OPENAI_COMPATIBLE_BASE_URLS: Partial<Record<string, string>> = {
  ...Object.fromEntries(
    PROVIDER_REGISTRY.filter((p) => p.protocol !== 'gemini-native' && p.protocol !== 'anthropic-compatible').map((p) => [p.id, p.baseUrl])
  ),
  'pollinations-free': 'https://text.pollinations.ai',
  openai: 'https://api.openai.com/v1',
  groq: 'https://api.groq.com/openai/v1',
  cerebras: 'https://api.cerebras.ai/v1',
  deepseek: 'https://api.deepseek.com/v1',
  mistral: 'https://api.mistral.ai/v1',
  xai: 'https://api.x.ai/v1',
  together: 'https://api.together.xyz/v1',
  'github-models': 'https://models.inference.ai.azure.com',
  openrouter: 'https://openrouter.ai/api/v1',
  ollama: 'http://127.0.0.1:11434/v1',
  lmstudio: 'http://127.0.0.1:1234/v1',
  'openai-compatible': 'http://127.0.0.1:11434/v1'
};

export const CURATED_AI_MODELS: Record<string, string[]> = {
  ...Object.fromEntries(PROVIDER_REGISTRY.map((p) => [p.id, [...p.defaultModels]])),
  'pollinations-free': ['openai-fast', 'openai', 'gpt-oss'],
  gemini: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash'],
  openai: ['gpt-4.1', 'gpt-4.1-mini', 'o4-mini'],
  anthropic: ['claude-sonnet-4-20250514', 'claude-3-5-haiku-20241022'],
  groq: ['llama-3.3-70b-versatile', 'deepseek-r1-distill-llama-70b'],
  cerebras: ['llama-3.3-70b', 'qwen-3-32b'],
  deepseek: ['deepseek-chat', 'deepseek-reasoner'],
  mistral: ['codestral-latest', 'mistral-large-latest'],
  xai: ['grok-3-beta', 'grok-3-mini-beta'],
  together: ['Qwen/Qwen2.5-Coder-32B-Instruct', 'meta-llama/Llama-3.3-70B-Instruct-Turbo'],
  'github-models': ['gpt-4.1', 'gpt-4o', 'DeepSeek-R1'],
  openrouter: ['anthropic/claude-sonnet-4', 'google/gemini-2.5-pro', 'openai/gpt-4.1', 'deepseek/deepseek-chat:free'],
  ollama: ['qwen2.5-coder:14b', 'qwen2.5-coder:7b', 'llama3.3:70b'],
  lmstudio: ['local-model'],
  'openai-compatible': ['gpt-4o-mini']
};

export const MODEL_PRICING_USD_PER_1M: Record<string, { input: number; output: number }> = {
  'openai-fast': { input: 0, output: 0 },
  'gpt-oss': { input: 0, output: 0 },
  'gemini-2.5-pro': { input: 1.25, output: 10.0 },
  'gemini-2.5-flash': { input: 0.15, output: 0.6 },
  'gemini-2.0-flash': { input: 0.1, output: 0.4 },
  'gpt-4.1': { input: 2.0, output: 8.0 },
  'gpt-4.1-mini': { input: 0.4, output: 1.6 },
  'gpt-4o-mini': { input: 0.15, output: 0.6 },
  'claude-sonnet-4-20250514': { input: 3.0, output: 15.0 },
  'claude-3-5-haiku-20241022': { input: 0.8, output: 4.0 },
  'anthropic/claude-sonnet-4': { input: 3.0, output: 15.0 },
  'deepseek-chat': { input: 0.27, output: 1.1 },
  'deepseek-reasoner': { input: 0.55, output: 2.19 },
  'codestral-latest': { input: 0.3, output: 0.9 },
  ollama: { input: 0, output: 0 }
};

export function isKeylessProvider(provider: AiProviderKind): boolean {
  return provider === 'pollinations-free' || provider === 'llm7' || provider === 'ollama' || provider === 'lmstudio';
}

export function isLocalOrLanHost(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (h === 'localhost' || h === '::1') return true;
    if (net.isIPv4(h)) {
      const parts = h.split('.').map(Number);
      const a = parts[0] ?? -1;
      const b = parts[1] ?? -1;
      return (
        a === 127 ||
        a === 10 ||
        (a === 192 && b === 168) ||
        (a === 172 && b >= 16 && b <= 31)
      );
    }
    if (net.isIPv6(h)) {
      return /^::1$|^fc[0-9a-f]{2}:|^fd[0-9a-f]{2}:|^fe[89ab][0-9a-f]:/i.test(h);
    }
    return false;
  } catch {
    return false;
  }
}

export function resolveModelPricing(provider: AiProviderKind, model: string): { input: number; output: number } {
  if (
    provider === 'ollama' ||
    provider === 'lmstudio' ||
    provider === 'pollinations-free' ||
    /:free$/i.test(model) ||
    /ollama|local/i.test(model)
  ) {
    return { input: 0, output: 0 };
  }
  const exact = MODEL_PRICING_USD_PER_1M[model];
  if (exact) return exact;
  const m = model.toLowerCase();
  if (m.includes('flash') || m.includes('mini') || m.includes('haiku') || m.includes('fast')) {
    return { input: 0.25, output: 0.9 };
  }
  return { input: 2.0, output: 8.0 };
}

function isZeroCostProvider(provider: AiProviderKind, model: string): boolean {
  return (
    provider === 'ollama' ||
    provider === 'lmstudio' ||
    provider === 'pollinations-free' ||
    /:free$/i.test(model)
  );
}

/**
 * Compute deterministic pre-flight token & cost dry-run estimate before running AI passes.
 */
export function estimateScanBudget(params: {
  filesCount: number;
  totalBytes: number;
  mode: ReviewMode;
  provider: AiProviderKind;
  model: string;
  fastModel?: string;
  auditDepth?: AuditDepth;
  verifierProvider?: AiProviderKind;
  verifierModel?: string;
  semanticSlicesCount?: number;
  eligibleCodeFiles?: number;
  testFilesCount?: number;
  nonCodeFilesCount?: number;
  hasApiKey?: boolean;
}): ScanBudgetEstimate {
  const {
    filesCount,
    totalBytes,
    mode,
    provider,
    model,
    fastModel,
    auditDepth = 'standard',
    verifierProvider,
    verifierModel,
    semanticSlicesCount,
    eligibleCodeFiles,
    testFilesCount,
    nonCodeFilesCount,
    hasApiKey = false
  } = params;

  const effectiveAiFilesCount =
    eligibleCodeFiles !== undefined ? Math.max(0, Math.min(filesCount, eligibleCodeFiles)) : filesCount;
  const effectiveBytes =
    effectiveAiFilesCount === 0
      ? 0
      : Math.max(1024, totalBytes);
  const isDeepDepth = isDeepAuditDepth(auditDepth);
  const batchFileSize = isDeepDepth ? 2 : auditDepth === 'quick' ? 8 : mode === 'comprehensive' || mode === 'ultrareview' ? 4 : 6;
  const estimatedBatchCount =
    effectiveAiFilesCount === 0 ? 0 : Math.max(1, Math.ceil(effectiveAiFilesCount / batchFileSize));
  const estimatedSliceCount =
    semanticSlicesCount !== undefined
      ? effectiveAiFilesCount === 0 && filesCount === 0
        ? 0
        : Math.max(1, semanticSlicesCount)
      : estimatedBatchCount;

  const isKeylessPollinations = provider === 'pollinations-free' && !hasApiKey;
  const depthBoost = isDeepDepth ? (isKeylessPollinations ? 1.2 : 1.65) : auditDepth === 'quick' ? 0.6 : 1.0;
  const modeMultiplier =
    (mode === 'fast'
      ? 0.0
      : mode === 'security' || mode === 'seo-geo'
        ? 0.75
        : mode === 'test-suite'
          ? 0.9
          : mode === 'debate'
            ? 1.15
            : mode === 'adversarial' || mode === 'ultrareview'
              ? 1.45
              : mode === 'comprehensive'
                ? 1.6
                : 1.0) * depthBoost;

  const baseTokens = Math.ceil(effectiveBytes / 3.8);
  const discoveryInputTokens =
    mode === 'fast' || effectiveAiFilesCount === 0
      ? 0
      : Math.round(baseTokens * modeMultiplier + estimatedBatchCount * 420);
  const discoveryOutputTokens =
    mode === 'fast' || effectiveAiFilesCount === 0
      ? 0
      : Math.round(estimatedBatchCount * 320);

  const hasSeparateVerifier = Boolean(verifierModel && mode !== 'fast' && mode !== 'security' && mode !== 'seo-geo');
  const verifierInputTokens =
    hasSeparateVerifier && effectiveAiFilesCount > 0 ? Math.round(discoveryInputTokens * 0.25 + estimatedSliceCount * 220) : 0;
  const verifierOutputTokens = hasSeparateVerifier && effectiveAiFilesCount > 0 ? Math.round(discoveryOutputTokens * 0.35) : 0;

  const estimatedInputTokens = discoveryInputTokens + verifierInputTokens;
  const estimatedOutputTokens = discoveryOutputTokens + verifierOutputTokens;
  const estimatedTotalTokens = estimatedInputTokens + estimatedOutputTokens;

  const discoveryFree = mode === 'fast' || isZeroCostProvider(provider, model);
  const effVerifierProvider = verifierProvider ?? provider;
  const effVerifierModel = verifierModel ?? model;
  const verifierFree = !hasSeparateVerifier || mode === 'fast' || isZeroCostProvider(effVerifierProvider, effVerifierModel);
  const isLocalFree = discoveryFree && verifierFree;

  const discoveryRates = discoveryFree ? { input: 0, output: 0 } : resolveModelPricing(provider, model);
  const verifierRates = verifierFree ? { input: 0, output: 0 } : resolveModelPricing(effVerifierProvider, effVerifierModel);

  const discoveryCostUsd = discoveryFree
    ? 0
    : Number(((discoveryInputTokens / 1_000_000) * discoveryRates.input + (discoveryOutputTokens / 1_000_000) * discoveryRates.output).toFixed(4));
  const verifierCostUsd = verifierFree
    ? 0
    : Number(((verifierInputTokens / 1_000_000) * verifierRates.input + (verifierOutputTokens / 1_000_000) * verifierRates.output).toFixed(4));
  const estimatedCostUsd = Number((discoveryCostUsd + verifierCostUsd).toFixed(4));

  const estimatedDurationSec =
    filesCount === 0
      ? 0
      : mode === 'fast'
        ? Math.max(1, Math.ceil(filesCount * 0.04))
        : isKeylessPollinations
          ? Math.max(5, estimatedBatchCount * 46)
          : Math.max(2, Math.ceil(estimatedBatchCount * 3.5));

  return {
    filesCount,
    totalBytes,
    estimatedSliceCount,
    semanticSliceCount: semanticSlicesCount ?? estimatedSliceCount,
    estimatedBatchCount,
    ...(eligibleCodeFiles !== undefined ? { eligibleCodeFiles } : {}),
    ...(testFilesCount !== undefined ? { testFilesCount } : {}),
    ...(nonCodeFilesCount !== undefined ? { nonCodeFilesCount } : {}),
    estimatedDurationSec,
    estimatedInputTokens,
    estimatedOutputTokens,
    estimatedTotalTokens,
    estimatedCostUsd,
    discoveryCostUsd,
    verifierCostUsd,
    isLocalFree,
    provider,
    model,
    fastModel,
    ...(hasSeparateVerifier ? { verifierProvider: effVerifierProvider, verifierModel: effVerifierModel } : {})
  };
}

export class TokenBudgetExceededError extends Error {
  constructor(used: number, limit: number) {
    super(`Token budget exceeded: ${used} >= ${limit}`);
    this.name = 'TokenBudgetExceededError';
  }
}

export class TokenBudgeter {
  private usedTokens = 0;
  private discoverySoftCeiling: number | null = null;

  constructor(public maxTokensPerJob: number = 120_000) {}

  reserveVerificationQuota(reserveFraction = 0.2): void {
    if (this.maxTokensPerJob === 0) {
      this.discoverySoftCeiling = null;
      return;
    }
    const clamped = Math.max(0.05, Math.min(0.45, reserveFraction));
    this.discoverySoftCeiling = Math.max(1, Math.floor(this.maxTokensPerJob * (1 - clamped)));
  }

  unlockReservedVerificationQuota(): void {
    this.discoverySoftCeiling = null;
  }

  adjustDynamicJobBudget(dynamicMinBudget: number, explicitUserCap?: number): void {
    if (explicitUserCap === 0 || this.maxTokensPerJob === 0) {
      this.maxTokensPerJob = 0;
      return;
    }
    if (explicitUserCap && explicitUserCap > 0) {
      this.maxTokensPerJob = explicitUserCap;
      return;
    }
    this.maxTokensPerJob = Math.max(this.maxTokensPerJob, dynamicMinBudget);
  }

  static estimateTokens(text: string): number {
    if (!text) return 0;
    // Conservative budget estimate: never under-count below the legacy chars/3.8 floor,
    // but use the exact BPE tokenizer (`gpt-tokenizer`) when it reports a HIGHER count
    // (dense identifiers, CJK, minified code) so TokenBudgeter caps cannot be silently exceeded.
    const floorEstimate = Math.ceil(text.length / 3.8);
    if (text.length <= 300_000) {
      try {
        const fn = getCountTokensFn();
        if (fn) return Math.max(floorEstimate, fn(text));
      } catch {
        // fallback if unusual surrogates trigger tokenizer error
      }
    }
    return floorEstimate;
  }

  getUsedTokens(): number {
    return this.usedTokens;
  }

  getRemainingTokens(): number {
    if (this.maxTokensPerJob === 0) return Number.MAX_SAFE_INTEGER;
    const cap = this.discoverySoftCeiling !== null ? this.discoverySoftCeiling : this.maxTokensPerJob;
    return Math.max(0, cap - this.usedTokens);
  }

  canAfford(estimatedTokens: number): boolean {
    if (this.maxTokensPerJob === 0) return true;
    const cap = this.discoverySoftCeiling !== null ? this.discoverySoftCeiling : this.maxTokensPerJob;
    return this.usedTokens + estimatedTokens <= cap;
  }

  assertCanAfford(estimatedTokens: number): void {
    if (!this.canAfford(estimatedTokens)) {
      const cap = this.discoverySoftCeiling !== null ? this.discoverySoftCeiling : this.maxTokensPerJob;
      throw new TokenBudgetExceededError(this.usedTokens + estimatedTokens, cap);
    }
  }

  recordUsage(tokens: number): void {
    this.usedTokens += Math.max(0, tokens);
  }

  estimateCostUsd(model: string): number {
    const m = model.toLowerCase();
    const ratePerMillion =
      m.includes('ollama') || m.includes('local') || m === 'openai-fast' || m.includes(':free')
        ? 0
        : m.includes('flash') || m.includes('mini') || m.includes('haiku')
          ? 0.35
          : 3.0;
    return Number(((this.usedTokens / 1_000_000) * ratePerMillion).toFixed(6));
  }
}

export function resolveAiConfigFromEnv(overrides: Partial<AiProviderConfig> = {}): AiProviderConfig {
  const envProvider = (overrides.provider ?? process.env.CODEPULSE_AI_PROVIDER ?? 'gemini') as AiProviderKind;

  const providerKeyEnv: Record<AiProviderKind, string[]> = {
    'pollinations-free': ['POLLINATIONS_API_KEY'],
    gemini: ['GEMINI_API_KEY', 'CODEPULSE_AI_API_KEY'],
    openai: ['OPENAI_API_KEY', 'CODEPULSE_AI_API_KEY'],
    anthropic: ['ANTHROPIC_API_KEY', 'CODEPULSE_AI_API_KEY'],
    groq: ['GROQ_API_KEY', 'CODEPULSE_AI_API_KEY'],
    cerebras: ['CEREBRAS_API_KEY', 'CODEPULSE_AI_API_KEY'],
    deepseek: ['DEEPSEEK_API_KEY', 'CODEPULSE_AI_API_KEY'],
    mistral: ['MISTRAL_API_KEY', 'CODEPULSE_AI_API_KEY'],
    xai: ['XAI_API_KEY', 'CODEPULSE_AI_API_KEY'],
    together: ['TOGETHER_API_KEY', 'CODEPULSE_AI_API_KEY'],
    'github-models': ['GITHUB_TOKEN', 'CODEPULSE_AI_API_KEY'],
    openrouter: ['OPENROUTER_API_KEY', 'CODEPULSE_AI_API_KEY'],
    ollama: ['CODEPULSE_AI_API_KEY', 'OPENAI_API_KEY'],
    lmstudio: ['CODEPULSE_AI_API_KEY', 'OPENAI_API_KEY'],
    'openai-compatible': ['CODEPULSE_AI_API_KEY', 'OPENAI_API_KEY']
  };

  let apiKey = overrides.apiKey;
  if (!apiKey) {
    const desc = resolveProviderDescriptor(envProvider);
    const canonicalRequested = resolveCanonicalProviderId(envProvider);
    const canonicalEnvActive = process.env.CODEPULSE_AI_PROVIDER
      ? resolveCanonicalProviderId(process.env.CODEPULSE_AI_PROVIDER)
      : '';
    const canFallbackToGenericKey =
      envProvider !== 'pollinations-free' &&
      (!canonicalEnvActive || canonicalEnvActive === canonicalRequested);

    const specificEnvs = providerKeyEnv[envProvider]
      ? providerKeyEnv[envProvider]!.filter((e) => e !== 'CODEPULSE_AI_API_KEY')
      : [desc?.envKeyName ?? getProviderEnvKeyName(envProvider)].filter((e) => e && e !== 'CODEPULSE_AI_API_KEY');
    const candidateEnvs = [
      ...new Set([
        ...specificEnvs,
        ...(desc?.envKeyName && desc.envKeyName !== 'CODEPULSE_AI_API_KEY' ? [desc.envKeyName] : []),
        ...(canFallbackToGenericKey ? ['CODEPULSE_AI_API_KEY'] : [])
      ])
    ];
    for (const envVar of candidateEnvs) {
      if (process.env[envVar] && process.env[envVar]!.trim()) {
        apiKey = process.env[envVar]!.trim();
        break;
      }
    }
    // Only assign synthetic 'local' sentinel for genuine local runtimes — NEVER remote keyless providers like pollinations-free or llm7.
    if (
      !apiKey &&
      (envProvider === 'ollama' ||
        envProvider === 'lmstudio' ||
        envProvider === 'openai-compatible' ||
        desc?.isLocal)
    ) {
      apiKey = 'local';
    }
  }

  let fallbackProvider = overrides.fallbackProvider;
  if (!fallbackProvider && process.env.CODEPULSE_FALLBACK_PROVIDER) {
    const fbKind = process.env.CODEPULSE_FALLBACK_PROVIDER as AiProviderKind;
    fallbackProvider = {
      provider: fbKind,
      model: process.env.CODEPULSE_FALLBACK_MODEL ?? DEFAULT_MODELS_BY_PROVIDER[fbKind] ?? 'gemini-2.5-flash',
      apiKey: process.env.CODEPULSE_FALLBACK_API_KEY,
      baseUrl: process.env.CODEPULSE_FALLBACK_BASE_URL,
      maxRetries: 2,
      privacyFirewall: overrides.privacyFirewall ?? process.env.CODEPULSE_PRIVACY_FIREWALL !== 'false'
    };
  }

  return {
    provider: envProvider,
    apiKey,
    model: overrides.model ?? process.env.CODEPULSE_AI_MODEL ?? DEFAULT_MODELS_BY_PROVIDER[envProvider] ?? 'gemini-2.5-pro',
    fastModel: overrides.fastModel ?? (process.env.CODEPULSE_AI_FAST_MODEL || undefined),
    baseUrl: overrides.baseUrl ?? (process.env.CODEPULSE_AI_BASE_URL || undefined),
    temperature: overrides.temperature ?? 0.15,
    maxOutputTokens: overrides.maxOutputTokens ?? 8192,
    timeoutMs: overrides.timeoutMs ?? 90_000,
    customHeaders: overrides.customHeaders,
    airGapMode: isStrictOfflineMode(overrides.airGapMode),
    proxyUrl: overrides.proxyUrl ?? (process.env.HTTPS_PROXY || process.env.HTTP_PROXY || undefined),
    maxRetries: overrides.maxRetries ?? Number(process.env.CODEPULSE_AI_MAX_RETRIES ?? 5),
    maxTokensPerJob: overrides.maxTokensPerJob ?? Number(process.env.CODEPULSE_MAX_TOKENS_PER_JOB ?? 120_000),
    paceIntervalMs:
      overrides.paceIntervalMs ??
      (envProvider === 'pollinations-free' && !(apiKey && apiKey.trim()) && !overrides.fetchImpl
        ? DEFAULT_POLLINATIONS_PACE_MS
        : 0),
    privacyFirewall:
      envProvider === 'pollinations-free'
        ? true
        : (overrides.privacyFirewall ?? process.env.CODEPULSE_PRIVACY_FIREWALL !== 'false'),
    fallbackProvider,
    fetchImpl: overrides.fetchImpl
  };
}

/**
 * Strip Windows/POSIX home paths before sending code slices to public community endpoints like Pollinations.
 */
function anonymizePublicFreeAiText(text: string): string {
  return text
    .replace(/[A-Za-z]:\\(?:[^\\\s:'")]+\\)+/g, 'src/')
    .replace(/\/(?:Users|home)\/[^/\s]+\/[^\s:'"]+/g, 'src/module');
}

export class ByokAiClient {
  private readonly fetchImpl: typeof fetch;
  public readonly firewall = new PrivacyFirewall();
  private lastDispatchedAtMs = 0;
  private paceChain: Promise<void> = Promise.resolve();
  private readonly localBreakers = new Map<string, CircuitBreakerPolicy>();
  private readonly disabledProviders = new Set<string>();

  /** Expose providers disabled during this run after hard 401/402/403 failures. */
  getDisabledProviders(): string[] {
    return Array.from(this.disabledProviders);
  }

  constructor(
    public readonly config: AiProviderConfig,
    public readonly budgeter: TokenBudgeter = new TokenBudgeter(config.maxTokensPerJob ?? 120_000)
  ) {
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
  }

  private getCircuitBreaker(cfg: AiProviderConfig): CircuitBreakerPolicy {
    const map = cfg.fetchImpl || this.config.fetchImpl ? this.localBreakers : sharedProviderBreakers;
    const key = `${cfg.provider}:${cfg.baseUrl || 'default'}`;
    let breaker = map.get(key);
    if (!breaker) {
      breaker = circuitBreaker(
        handleWhen((err) => {
          const s = (err as { status?: number })?.status;
          return s === 429 || s === 502 || s === 503 || s === 504 || s === undefined;
        }),
        {
          halfOpenAfter: 15_000,
          breaker: new ConsecutiveBreaker(5)
        }
      );
      map.set(key, breaker);
    }
    return breaker;
  }

  private async waitForPaceSlot(
    cfg: AiProviderConfig,
    req?: Pick<AiCompletionRequest, 'signal' | 'onRateLimitWait' | 'maxCooldownWaitMs'>
  ): Promise<void> {
    throwIfAborted(req?.signal);
    const hasApiKey = Boolean(cfg.apiKey && cfg.apiKey.trim().length > 0);
    // Bypass 45s/46s free throttle automatically when the user supplies an API key
    if (cfg.provider === 'pollinations-free' && hasApiKey && cfg.paceIntervalMs === undefined) {
      return;
    }
    const paceIntervalMs =
      cfg.paceIntervalMs ??
      (cfg.provider === 'pollinations-free' && !hasApiKey && !cfg.fetchImpl ? DEFAULT_POLLINATIONS_PACE_MS : 0);
    if (!paceIntervalMs || paceIntervalMs <= 0) return;

    if (cfg.provider === 'pollinations-free' && !hasApiKey) {
      const entry = getPollinationsPacerEntry(paceIntervalMs);
      const q = entry.queue;
      const elapsedSinceLast = entry.lastDispatchedAt > 0 ? Date.now() - entry.lastDispatchedAt : paceIntervalMs;
      const estimatedWaitMs = Math.max(0, paceIntervalMs - elapsedSinceLast);
      if (
        req?.maxCooldownWaitMs !== undefined &&
        (q.pending > 0 || q.size > 0 || estimatedWaitMs > req.maxCooldownWaitMs)
      ) {
        const remainingSec = Math.max(1, Math.ceil(estimatedWaitMs / 1000));
        const fastErr = new Error(
          `Pollinations free tier cooldown active — next slot in ${remainingSec}s (skipped in fast mode; supply a Pollinations API key to bypass).`
        ) as Error & { status?: number; retryAfterMs?: number; code?: string };
        fastErr.status = 402;
        fastErr.code = 'FREE_LIMIT';
        fastErr.retryAfterMs = estimatedWaitMs;
        throw fastErr;
      }
      if (q.pending > 0 || q.size > 0 || estimatedWaitMs > 1000) {
        const remainingSec = Math.max(1, Math.ceil((estimatedWaitMs || paceIntervalMs) / 1000));
        const msg = `Queued for Pollinations free tier pacer (${remainingSec}s cooldown; supply a Pollinations API key to bypass).`;
        req?.onRateLimitWait?.({ provider: cfg.provider, waitMs: estimatedWaitMs || paceIntervalMs, remainingSec, message: msg });
        getFlightRecorder().record({ level: 'info', source: 'ai', event: 'pollinations_queue', message: msg });
      }
      await q.add(async () => {
        throwIfAborted(req?.signal);
        const now = Date.now();
        entry.lastDispatchedAt = now;
        this.lastDispatchedAtMs = now;
      }, req?.signal ? { signal: req.signal } : undefined);
      return;
    }

    const next = this.paceChain.then(async () => {
      throwIfAborted(req?.signal);
      const now = Date.now();
      const waitMs = this.lastDispatchedAtMs > 0 ? paceIntervalMs - (now - this.lastDispatchedAtMs) : 0;
      if (waitMs > 0) {
        if (req?.maxCooldownWaitMs !== undefined && waitMs > req.maxCooldownWaitMs) {
          throw new Error(`Provider pace wait (${Math.ceil(waitMs / 1000)}s) exceeds fast-mode cap.`);
        }
        await abortableDelay(waitMs, req?.signal);
      }
      this.lastDispatchedAtMs = Date.now();
    });
    this.paceChain = next.catch(() => undefined);
    await next;
  }

  isConfigured(): boolean {
    if (isKeylessProvider(this.config.provider)) return true;
    const desc = resolveProviderDescriptor(this.config.provider);
    if (desc?.isLocal || desc?.requiresKey === false) return true;
    return Boolean(this.config.apiKey && this.config.apiKey.trim().length > 0);
  }

  getFirewallStats() {
    return this.firewall.getSummary();
  }

  private sanitizePromptsForConfig(
    cfg: AiProviderConfig,
    req: AiCompletionRequest
  ): { system: string; user: string; redactedCount: number } {
    const isFreePublic = cfg.provider === 'pollinations-free' || (cfg.provider === 'llm7' && !cfg.apiKey?.trim());
    const fwEnabled = isFreePublic || cfg.privacyFirewall !== false;
    if (!fwEnabled) {
      return {
        system: maskSecrets(req.systemPrompt),
        user: maskSecrets(req.userPrompt),
        redactedCount: 0
      };
    }
    const sysRes = this.firewall.redact(req.systemPrompt);
    const usrRes = this.firewall.redact(req.userPrompt);
    let system = maskSecrets(sysRes.redacted);
    let user = maskSecrets(usrRes.redacted);
    if (isFreePublic) {
      system = anonymizePublicFreeAiText(system);
      user = anonymizePublicFreeAiText(user);
    }
    return {
      system,
      user,
      redactedCount: sysRes.entries.length + usrRes.entries.length
    };
  }

  private sanitizePrompts(req: AiCompletionRequest): { system: string; user: string; redactedCount: number } {
    return this.sanitizePromptsForConfig(this.config, req);
  }

  private assertAirGapPermitted(cfg: AiProviderConfig, targetUrl: string): void {
    if (!isStrictOfflineMode(cfg.airGapMode)) return;
    if (!isLocalOrLanHost(targetUrl)) {
      throw new Error(
        `Strict Air-Gap / CODEPULSE_OFFLINE Mode is active: blocked outbound AI request to "${new URL(targetUrl).hostname}". Use Ollama, LM Studio, LocalAI, or Jan on localhost.`
      );
    }
  }

  private splitPromptHalf(text: string): [string, string] | null {
    if (text.length <= 700) return null;
    const mid = Math.floor(text.length / 2);
    // Prefer splitting cleanly along file header markers (`\n### `) or paragraph breaks (`\n\n`) near midpoint
    let splitIdx = text.indexOf('\n### ', mid);
    if (splitIdx < 0 || splitIdx > text.length - 300) {
      const rev = text.lastIndexOf('\n### ', mid);
      if (rev > 300) splitIdx = rev;
    }
    if (splitIdx < 0) {
      splitIdx = text.indexOf('\n\n', mid);
      if (splitIdx < 0 || splitIdx > text.length - 200) {
        splitIdx = text.lastIndexOf('\n', mid);
      }
    }
    if (splitIdx <= 200 || splitIdx >= text.length - 200) {
      splitIdx = mid;
    }
    const left = text.slice(0, splitIdx).trim();
    const right = text.slice(splitIdx).trim();
    if (!left || !right) return null;
    return [left, right];
  }

  private mergeJsonOrTextResponses(responses: AiCompletionResponse[], primaryModel: string, provider: AiProviderKind): AiCompletionResponse {
    if (responses.length === 1) return responses[0]!;
    const mergedFindings: unknown[] = [];
    const mergedAgreed: unknown[] = [];
    const mergedContested: unknown[] = [];
    const mergedRefuted: unknown[] = [];
    let parsedAnyJson = false;

    for (const r of responses) {
      try {
        const obj = parseRepairedJson<Record<string, unknown>>(r.text);
        parsedAnyJson = true;
        if (Array.isArray(obj.findings)) mergedFindings.push(...obj.findings);
        if (Array.isArray(obj.agreed)) mergedAgreed.push(...obj.agreed);
        if (Array.isArray(obj.contested)) mergedContested.push(...obj.contested);
        if (Array.isArray(obj.refuted_ids)) mergedRefuted.push(...obj.refuted_ids);
      } catch {
        // non-JSON chunk
      }
    }

    const combinedText = parsedAnyJson
      ? JSON.stringify({
          ...(mergedFindings.length > 0 || (mergedAgreed.length === 0 && mergedContested.length === 0)
            ? { findings: mergedFindings }
            : {}),
          ...(mergedAgreed.length > 0 ? { agreed: mergedAgreed } : {}),
          ...(mergedContested.length > 0 ? { contested: mergedContested } : {}),
          ...(mergedRefuted.length > 0 ? { refuted_ids: mergedRefuted } : {})
        })
      : responses.map((r) => r.text).filter(Boolean).join('\n\n');

    return {
      text: combinedText,
      promptTokens: responses.reduce((s, r) => s + r.promptTokens, 0),
      completionTokens: responses.reduce((s, r) => s + r.completionTokens, 0),
      totalTokens: responses.reduce((s, r) => s + r.totalTokens, 0),
      model: responses[0]?.model ?? primaryModel,
      provider: responses[0]?.provider ?? provider
    };
  }

  private estimateSerializedBodyBytes(cfg: AiProviderConfig, req: AiCompletionRequest, model: string): number {
    return Buffer.byteLength(
      JSON.stringify({
        model,
        temperature: req.temperature ?? 0.15,
        max_tokens: req.maxOutputTokens ?? 8192,
        messages: [
          { role: 'system', content: req.systemPrompt },
          { role: 'user', content: req.userPrompt }
        ]
      }),
      'utf8'
    );
  }

  private async dispatchWith413Bisect(
    cfg: AiProviderConfig,
    req: AiCompletionRequest,
    model: string,
    depth = 0
  ): Promise<AiCompletionResponse> {
    const payloadBytes = this.estimateSerializedBodyBytes(cfg, req, model);
    const maxBytes = getProviderMaxPayloadBytes(cfg.provider);
    if (payloadBytes > maxBytes && depth < 5) {
      const halves = this.splitPromptHalf(req.userPrompt);
      if (halves) {
        req.onDiagnosticTrace?.({
          outcome: 'bisected',
          provider: cfg.provider,
          model,
          payloadBytes,
          detail: `Pre-flight payload ${payloadBytes}B exceeds ${maxBytes}B ceiling; bisected cleanly (depth ${depth + 1})`
        });
        const leftRes = await this.dispatchWith413Bisect(cfg, { ...req, userPrompt: halves[0] }, model, depth + 1);
        const rightRes = await this.dispatchWith413Bisect(cfg, { ...req, userPrompt: halves[1] }, model, depth + 1);
        return this.mergeJsonOrTextResponses([leftRes, rightRes], model, cfg.provider);
      }
    }

    try {
      const res = await this.withRateLimitRetry(() => this.dispatchRequest(cfg, req, model), cfg, req);
      req.onDiagnosticTrace?.({
        outcome: 'ok',
        provider: cfg.provider,
        model,
        status: 200,
        payloadBytes
      });
      return res;
    } catch (err) {
      const status = (err as { status?: number })?.status;
      const msg = (err as Error)?.message ?? '';
      const isPayloadLimit =
        status === 413 ||
        /payload too large|entity too large|context[_ ]?length|maximum context|request too large|too many tokens/i.test(msg);
      if (isPayloadLimit && depth < 5) {
        const halves = this.splitPromptHalf(req.userPrompt);
        if (halves) {
          req.onDiagnosticTrace?.({
            outcome: 'bisected',
            provider: cfg.provider,
            model,
            status: status ?? 413,
            payloadBytes,
            detail: `Gateway ${status ?? 'size'} limit triggered recursive bisection (depth ${depth + 1})`
          });
          const leftRes = await this.dispatchWith413Bisect(cfg, { ...req, userPrompt: halves[0] }, model, depth + 1);
          const rightRes = await this.dispatchWith413Bisect(cfg, { ...req, userPrompt: halves[1] }, model, depth + 1);
          return this.mergeJsonOrTextResponses([leftRes, rightRes], model, cfg.provider);
        }
      }
      req.onDiagnosticTrace?.({
        outcome: 'error',
        provider: cfg.provider,
        model,
        ...(status ? { status } : {}),
        payloadBytes,
        detail: msg.slice(0, 180)
      });
      throw err;
    }
  }

  async complete(req: AiCompletionRequest): Promise<AiCompletionResponse> {
    if (!this.isConfigured()) {
      throw new Error(
        `AI provider "${this.config.provider}" has no API key configured. Set a key in Settings or switch to Pollinations Free / Ollama.`
      );
    }

    const { system: safeSystem, user: safeUser, redactedCount } = this.sanitizePrompts(req);
    const estimatedInput = TokenBudgeter.estimateTokens(safeSystem + safeUser);
    this.budgeter.assertCanAfford(estimatedInput);

    await this.waitForPaceSlot(this.config, req);

    const model = req.useFastModel && this.config.fastModel ? this.config.fastModel : this.config.model;
    const sanitizedReq = {
      ...req,
      systemPrompt: safeSystem,
      userPrompt: safeUser,
      temperature: req.temperature ?? this.config.temperature,
      maxOutputTokens: req.maxOutputTokens ?? this.config.maxOutputTokens
    };

    const tryCandidateConfig = async (cfg: AiProviderConfig, cReq: AiCompletionRequest, cModel: string): Promise<AiCompletionResponse> => {
      try {
        return await this.dispatchWith413Bisect(cfg, cReq, cModel, 0);
      } catch (err) {
        const classified = classifyProviderHttpFailure(err);
        if (classified.disableProviderForRun) {
          this.disabledProviders.add(cfg.provider);
          getFlightRecorder().record({
            level: 'warn',
            source: 'ai',
            event: 'provider.disabled_for_run',
            message: `${cfg.provider}: ${classified.reason}`
          });
        }
        // Single clean retry on HTTP 400 when optional JSON/reasoning params were rejected
        if (classified.category === 'capability_or_safety' && classified.status === 400 && cReq.jsonMode) {
          return this.dispatchWith413Bisect(cfg, { ...cReq, jsonMode: false }, cModel, 0);
        }
        throw err;
      }
    };

    const fallbacks = [
      ...(this.config.fallbackChain ?? []),
      ...(this.config.fallbackProvider ? [this.config.fallbackProvider] : [])
    ];

    try {
      if (this.disabledProviders.has(this.config.provider) && fallbacks.length > 0) {
        throw Object.assign(new Error(`Provider ${this.config.provider} disabled for this run`), { status: 403 });
      }
      const response = await tryCandidateConfig(this.config, sanitizedReq, model);
      this.budgeter.recordUsage(response.totalTokens || estimatedInput + TokenBudgeter.estimateTokens(response.text));
      const restoredText = redactedCount > 0 ? this.firewall.restoreNonSecrets(response.text) : response.text;
      getFlightRecorder().record({
        level: 'info',
        source: 'ai',
        event: 'ai_complete',
        message: `${response.provider}/${response.model} completed (${response.totalTokens} tokens)`,
        detail: { provider: response.provider, model: response.model, tokens: response.totalTokens }
      });
      return { ...response, text: restoredText, redactedItemsCount: redactedCount, usedFallback: false };
    } catch (primaryErr) {
      if ((primaryErr as Error)?.name === 'AbortError' || req.signal?.aborted) {
        throw primaryErr;
      }
      const classified = classifyProviderHttpFailure(primaryErr);
      if (fallbacks.length === 0 || !classified.shouldFailover) {
        throw primaryErr;
      }

      let lastErr: unknown = primaryErr;
      for (const rawFb of fallbacks) {
        if (this.disabledProviders.has(rawFb.provider)) continue;
        const fb: AiProviderConfig = {
          ...rawFb,
          airGapMode: rawFb.airGapMode ?? this.config.airGapMode,
          privacyFirewall:
            rawFb.provider === 'pollinations-free'
              ? true
              : (rawFb.privacyFirewall ?? this.config.privacyFirewall)
        };
        try {
          const fbSanitized = this.sanitizePromptsForConfig(fb, req);
          const fbReq = {
            ...sanitizedReq,
            systemPrompt: fbSanitized.system,
            userPrompt: fbSanitized.user,
            ...(classified.stripOptionalFields ? { jsonMode: false } : {})
          };
          const fbModel = req.useFastModel && fb.fastModel ? fb.fastModel : fb.model;
          const fbRes = await tryCandidateConfig(fb, fbReq, fbModel);
          this.budgeter.recordUsage(fbRes.totalTokens || estimatedInput + TokenBudgeter.estimateTokens(fbRes.text));
          const totalRedacted = Math.max(redactedCount, fbSanitized.redactedCount);
          const restoredText = totalRedacted > 0 ? this.firewall.restoreNonSecrets(fbRes.text) : fbRes.text;
          return { ...fbRes, text: restoredText, redactedItemsCount: totalRedacted, usedFallback: true };
        } catch (err) {
          lastErr = err;
        }
      }
      throw lastErr;
    }
  }

  async completeStream(req: AiCompletionRequest, onChunk: (chunk: string) => void): Promise<AiCompletionResponse> {
    if (!this.isConfigured()) {
      throw new Error(`AI provider "${this.config.provider}" is not configured.`);
    }

    const { system: safeSystem, user: safeUser, redactedCount } = this.sanitizePrompts(req);
    const estimatedInput = TokenBudgeter.estimateTokens(safeSystem + safeUser);
    this.budgeter.assertCanAfford(estimatedInput);

    await this.waitForPaceSlot(this.config, req);
    const model = req.useFastModel && this.config.fastModel ? this.config.fastModel : this.config.model;
    const sanitizedReq = {
      ...req,
      systemPrompt: safeSystem,
      userPrompt: safeUser,
      temperature: req.temperature ?? this.config.temperature,
      maxOutputTokens: req.maxOutputTokens ?? this.config.maxOutputTokens
    };

    if (this.config.provider !== 'gemini' && this.config.provider !== 'anthropic' && this.config.provider !== 'pollinations-free') {
      try {
        const res = await this.streamOpenAiCompatible(this.config, sanitizedReq, model, onChunk);
        this.budgeter.recordUsage(res.totalTokens);
        return { ...res, redactedItemsCount: redactedCount, usedFallback: false };
      } catch {
        // Fallback cleanly to buffered completion
      }
    }

    const full = await this.complete(req);
    if (full.text) {
      const step = Math.max(24, Math.ceil(full.text.length / 8));
      for (let i = 0; i < full.text.length; i += step) {
        onChunk(full.text.slice(i, i + step));
      }
    }
    return full;
  }

  private resolveChatCompletionsEndpoint(cfg: AiProviderConfig): string {
    const desc = resolveProviderDescriptor(cfg.provider);
    const cleanKey = (cfg.apiKey ?? '').trim();
    const hasRealKey = Boolean(cleanKey && cleanKey !== 'local');
    const rawBase = (
      cfg.baseUrl ||
      (cfg.provider === 'pollinations-free' && hasRealKey ? 'https://gen.pollinations.ai/v1' : '') ||
      OPENAI_COMPATIBLE_BASE_URLS[cfg.provider] ||
      desc?.baseUrl ||
      'https://api.openai.com/v1'
    ).replace(/\/$/, '');
    if (cfg.provider === 'pollinations-free' && !cfg.baseUrl && !hasRealKey) {
      return rawBase.endsWith('/openai') ? rawBase : `${rawBase}/openai`;
    }
    if (cfg.provider === 'pollinations-free' && /text\.pollinations\.ai$/i.test(rawBase)) {
      return `${rawBase}/openai`;
    }
    if (rawBase.endsWith('/chat/completions')) return rawBase;
    if (desc?.protocol === 'ollama-native' && !rawBase.endsWith('/v1')) {
      return `${rawBase}/v1/chat/completions`;
    }
    return `${rawBase}/chat/completions`;
  }

  private async streamOpenAiCompatible(
    cfg: AiProviderConfig,
    req: AiCompletionRequest,
    model: string,
    onChunk: (chunk: string) => void
  ): Promise<AiCompletionResponse> {
    const endpoint = this.resolveChatCompletionsEndpoint(cfg);
    this.assertAirGapPermitted(cfg, endpoint);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(cfg.customHeaders ?? {})
    };
    const cleanKey = (cfg.apiKey ?? '').trim();
    if (cleanKey && cleanKey !== 'local') headers.Authorization = `Bearer ${cleanKey}`;

    const timeoutMs = Math.max(5000, Math.min(300_000, cfg.timeoutMs ?? 90_000));
    const isOpenAiReasoning = /^(?:openai\/)?o[134](?:[-_]|$)/i.test(model);
    const res = await this.fetchImpl(endpoint, {
      method: 'POST',
      headers,
      signal: combineAbortSignals(req.signal, timeoutMs),
      body: JSON.stringify({
        model,
        stream: true,
        ...(isOpenAiReasoning
          ? { max_completion_tokens: req.maxOutputTokens ?? 4096 }
          : {
              temperature: req.temperature ?? 0.2,
              max_tokens: req.maxOutputTokens ?? 4096
            }),
        messages: [
          { role: 'system', content: req.systemPrompt },
          { role: 'user', content: req.userPrompt }
        ]
      })
    });
    if (!res.ok) await this.handleErrorResponse(res, cfg.provider);

    const contentType = res.headers.get('content-type') ?? '';
    if (!contentType.includes('text/event-stream') || !res.body) {
      const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const text = json.choices?.[0]?.message?.content ?? '';
      if (text) onChunk(text);
      const pTok = TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
      const cTok = TokenBudgeter.estimateTokens(text);
      return { text, promptTokens: pTok, completionTokens: cTok, totalTokens: pTok + cTok, model, provider: cfg.provider };
    }

    let fullText = '';
    for await (const sseEvent of streamSseEvents(res.body, { signal: req.signal })) {
      const payload = sseEvent.data.trim();
      if (!payload || payload === '[DONE]') continue;
      try {
        const parsed = JSON.parse(payload) as { choices?: Array<{ delta?: { content?: string } }> };
        const delta = parsed.choices?.[0]?.delta?.content ?? '';
        if (delta) {
          fullText += delta;
          onChunk(delta);
        }
      } catch {
        // ignore malformed SSE fragment
      }
    }
    const pTok = TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
    const cTok = TokenBudgeter.estimateTokens(fullText);
    return { text: fullText, promptTokens: pTok, completionTokens: cTok, totalTokens: pTok + cTok, model, provider: cfg.provider };
  }

  private async withRateLimitRetry<T>(
    fn: () => Promise<T>,
    cfg: AiProviderConfig = this.config,
    req?: Pick<AiCompletionRequest, 'signal' | 'onRateLimitWait' | 'maxCooldownWaitMs'>
  ): Promise<T> {
    const maxRetries = Math.max(0, cfg.maxRetries ?? this.config.maxRetries ?? 5);
    const breaker = this.getCircuitBreaker(cfg);
    const hasFallbacks =
      cfg === this.config &&
      ((this.config.fallbackChain?.length ?? 0) > 0 || Boolean(this.config.fallbackProvider));
    let attempt = 0;
    let longCooldownRetries = 0;
    while (true) {
      throwIfAborted(req?.signal);
      try {
        return await breaker.execute(() => fn());
      } catch (err) {
        if ((err as Error)?.name === 'AbortError' || req?.signal?.aborted) {
          throw err;
        }
        attempt++;
        const status = (err as { status?: number })?.status;
        const errName = (err as Error)?.name ?? '';
        const isCircuitOpen =
          errName === 'BrokenCircuitError' || /circuit breaker|execution prevented/i.test((err as Error)?.message ?? '');
        if (attempt > maxRetries || (!isRetryableProviderError(err) && !isCircuitOpen)) {
          throw err;
        }
        const retryAfterMs = (err as { retryAfterMs?: number } | undefined)?.retryAfterMs;
        if (
          hasFallbacks &&
          (status === 402 || status === 429 || isCircuitOpen || Boolean(retryAfterMs) || ((status === 503 || status === 529) && attempt >= 2))
        ) {
          // Prefer instant failover to a configured backup provider over sleeping on rate limits/billing/open breaker
          throw err;
        }
        const baseDelay = isCircuitOpen
          ? Math.min(16_000, 3_000 * attempt)
          : (retryAfterMs ?? Math.min(30_000, 500 * Math.pow(2, attempt - 1)));
        const waitMs = baseDelay + Math.floor(Math.random() * 500);
        if (req?.maxCooldownWaitMs !== undefined && waitMs > req.maxCooldownWaitMs) {
          throw err;
        }
        if (waitMs > 10_000) {
          longCooldownRetries++;
          if (longCooldownRetries > 1) {
            throw err;
          }
        }
        const remainingSec = Math.max(1, Math.ceil(waitMs / 1000));
        const msg = `${cfg.provider} cooldown (${remainingSec}s remaining before retry ${attempt}/${maxRetries})`;
        req?.onRateLimitWait?.({ provider: cfg.provider, waitMs, remainingSec, message: msg });
        getFlightRecorder().record({ level: 'warn', source: 'ai', event: 'rate_limit_wait', message: msg });
        await abortableDelay(waitMs, req?.signal);
      }
    }
  }

  private async dispatchRequest(cfg: AiProviderConfig, req: AiCompletionRequest, model: string): Promise<AiCompletionResponse> {
    const desc = resolveProviderDescriptor(cfg.provider);
    const protocol = desc?.protocol;
    if (protocol === 'gemini-native' || cfg.provider === 'gemini') {
      return this.callGemini(cfg, req, model);
    }
    if (protocol === 'anthropic-compatible' || cfg.provider === 'anthropic') {
      return this.callAnthropic(cfg, req, model);
    }
    return this.callOpenAiCompatible(cfg, req, model);
  }

  private async handleErrorResponse(res: Response, provider: string): Promise<never> {
    const retryHeader = res.headers.get('retry-after');
    let retryAfterMs = retryHeader && /^\d+$/.test(retryHeader) ? Number(retryHeader) * 1000 : undefined;
    const rawBody = await res.text().catch(() => '');
    const bodyText = maskSecrets(rawBody);
    let parsedCode: string | undefined;
    let parsedMsg = bodyText;
    try {
      const j = JSON.parse(bodyText) as {
        error?: string | { code?: string; message?: string };
        code?: string;
        message?: string;
        retryAfter?: number;
      };
      if (j && typeof j === 'object') {
        if (typeof j.error === 'object' && j.error) {
          parsedCode = j.error.code || j.code;
          parsedMsg = j.error.message || j.message || bodyText;
        } else {
          parsedCode = j.code || (typeof j.error === 'string' && j.error.length < 48 ? j.error : undefined);
          parsedMsg = j.message || (typeof j.error === 'string' ? j.error : bodyText);
        }
        if (typeof j.retryAfter === 'number' && Number.isFinite(j.retryAfter) && j.retryAfter > 0) {
          retryAfterMs = Math.round(j.retryAfter * 1000);
        }
      }
    } catch {
      // Non-JSON error body
    }

    const retryMatch = /retry\s+after\s+(\d+)\s*s/i.exec(parsedMsg) || /retry\s+after\s+(\d+)\s*s/i.exec(bodyText);
    if (retryMatch && retryMatch[1]) {
      retryAfterMs = Number(retryMatch[1]) * 1000;
    }

    let friendlyMessage: string;
    if ((res.status === 402 || res.status === 429) && (parsedCode === 'FREE_LIMIT' || retryAfterMs)) {
      const waitSec = retryAfterMs ? Math.max(1, Math.ceil(retryAfterMs / 1000)) : 45;
      friendlyMessage =
        provider === 'pollinations-free'
          ? `Pollinations free tier cooldown active — retry after ${waitSec}s (or supply a Pollinations API key in Settings to bypass the wait).`
          : `${provider} rate limit reached (${res.status}) — retry after ${waitSec}s.`;
    } else {
      friendlyMessage = `${provider} API error (${res.status}): ${parsedMsg.slice(0, 320)}`;
    }

    getFlightRecorder().record({
      level: res.status >= 500 ? 'error' : 'warn',
      source: 'ai',
      event: parsedCode || `HTTP_${res.status}`,
      statusCode: res.status,
      message: friendlyMessage
    });

    const err = new Error(friendlyMessage) as Error & {
      status?: number;
      retryAfterMs?: number;
      code?: string;
    };
    err.status = res.status;
    err.retryAfterMs = retryAfterMs;
    if (parsedCode) err.code = parsedCode;
    throw err;
  }

  private async callGemini(cfg: AiProviderConfig, req: AiCompletionRequest, model: string): Promise<AiCompletionResponse> {
    const base = (cfg.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, '');
    this.assertAirGapPermitted(cfg, base);
    const url = `${base}/models/${encodeURIComponent(model)}:generateContent`;
    const timeoutMs = Math.max(5000, Math.min(300_000, cfg.timeoutMs ?? 90_000));

    const body: Record<string, unknown> = {
      systemInstruction: { parts: [{ text: req.systemPrompt }] },
      contents: [{ role: 'user', parts: [{ text: req.userPrompt }] }],
      generationConfig: {
        temperature: req.temperature ?? 0.15,
        maxOutputTokens: req.maxOutputTokens ?? 8192,
        ...(req.jsonMode ? { responseMimeType: 'application/json' } : {})
      }
    };

    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(cfg.apiKey ? { 'x-goog-api-key': cfg.apiKey } : {}),
        ...(cfg.customHeaders ?? {})
      },
      signal: combineAbortSignals(req.signal, timeoutMs),
      body: JSON.stringify(body)
    });
    if (!res.ok) await this.handleErrorResponse(res, 'Gemini');

    const json = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number; totalTokenCount?: number };
    };
    const text = json.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('') ?? '';
    const promptTokens = json.usageMetadata?.promptTokenCount ?? TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
    const completionTokens = json.usageMetadata?.candidatesTokenCount ?? TokenBudgeter.estimateTokens(text);

    return {
      text,
      promptTokens,
      completionTokens,
      totalTokens: json.usageMetadata?.totalTokenCount ?? promptTokens + completionTokens,
      model,
      provider: 'gemini'
    };
  }

  private async callAnthropic(cfg: AiProviderConfig, req: AiCompletionRequest, model: string): Promise<AiCompletionResponse> {
    const base = (cfg.baseUrl ?? 'https://api.anthropic.com/v1').replace(/\/$/, '');
    this.assertAirGapPermitted(cfg, base);
    const timeoutMs = Math.max(5000, Math.min(300_000, cfg.timeoutMs ?? 90_000));
    const res = await this.fetchImpl(`${base}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': cfg.apiKey ?? '',
        'anthropic-version': '2023-06-01',
        ...(cfg.customHeaders ?? {})
      },
      signal: combineAbortSignals(req.signal, timeoutMs),
      body: JSON.stringify({
        model,
        system: req.systemPrompt,
        max_tokens: req.maxOutputTokens ?? 8192,
        temperature: req.temperature ?? 0.15,
        messages: [{ role: 'user', content: req.userPrompt }]
      })
    });
    if (!res.ok) await this.handleErrorResponse(res, 'Anthropic');

    const json = (await res.json()) as {
      content?: Array<{ type: string; text?: string }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const text = json.content?.filter((c) => c.type === 'text').map((c) => c.text ?? '').join('') ?? '';
    const promptTokens = json.usage?.input_tokens ?? TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
    const completionTokens = json.usage?.output_tokens ?? TokenBudgeter.estimateTokens(text);

    return {
      text,
      promptTokens,
      completionTokens,
      totalTokens: promptTokens + completionTokens,
      model,
      provider: 'anthropic'
    };
  }

  private async tryPollinationsKeylessFallback(
    req: AiCompletionRequest,
    timeoutMs: number
  ): Promise<AiCompletionResponse | null> {
    const llm7Endpoint = 'https://api.llm7.io/v1/chat/completions';
    for (const candidateModel of ['gemma4:31b', 'gpt-oss:20b']) {
      try {
        const fbRes = await this.fetchImpl(llm7Endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: combineAbortSignals(req.signal, Math.min(timeoutMs, 30_000)),
          body: JSON.stringify({
            model: candidateModel,
            temperature: req.temperature ?? 0.15,
            max_tokens: req.maxOutputTokens ?? 8192,
            messages: [
              { role: 'system', content: req.systemPrompt },
              { role: 'user', content: req.userPrompt }
            ]
          })
        });
        if (!fbRes.ok) continue;
        const fbJson = (await fbRes.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
          usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
        };
        const fbText = fbJson.choices?.[0]?.message?.content ?? '';
        if (!fbText) continue;
        const fbPromptTok = fbJson.usage?.prompt_tokens ?? TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
        const fbCompTok = fbJson.usage?.completion_tokens ?? TokenBudgeter.estimateTokens(fbText);
        getFlightRecorder().record({
          level: 'warn',
          source: 'ai',
          event: 'pollinations_upstream_fallback',
          statusCode: 200,
          message: `Pollinations upstream alias outage (400) — transparently served via keyless LLM7 (${candidateModel}).`
        });
        return {
          text: fbText,
          promptTokens: fbPromptTok,
          completionTokens: fbCompTok,
          totalTokens: fbJson.usage?.total_tokens ?? fbPromptTok + fbCompTok,
          model: candidateModel,
          provider: 'llm7',
          usedFallback: true
        };
      } catch {
        // try next free candidate
      }
    }
    return null;
  }

  private async callOpenAiCompatible(cfg: AiProviderConfig, req: AiCompletionRequest, model: string): Promise<AiCompletionResponse> {
    const endpoint = this.resolveChatCompletionsEndpoint(cfg);
    this.assertAirGapPermitted(cfg, endpoint);
    const timeoutMs = Math.max(5000, Math.min(300_000, cfg.timeoutMs ?? 90_000));

    const desc = resolveProviderDescriptor(cfg.provider);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(desc?.extraHeaders ?? {}),
      ...(cfg.customHeaders ?? {})
    };
    const cleanKey = (cfg.apiKey ?? '').trim();
    if (cleanKey && cleanKey !== 'local') {
      if (desc?.authHeader === 'x-api-key') {
        headers['x-api-key'] = cleanKey;
      } else {
        headers.Authorization = `Bearer ${cleanKey}`;
      }
    }

    const isOpenAiReasoning = /^(?:openai\/)?o[134](?:[-_]|$)/i.test(model);
    const isReasonerNoJsonMode = /deepseek-reasoner|deepseek-r1/i.test(model);
    const supportsJsonObject =
      req.jsonMode &&
      !isReasonerNoJsonMode &&
      cfg.provider !== 'ollama' &&
      cfg.provider !== 'lmstudio' &&
      cfg.provider !== 'pollinations-free';

    const res = await this.fetchImpl(endpoint, {
      method: 'POST',
      headers,
      signal: combineAbortSignals(req.signal, timeoutMs),
      body: JSON.stringify({
        model,
        ...(isOpenAiReasoning
          ? { max_completion_tokens: req.maxOutputTokens ?? 8192 }
          : {
              temperature: req.temperature ?? 0.15,
              max_tokens: req.maxOutputTokens ?? 8192
            }),
        ...(supportsJsonObject ? { response_format: { type: 'json_object' } } : {}),
        messages: [
          { role: 'system', content: req.systemPrompt },
          { role: 'user', content: req.userPrompt }
        ]
      })
    });
    if (!res.ok) {
      if (cfg.provider === 'pollinations-free' && !(cleanKey && cleanKey !== 'local') && res.status === 400 && !isStrictOfflineMode(cfg.airGapMode)) {
        const peek = await res.clone().text().catch(() => '');
        if (/invalid model or alias/i.test(peek)) {
          const bridged = await this.tryPollinationsKeylessFallback(req, timeoutMs);
          if (bridged) return bridged;
          const err = new Error(
            'Pollinations.ai free endpoint is returning an upstream alias error (HTTP 400: Invalid model or alias) and the backup keyless LLM7 tier is temporarily rate-limited. Wait ~60s, select LLM7.io / Ollama, or add a free API key (Gemini / Groq / Cerebras / OpenRouter).'
          ) as Error & { status?: number; code?: string };
          err.status = 400;
          err.code = 'POLLINATIONS_UPSTREAM_OUTAGE';
          throw err;
        }
      }
      await this.handleErrorResponse(res, cfg.provider);
    }

    const json = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
    };
    const text = json.choices?.[0]?.message?.content ?? '';
    const promptTokens = json.usage?.prompt_tokens ?? TokenBudgeter.estimateTokens(req.systemPrompt + req.userPrompt);
    const completionTokens = json.usage?.completion_tokens ?? TokenBudgeter.estimateTokens(text);

    return {
      text,
      promptTokens,
      completionTokens,
      totalTokens: json.usage?.total_tokens ?? promptTokens + completionTokens,
      model,
      provider: cfg.provider
    };
  }
}
