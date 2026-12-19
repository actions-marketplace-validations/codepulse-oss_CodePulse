import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  ByokAiClient,
  PROVIDER_REGISTRY,
  classifyModelFreeTier,
  classifyProviderHttpFailure,
  compareNaturalAlpha,
  discoverModels,
  discoverProviderModels,
  getRegisteredProvidersSorted,
  isChatCodeCapableModelId,
  parseProviderModelsResponse,
  partitionAndSortModels,
  resetProviderCircuitBreakers,
  resolveAiConfigFromEnv,
  resolveProviderDescriptor,
  sanitizeMessagesForFailover,
  searchProvidersAndModels
} from '../index.js';

function assertSortedAlpha(items: string[], label: string): void {
  for (let i = 1; i < items.length; i++) {
    assert.ok(
      compareNaturalAlpha(items[i - 1]!, items[i]!) <= 0,
      `${label} not sorted A -> Z at index ${i}: "${items[i - 1]}" > "${items[i]}"`
    );
  }
}

test('v3.4.2 provider registry loads 65+ unique providers with valid adapters and zero hardcoded secrets', () => {
  assert.ok(PROVIDER_REGISTRY.length >= 65, `Expected >= 65 providers, got ${PROVIDER_REGISTRY.length}`);
  const ids = new Set<string>();
  const validProtocols = new Set([
    'openai-compatible',
    'anthropic-compatible',
    'gemini-native',
    'bedrock',
    'ollama-native'
  ]);
  for (const p of PROVIDER_REGISTRY) {
    assert.equal(ids.has(p.id), false, `Duplicate provider id: ${p.id}`);
    ids.add(p.id);
    assert.ok(validProtocols.has(p.protocol), `Invalid protocol for ${p.id}: ${p.protocol}`);
    assert.ok(p.name.trim().length > 0);
    assert.ok(p.envKeyName.trim().length > 0);
    assert.ok(p.defaultModels.length >= 1, `Missing defaultModels for ${p.id}`);
    assert.equal(/(?:sk-[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})/.test(JSON.stringify(p)), false);
  }

  // FCC parity spot checks
  for (const expectedId of [
    'tokenrouter', 'open_router', 'kilo', 'nararoute', 'orcarouter', 'experiential', 'zenmux',
    'opencode_zen', 'opencode_go', 'ollama_cloud', 'nvidia_nim', 'groq', 'cerebras', 'sambanova',
    'cloudflare', 'github_models', 'huggingface', 'mistral_codestral', 'zai', 'zai_api', 'cohere',
    'gemini', 'openai_api', 'anthropic', 'xai', 'deepseek', 'together', 'fireworks', 'deepinfra',
    'siliconflow', 'novita', 'nebius', 'hyperbolic', 'chutes', 'requesty', 'venice', 'kimi',
    'minimax', 'alibaba_cloud', 'stepfun', 'upstage', 'bedrock', 'azure_openai', 'azure_foundry',
    'vertex', 'ollama', 'lmstudio', 'llamacpp', 'vllm', 'sglang', 'localai', 'jan',
    'openai_custom', 'anthropic_custom'
  ]) {
    assert.ok(resolveProviderDescriptor(expectedId), `Expected provider "${expectedId}" in registry`);
  }

  // Legacy aliases resolve cleanly
  assert.equal(resolveProviderDescriptor('openrouter')?.id, 'open_router');
  assert.equal(resolveProviderDescriptor('github-models')?.id, 'github_models');
  assert.equal(resolveProviderDescriptor('openai-compatible')?.id, 'openai_custom');

  // Strict A -> Z sorting
  const sortedProviders = getRegisteredProvidersSorted();
  assertSortedAlpha(sortedProviders.map((p) => p.name), 'providers');
});

test('v3.4.2 live model discovery parses OpenAI, OpenRouter (0/0 pricing), Gemini, Anthropic, Ollama & filters non-chat models', async () => {
  assert.equal(isChatCodeCapableModelId('text-embedding-3-large'), false);
  assert.equal(isChatCodeCapableModelId('whisper-1'), false);
  assert.equal(isChatCodeCapableModelId('bge-reranker-large'), false);
  assert.equal(isChatCodeCapableModelId('veo-3-fast'), false);
  assert.equal(isChatCodeCapableModelId('llama-guard-3-8b'), false);
  assert.equal(isChatCodeCapableModelId('nano-banana-pro'), false);
  assert.equal(isChatCodeCapableModelId('deepseek/deepseek-chat:free'), true);
  assert.equal(isChatCodeCapableModelId('Qwen/Qwen2.5-Coder-32B-Instruct'), true);

  const openRouter = resolveProviderDescriptor('open_router')!;
  const orModels = parseProviderModelsResponse(openRouter, {
    data: [
      { id: 'z-ai/glm-5.3:free', pricing: { prompt: '0', completion: '0' }, context_length: 131072, architecture: { input_modalities: ['text'], output_modalities: ['text'] } },
      { id: 'openai/text-embedding-3-small', pricing: { prompt: '0.00002', completion: '0' } },
      { id: 'anthropic/claude-sonnet-4', pricing: { prompt: '0.000003', completion: '0.000015' }, context_length: 200000, architecture: { input_modalities: ['text', 'image'], output_modalities: ['text'] } },
      { id: 'black-forest-labs/flux-pro', architecture: { output_modalities: ['image'] } }
    ]
  });
  assert.equal(orModels.length, 2);
  const glmFree = orModels.find((m) => m.id === 'z-ai/glm-5.3:free')!;
  assert.equal(glmFree.isFree, true);
  assert.equal(glmFree.freeTierKind, 'zero_cost');
  assert.equal(glmFree.contextWindow, 131072);

  // Explicit 0/0 pricing marks a model free even without :free suffix on a paid-tier provider
  const deepinfra = resolveProviderDescriptor('deepinfra')!;
  const zeroPaid = classifyModelFreeTier({
    id: 'custom/zero-model',
    providerId: deepinfra.id,
    hasFreeTier: false,
    pricingPrompt: 0,
    pricingCompletion: 0
  });
  assert.equal(zeroPaid.isFree, true);
  assert.equal(zeroPaid.freeTierKind, 'zero_cost');

  const gemini = resolveProviderDescriptor('gemini')!;
  const gemModels = parseProviderModelsResponse(gemini, {
    models: [
      { name: 'models/gemini-2.5-flash', displayName: 'Gemini 2.5 Flash', supportedGenerationMethods: ['generateContent'], inputTokenLimit: 1048576 },
      { name: 'models/text-embedding-004', displayName: 'Text Embedding 004', supportedGenerationMethods: ['embedContent'] }
    ]
  });
  assert.equal(gemModels.length, 1);
  assert.equal(gemModels[0]!.id, 'gemini-2.5-flash');
  assert.equal(gemModels[0]!.isFree, true);
  assert.equal(gemModels[0]!.freeTierKind, 'free_tier');

  const anthropic = resolveProviderDescriptor('anthropic')!;
  const antModels = parseProviderModelsResponse(anthropic, {
    data: [{ id: 'claude-sonnet-4-20250514', display_name: 'Claude Sonnet 4' }]
  });
  assert.equal(antModels.length, 1);
  assert.equal(antModels[0]!.isFree, false);
  assert.equal(antModels[0]!.freeTierKind, 'paid');

  const ollama = resolveProviderDescriptor('ollama')!;
  const ollModels = parseProviderModelsResponse(ollama, {
    models: [{ name: 'qwen2.5-coder:14b' }]
  });
  assert.equal(ollModels.length, 1);
  assert.equal(ollModels[0]!.isFree, true);
  assert.equal(ollModels[0]!.freeTierKind, 'local');

  // Offline graceful fallback + 12h cache
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v342-cache-'));
  try {
    const cachePath = path.join(tmpDir, 'models.json');
    const catalog = await discoverModels({
      cachePath,
      refresh: true,
      fetchImpl: async () => {
        throw new Error('offline');
      }
    });
    assert.ok(catalog.providers.length >= 65);
    assert.ok(catalog.freeModels.length > 0);
    assert.ok(catalog.paidModels.length > 0);
    assertSortedAlpha(catalog.freeModels.map((m) => m.displayName), 'freeModels');
    assertSortedAlpha(catalog.paidModels.map((m) => m.displayName), 'paidModels');
    assert.ok(catalog.freeModels.every((m) => m.isFree));
    assert.ok(catalog.paidModels.every((m) => !m.isFree));

    // Search keeps Free Models isolated & sorted A -> Z
    const sFree = searchProvidersAndModels(catalog, 'free');
    assert.equal(sFree.paidModels.length, 0);
    assert.ok(sFree.freeModels.length > 0);
    assertSortedAlpha(sFree.freeModels.map((m) => m.displayName), 'search freeModels');

    const sLocal = searchProvidersAndModels(catalog, 'local ollama');
    assert.ok(sLocal.freeModels.some((m) => m.providerId === 'ollama'));
    assert.equal(sLocal.paidModels.length, 0);

    const partitioned = partitionAndSortModels([...orModels, ...antModels, ...ollModels]);
    assertSortedAlpha(partitioned.freeModels.map((m) => m.displayName), 'partitioned free');
    assertSortedAlpha(partitioned.paidModels.map((m) => m.displayName), 'partitioned paid');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('v3.4.2 circuit breaker & failover handle 402/403 immediate skip, 429/503 failover, and 422/400 sanitization', async () => {
  resetProviderCircuitBreakers();

  const c402 = classifyProviderHttpFailure(Object.assign(new Error('Billing required'), { status: 402 }));
  assert.equal(c402.category, 'hard_auth_billing');
  assert.equal(c402.retryable, false);
  assert.equal(c402.disableProviderForRun, true);
  assert.equal(c402.shouldFailover, true);

  const c403 = classifyProviderHttpFailure(Object.assign(new Error('Forbidden'), { status: 403 }));
  assert.equal(c403.disableProviderForRun, true);

  const c429 = classifyProviderHttpFailure(Object.assign(new Error('Rate limited'), { status: 429 }));
  assert.equal(c429.category, 'transient');
  assert.equal(c429.retryable, true);
  assert.equal(c429.shouldFailover, true);

  const c422 = classifyProviderHttpFailure(Object.assign(new Error('Content safety screening'), { status: 422 }));
  assert.equal(c422.category, 'capability_or_safety');
  assert.equal(c422.stripOptionalFields, true);
  assert.equal(c422.shouldFailover, true);

  const c400 = classifyProviderHttpFailure(Object.assign(new Error('Unknown field reasoning_content'), { status: 400 }));
  assert.equal(c400.category, 'capability_or_safety');
  assert.equal(c400.stripOptionalFields, true);

  const sanitized = sanitizeMessagesForFailover([
    { role: 'assistant', content: 'hi', reasoning_content: 'secret chain' } as { role: string; content: string; reasoning_content?: string }
  ]);
  assert.equal('reasoning_content' in sanitized[0]!, false);

  // Live end-to-end failover: primary returns 402 (billing), immediately disables primary & succeeds on fallback without retry sleep
  let primaryCalls = 0;
  let fallbackCalls = 0;
  const mockFetch = async (url: string | URL | Request) => {
    const u = String(url);
    if (u.includes('api.openai.com')) {
      primaryCalls++;
      return new Response(JSON.stringify({ error: { message: 'insufficient_quota' } }), { status: 402 });
    }
    fallbackCalls++;
    return new Response(
      JSON.stringify({
        choices: [{ message: { content: '{"findings":[]}' } }],
        usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 }
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const client = new ByokAiClient({
    provider: 'openai_api',
    apiKey: 'test-key-1',
    model: 'gpt-4.1',
    fetchImpl: mockFetch as typeof fetch,
    fallbackChain: [{ provider: 'groq', apiKey: 'test-key-2', model: 'llama-3.3-70b-versatile' }]
  });

  const res1 = await client.complete({ systemPrompt: 'sys', userPrompt: 'usr', jsonMode: true });
  assert.equal(res1.usedFallback, true);
  assert.equal(res1.provider, 'groq');
  assert.equal(primaryCalls, 1, '402 billing failure must NOT retry primary');
  assert.equal(fallbackCalls, 1);
  assert.ok(client.getDisabledProviders().includes('openai_api'));

  // Second call skips disabled primary immediately
  const res2 = await client.complete({ systemPrompt: 'sys', userPrompt: 'usr', jsonMode: true });
  assert.equal(res2.usedFallback, true);
  assert.equal(primaryCalls, 1, 'Disabled primary must stay skipped on subsequent calls');
  assert.equal(fallbackCalls, 2);

  // 422 content safety screening fails over seamlessly without aborting
  const client422 = new ByokAiClient({
    provider: 'deepseek',
    apiKey: 'k1',
    model: 'deepseek-chat',
    fetchImpl: (async (url: string | URL | Request) => {
      if (String(url).includes('deepseek')) {
        return new Response(JSON.stringify({ error: { message: 'safety filter triggered' } }), { status: 422 });
      }
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok-fallback' } }] }), { status: 200 });
    }) as typeof fetch,
    fallbackChain: [{ provider: 'cerebras', apiKey: 'k2', model: 'llama-3.3-70b' }]
  });
  const res422 = await client422.complete({ systemPrompt: 'sys', userPrompt: 'security code', jsonMode: true });
  assert.equal(res422.usedFallback, true);
  assert.equal(res422.text, 'ok-fallback');
});

test('v3.4.3 regression: openai routes to api.openai.com, pollinations avoids Bearer local, keys never cross-contaminate, and discoverProviderModels uses live keys', async () => {
  // 1. Canonical 'openai' MUST route to api.openai.com/v1 (never ChatGPT Codex)
  const openaiDesc = resolveProviderDescriptor('openai');
  assert.equal(openaiDesc?.baseUrl, 'https://api.openai.com/v1');
  assert.equal(openaiDesc?.envKeyName, 'OPENAI_API_KEY');
  const codexDesc = resolveProviderDescriptor('openai_codex');
  assert.equal(codexDesc?.baseUrl, 'https://chatgpt.com/backend-api/codex');
  assert.equal(resolveProviderDescriptor('openai_api')?.id, 'openai');

  // 2. Remote keyless providers (pollinations-free, llm7) MUST NOT receive synthetic apiKey='local'
  const prevPollKey = process.env.POLLINATIONS_API_KEY;
  const prevGenericKey = process.env.CODEPULSE_AI_API_KEY;
  const prevActiveProv = process.env.CODEPULSE_AI_PROVIDER;
  const prevGroqKey = process.env.GROQ_API_KEY;
  delete process.env.POLLINATIONS_API_KEY;
  delete process.env.GROQ_API_KEY;
  process.env.CODEPULSE_AI_PROVIDER = 'gemini';
  process.env.CODEPULSE_AI_API_KEY = 'gemini-only-secret';
  try {
    const pollCfg = resolveAiConfigFromEnv({ provider: 'pollinations-free', model: 'openai-fast' });
    assert.equal(pollCfg.apiKey, undefined, 'pollinations-free must not receive apiKey="local" or another provider key');
    assert.equal(pollCfg.paceIntervalMs, 46_000, 'pollinations-free anonymous mode must keep 46s pacer enabled');

    const llm7Cfg = resolveAiConfigFromEnv({ provider: 'llm7' });
    assert.equal(llm7Cfg.apiKey, undefined, 'llm7 must not receive apiKey="local" or another provider key');

    // 3. Switching to groq must NOT inherit Gemini's CODEPULSE_AI_API_KEY
    const groqCfg = resolveAiConfigFromEnv({ provider: 'groq' });
    assert.equal(groqCfg.apiKey, undefined, 'CODEPULSE_AI_API_KEY for gemini must not leak into groq');

    // 4. Verify pollinations-free never sends Authorization header when anonymous
    let seenAuth: string | null = null;
    const pollClient = new ByokAiClient({
      ...pollCfg,
      paceIntervalMs: 0,
      fetchImpl: (async (_url: string | URL | Request, init?: RequestInit) => {
        const hdrs = new Headers(init?.headers);
        seenAuth = hdrs.get('authorization');
        return new Response(JSON.stringify({ choices: [{ message: { content: 'OK' } }] }), { status: 200 });
      }) as typeof fetch
    });
    const pollRes = await pollClient.complete({ systemPrompt: 'sys', userPrompt: 'ping' });
    assert.equal(pollRes.text, 'OK');
    assert.equal(seenAuth, null, 'Anonymous pollinations-free must not send Authorization header');
  } finally {
    if (prevPollKey === undefined) delete process.env.POLLINATIONS_API_KEY; else process.env.POLLINATIONS_API_KEY = prevPollKey;
    if (prevGenericKey === undefined) delete process.env.CODEPULSE_AI_API_KEY; else process.env.CODEPULSE_AI_API_KEY = prevGenericKey;
    if (prevActiveProv === undefined) delete process.env.CODEPULSE_AI_PROVIDER; else process.env.CODEPULSE_AI_PROVIDER = prevActiveProv;
    if (prevGroqKey === undefined) delete process.env.GROQ_API_KEY; else process.env.GROQ_API_KEY = prevGroqKey;
  }

  // 5. discoverProviderModels pulls live models with caller's key & cache invalidates when keys change
  const seenAuths: Record<string, string | null> = {};
  const liveFetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    const hdrs = new Headers(init?.headers);
    seenAuths[u] = hdrs.get('authorization');
    if (u === 'https://api.openai.com/v1/models' && hdrs.get('authorization') === 'Bearer sk-live-user-key') {
      return new Response(JSON.stringify({ data: [{ id: 'gpt-4.1' }, { id: 'o4-mini' }, { id: 'text-embedding-3-small' }] }), { status: 200 });
    }
    return new Response('{}', { status: 401 });
  }) as typeof fetch;

  const single = await discoverProviderModels('openai', { apiKey: 'sk-live-user-key', fetchImpl: liveFetch });
  assert.equal(single.source, 'live');
  assert.deepEqual(single.models.map((m) => m.id).sort(), ['gpt-4.1', 'o4-mini']);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp-v343-fp-'));
  try {
    const cachePath = path.join(tmpDir, 'catalog.json');
    const c1 = await discoverModels({ cachePath, fetchImpl: liveFetch });
    const c2 = await discoverModels({
      cachePath,
      apiKeys: { openai: 'sk-live-user-key' },
      fetchImpl: liveFetch
    });
    assert.equal(c1.fromCache, false);
    assert.equal(c2.fromCache, false, 'Adding an API key must invalidate previous unauthenticated cache');
    assert.ok(c2.liveProviders?.includes('openai'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
