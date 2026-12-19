/**
 * Universal 74-Provider Declarative AI Registry.
 * Protocol adapters share lightweight transport logic (`openai-compatible`,
 * `anthropic-compatible`, `gemini-native`, `bedrock`, `ollama-native`).
 * Zero hardcoded secrets or account IDs.
 */

export type ProviderProtocol =
  | 'openai-compatible'
  | 'anthropic-compatible'
  | 'gemini-native'
  | 'bedrock'
  | 'ollama-native';

export interface ProviderRegistryEntry {
  id: string;
  name: string;
  protocol: ProviderProtocol;
  baseUrl: string;
  modelsEndpoint: string;
  envKeyName: string;
  authHeader?: string;
  extraHeaders?: Record<string, string>;
  hasFreeTier: boolean;
  isLocal: boolean;
  supportsReasoningParam: boolean;
  defaultModels: string[];
  docsUrl: string;
  isCustom?: boolean;
  requiresKey?: boolean;
}

/** Strict case-insensitive natural A -> Z comparator. */
export function compareNaturalAlpha(a: string, b: string): number {
  return String(a ?? '').localeCompare(String(b ?? ''), undefined, {
    sensitivity: 'base',
    numeric: true
  });
}

function entry(
  id: string,
  name: string,
  baseUrl: string,
  envKeyName: string,
  docsUrl: string,
  defaultModels: string[],
  opts: Partial<ProviderRegistryEntry> = {}
): ProviderRegistryEntry {
  const protocol: ProviderProtocol = opts.protocol ?? 'openai-compatible';
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const defaultModelsEp =
    protocol === 'ollama-native'
      ? `${cleanBase}/api/tags`
      : protocol === 'gemini-native'
        ? `${cleanBase}/models`
        : `${cleanBase}/models`;
  return {
    id,
    name,
    protocol,
    baseUrl: cleanBase,
    modelsEndpoint: opts.modelsEndpoint ?? defaultModelsEp,
    envKeyName,
    ...(opts.authHeader ? { authHeader: opts.authHeader } : {}),
    ...(opts.extraHeaders ? { extraHeaders: opts.extraHeaders } : {}),
    hasFreeTier: opts.hasFreeTier ?? false,
    isLocal: opts.isLocal ?? false,
    supportsReasoningParam: opts.supportsReasoningParam ?? false,
    defaultModels,
    docsUrl,
    ...(opts.isCustom ? { isCustom: true } : {}),
    ...(opts.requiresKey !== undefined ? { requiresKey: opts.requiresKey } : {})
  };
}

/**
 * 74 built-in providers (parity with Free Claude Code's catalog plus standard cloud,
 * free-tier, aggregator, frontier, enterprise, and local runtimes + custom endpoints).
 */
export const PROVIDER_REGISTRY: readonly ProviderRegistryEntry[] = [
  entry('agnes', 'Agnes AI', 'https://apihub.agnes-ai.com/v1', 'AGNES_API_KEY', 'https://agnes-ai.com/', ['agnes-chat']),
  entry('alibaba_cloud', 'Alibaba Cloud (Model Studio)', 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', 'ALIBABA_CLOUD_API_KEY', 'https://www.alibabacloud.com/help/en/model-studio/get-api-key', ['qwen-max', 'qwen-plus', 'qwen2.5-coder-32b-instruct'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('anthropic', 'Anthropic', 'https://api.anthropic.com/v1', 'ANTHROPIC_API_KEY', 'https://platform.claude.com/settings/keys', ['claude-sonnet-4-20250514', 'claude-3-5-haiku-20241022'], { protocol: 'anthropic-compatible', authHeader: 'x-api-key', extraHeaders: { 'anthropic-version': '2023-06-01' }, supportsReasoningParam: true }),
  entry('anthropic_custom', 'Custom Anthropic-Compatible', 'http://127.0.0.1:8080/v1', 'CUSTOM_ANTHROPIC_API_KEY', 'https://docs.anthropic.com/', ['claude-sonnet-4-20250514'], { protocol: 'anthropic-compatible', authHeader: 'x-api-key', extraHeaders: { 'anthropic-version': '2023-06-01' }, isCustom: true, requiresKey: false }),
  entry('atlascloud', 'Atlas Cloud', 'https://api.atlascloud.ai/v1', 'ATLASCLOUD_API_KEY', 'https://console.atlascloud.ai/api-keys', ['deepseek-ai/DeepSeek-V3', 'Qwen/Qwen2.5-Coder-32B-Instruct']),
  entry('azure_foundry', 'Azure AI Foundry', 'https://YOUR-RESOURCE.services.ai.azure.com/models', 'AZURE_FOUNDRY_API_KEY', 'https://ai.azure.com/', ['gpt-4.1', 'DeepSeek-R1'], { supportsReasoningParam: true }),
  entry('azure_openai', 'Azure OpenAI', 'https://YOUR-RESOURCE.openai.azure.com/openai/v1', 'AZURE_OPENAI_API_KEY', 'https://ai.azure.com/', ['gpt-4.1', 'gpt-4o-mini'], { supportsReasoningParam: true }),
  entry('baseten', 'Baseten', 'https://inference.baseten.co/v1', 'BASETEN_API_KEY', 'https://docs.baseten.co/', ['deepseek-ai/DeepSeek-V3-0324']),
  entry('bedrock', 'Amazon Bedrock (Mantle)', 'https://bedrock-mantle.us-east-1.api.aws/v1', 'AWS_BEARER_TOKEN_BEDROCK', 'https://console.aws.amazon.com/bedrock/', ['anthropic.claude-sonnet-4-20250514-v1:0', 'amazon.nova-pro-v1:0'], { protocol: 'bedrock', supportsReasoningParam: true }),
  entry('byteplus', 'BytePlus ModelArk', 'https://ark.ap-southeast.bytepluses.com/api/v3', 'BYTEPLUS_API_KEY', 'https://console.byteplus.com/ark', ['deepseek-v3-250324', 'skylark-pro-250415']),
  entry('cerebras', 'Cerebras', 'https://api.cerebras.ai/v1', 'CEREBRAS_API_KEY', 'https://cloud.cerebras.ai', ['llama-3.3-70b', 'qwen-3-32b'], { hasFreeTier: true }),
  entry('cheaperinference', 'Cheaper Inference', 'https://api.cheaperinference.com/v1', 'CHEAPER_INFERENCE_API_KEY', 'https://cheaperinference.com/signup', ['deepseek/deepseek-chat', 'meta-llama/llama-3.3-70b-instruct']),
  entry('chutes', 'Chutes', 'https://llm.chutes.ai/v1', 'CHUTES_API_KEY', 'https://chutes.ai/docs/getting-started/authentication', ['deepseek-ai/DeepSeek-V3-0324', 'Qwen/Qwen3-Coder-480B-A35B-Instruct'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('cline_pass', 'ClinePass', 'https://api.cline.bot/api/v1', 'CLINE_API_KEY', 'https://app.cline.bot', ['anthropic/claude-sonnet-4', 'openai/gpt-4.1']),
  entry('cloudflare', 'Cloudflare Workers AI', 'https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/ai/v1', 'CLOUDFLARE_API_TOKEN', 'https://dash.cloudflare.com/profile/api-tokens', ['@cf/meta/llama-3.3-70b-instruct-fp8-fast', '@cf/qwen/qwen2.5-coder-32b-instruct'], { hasFreeTier: true }),
  entry('cohere', 'Cohere', 'https://api.cohere.ai/compatibility/v1', 'COHERE_API_KEY', 'https://dashboard.cohere.com/api-keys', ['command-a-03-2025', 'command-r-plus-08-2024'], { hasFreeTier: true }),
  entry('dashscope_china', 'DashScope (China)', 'https://dashscope.aliyuncs.com/compatible-mode/v1', 'DASHSCOPE_API_KEY', 'https://bailian.console.aliyun.com/', ['qwen-coder-plus', 'qwen-max'], { hasFreeTier: true }),
  entry('deepinfra', 'DeepInfra', 'https://api.deepinfra.com/v1/openai', 'DEEPINFRA_API_KEY', 'https://deepinfra.com/dash/api_keys', ['Qwen/Qwen2.5-Coder-32B-Instruct', 'meta-llama/Llama-3.3-70B-Instruct'], { supportsReasoningParam: true }),
  entry('deepseek', 'DeepSeek', 'https://api.deepseek.com/v1', 'DEEPSEEK_API_KEY', 'https://platform.deepseek.com/api_keys', ['deepseek-chat', 'deepseek-reasoner'], { supportsReasoningParam: true }),
  entry('experiential', 'Experiential Labs', 'https://api.experientiallabs.ai/v1', 'EXPLABS_API_KEY', 'https://platform.experientiallabs.ai/settings/api-keys', ['experiential-coder']),
  entry('featherless', 'Featherless AI', 'https://api.featherless.ai/v1', 'FEATHERLESS_API_KEY', 'https://featherless.ai/account/api-keys', ['Qwen/Qwen2.5-Coder-32B-Instruct']),
  entry('fireworks', 'Fireworks AI', 'https://api.fireworks.ai/inference/v1', 'FIREWORKS_API_KEY', 'https://fireworks.ai/account/api-keys', ['accounts/fireworks/models/deepseek-v3', 'accounts/fireworks/models/llama-v3p3-70b-instruct']),
  entry('gemini', 'Google Gemini (AI Studio)', 'https://generativelanguage.googleapis.com/v1beta', 'GEMINI_API_KEY', 'https://aistudio.google.com/apikey', ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash'], { protocol: 'gemini-native', hasFreeTier: true, supportsReasoningParam: true }),
  entry('github_copilot', 'GitHub Copilot', 'https://api.githubcopilot.com', 'GITHUB_COPILOT_TOKEN', 'https://github.com/features/copilot', ['gpt-4.1', 'claude-sonnet-4'], { requiresKey: true }),
  entry('github_models', 'GitHub Models', 'https://models.inference.ai.azure.com', 'GITHUB_TOKEN', 'https://github.com/marketplace/models', ['gpt-4.1', 'gpt-4o', 'DeepSeek-R1'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('glhf', 'GLHF', 'https://glhf.chat/api/openai/v1', 'GLHF_API_KEY', 'https://glhf.chat/', ['hf:Qwen/Qwen2.5-Coder-32B-Instruct'], { hasFreeTier: true }),
  entry('groq', 'Groq', 'https://api.groq.com/openai/v1', 'GROQ_API_KEY', 'https://console.groq.com/keys', ['llama-3.3-70b-versatile', 'deepseek-r1-distill-llama-70b'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('huggingface', 'Hugging Face Inference', 'https://router.huggingface.co/v1', 'HUGGINGFACE_API_KEY', 'https://huggingface.co/settings/tokens', ['Qwen/Qwen2.5-Coder-32B-Instruct', 'meta-llama/Llama-3.3-70B-Instruct'], { hasFreeTier: true }),
  entry('hyperbolic', 'Hyperbolic', 'https://api.hyperbolic.xyz/v1', 'HYPERBOLIC_API_KEY', 'https://app.hyperbolic.xyz/', ['meta-llama/Llama-3.3-70B-Instruct', 'deepseek-ai/DeepSeek-R1'], { hasFreeTier: true }),
  entry('inference_net', 'Inference.net', 'https://api.inference.net/v1', 'INFERENCE_NET_API_KEY', 'https://inference.net/', ['meta-llama/llama-3.3-70b-instruct/fp-16']),
  entry('jan', 'Jan (Local)', 'http://127.0.0.1:1337/v1', 'JAN_API_KEY', 'https://jan.ai/', ['local-model'], { isLocal: true, requiresKey: false }),
  entry('kilo', 'Kilo.ai', 'https://api.kilo.ai/api/gateway', 'KILO_API_KEY', 'https://app.kilo.ai', ['anthropic/claude-sonnet-4', 'deepseek/deepseek-chat:free'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('kimi', 'Kimi (Moonshot AI)', 'https://api.moonshot.ai/v1', 'KIMI_API_KEY', 'https://platform.moonshot.cn/console/api-keys', ['kimi-k2-0711-preview', 'moonshot-v1-32k'], { supportsReasoningParam: true }),
  entry('kimi_code', 'Kimi Code', 'https://api.kimi.com/coding/v1', 'KIMI_CODE_API_KEY', 'https://www.kimi.com/code/console', ['kimi-for-coding'], { supportsReasoningParam: true }),
  entry('lambda', 'Lambda Inference', 'https://api.lambda.ai/v1', 'LAMBDA_API_KEY', 'https://cloud.lambda.ai/', ['llama-3.3-70b-instruct-fp8']),
  entry('lightning', 'Lightning AI', 'https://lightning.ai/api/v1', 'LIGHTNING_API_KEY', 'https://lightning.ai/lightning-ai/model-apis/models', ['lightning-ai/DeepSeek-R1', 'openai/gpt-4o-mini'], { hasFreeTier: true }),
  entry('llamacpp', 'LLaMA.cpp Server', 'http://127.0.0.1:8080/v1', 'LLAMACPP_API_KEY', 'https://github.com/ggml-org/llama.cpp', ['local-model'], { isLocal: true, requiresKey: false }),
  entry('llm7', 'LLM7.io (Free Tier)', 'https://api.llm7.io/v1', 'LLM7_API_KEY', 'https://dash.llm7.io/', ['gemma4:31b', 'gpt-oss:20b', 'mistral-Nemo-Instruct-2407'], { hasFreeTier: true, requiresKey: false }),
  entry('lmstudio', 'LM Studio', 'http://127.0.0.1:1234/v1', 'LMSTUDIO_API_KEY', 'https://lmstudio.ai/', ['local-model'], { isLocal: true, requiresKey: false }),
  entry('localai', 'LocalAI', 'http://127.0.0.1:8080/v1', 'LOCALAI_API_KEY', 'https://localai.io/', ['local-model'], { isLocal: true, requiresKey: false }),
  entry('minimax', 'MiniMax', 'https://api.minimax.io/v1', 'MINIMAX_API_KEY', 'https://platform.minimax.io/', ['MiniMax-M1', 'MiniMax-Text-01'], { supportsReasoningParam: true }),
  entry('mistral', 'Mistral AI', 'https://api.mistral.ai/v1', 'MISTRAL_API_KEY', 'https://console.mistral.ai/', ['mistral-large-latest', 'codestral-latest'], { hasFreeTier: true }),
  entry('mistral_codestral', 'Mistral Codestral', 'https://codestral.mistral.ai/v1', 'CODESTRAL_API_KEY', 'https://console.mistral.ai/', ['codestral-latest'], { hasFreeTier: true }),
  entry('modal', 'Modal (vLLM Endpoint)', 'https://YOUR-WORKSPACE.modal.run/v1', 'MODAL_API_KEY', 'https://modal.com/docs/', ['custom-model']),
  entry('modelscope', 'ModelScope', 'https://api-inference.modelscope.cn/v1', 'MODELSCOPE_API_KEY', 'https://modelscope.cn/', ['Qwen/Qwen2.5-Coder-32B-Instruct'], { hasFreeTier: true }),
  entry('nararoute', 'NaraRoute', 'https://router.bynara.id/v1', 'NARAROUTE_API_KEY', 'https://router.bynara.id/keys', ['deepseek/deepseek-chat:free', 'openai/gpt-4o-mini'], { hasFreeTier: true }),
  entry('nebius', 'Nebius Token Factory', 'https://api.tokenfactory.nebius.com/v1', 'NEBIUS_API_KEY', 'https://tokenfactory.nebius.com/project/api-keys', ['Qwen/Qwen2.5-Coder-32B-Instruct', 'deepseek-ai/DeepSeek-R1'], { supportsReasoningParam: true }),
  entry('novita', 'Novita AI', 'https://api.novita.ai/openai/v1', 'NOVITA_API_KEY', 'https://novita.ai/settings/key-management', ['deepseek/deepseek_v3', 'qwen/qwen-2.5-coder-32b-instruct'], { supportsReasoningParam: true }),
  entry('nvidia_nim', 'NVIDIA NIM', 'https://integrate.api.nvidia.com/v1', 'NVIDIA_NIM_API_KEY', 'https://build.nvidia.com/settings/api-keys', ['nvidia/llama-3.3-nemotron-super-49b-v1', 'meta/llama-3.3-70b-instruct', 'deepseek-ai/deepseek-r1'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('ollama', 'Ollama (Local)', 'http://127.0.0.1:11434', 'OLLAMA_API_KEY', 'https://ollama.com/', ['qwen2.5-coder:14b', 'qwen2.5-coder:7b', 'llama3.3:70b'], { protocol: 'ollama-native', isLocal: true, requiresKey: false }),
  entry('ollama_cloud', 'Ollama Cloud', 'https://ollama.com/v1', 'OLLAMA_API_KEY', 'https://ollama.com/settings/keys', ['qwen3-coder:480b', 'deepseek-v3.1:671b'], { hasFreeTier: true }),
  entry('open_router', 'OpenRouter', 'https://openrouter.ai/api/v1', 'OPENROUTER_API_KEY', 'https://openrouter.ai/keys', ['anthropic/claude-sonnet-4', 'google/gemini-2.5-pro', 'openai/gpt-4.1', 'deepseek/deepseek-chat:free'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('openai', 'OpenAI', 'https://api.openai.com/v1', 'OPENAI_API_KEY', 'https://platform.openai.com/api-keys', ['gpt-4.1', 'gpt-4.1-mini', 'o4-mini'], { supportsReasoningParam: true }),
  entry('openai_codex', 'OpenAI / ChatGPT Codex', 'https://chatgpt.com/backend-api/codex', 'OPENAI_CODEX_TOKEN', 'https://openai.com/', ['gpt-4.1', 'o4-mini'], { supportsReasoningParam: true }),
  entry('openai_custom', 'Custom OpenAI-Compatible', 'http://127.0.0.1:11434/v1', 'CUSTOM_OPENAI_API_KEY', 'https://platform.openai.com/docs/api-reference', ['gpt-4o-mini'], { isCustom: true, requiresKey: false }),
  entry('opencode_go', 'OpenCode Go', 'https://opencode.ai/zen/go/v1', 'OPENCODE_API_KEY', 'https://opencode.ai/auth', ['glm-5', 'kimi-k2.5'], { supportsReasoningParam: true }),
  entry('opencode_zen', 'OpenCode Zen', 'https://opencode.ai/zen/v1', 'OPENCODE_API_KEY', 'https://opencode.ai/auth', ['claude-sonnet-4', 'gpt-5-mini'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('opper', 'Opper', 'https://api.opper.ai/v3/compat', 'OPPER_API_KEY', 'https://platform.opper.ai/', ['anthropic/claude-sonnet-4', 'openai/gpt-4.1']),
  entry('orcarouter', 'OrcaRouter', 'https://api.orcarouter.ai/v1', 'ORCAROUTER_API_KEY', 'https://www.orcarouter.ai/console', ['deepseek/deepseek-chat:free', 'openai/gpt-4o-mini'], { hasFreeTier: true }),
  entry('parasail', 'Parasail', 'https://api.parasail.io/v1', 'PARASAIL_API_KEY', 'https://www.parasail.io/', ['meta-llama/Llama-3.3-70B-Instruct']),
  entry('perplexity', 'Perplexity Sonar', 'https://api.perplexity.ai', 'PERPLEXITY_API_KEY', 'https://docs.perplexity.ai/', ['sonar-pro', 'sonar'], { modelsEndpoint: '' }),
  entry('pollinations-free', 'Pollinations.ai (Built-In Free)', 'https://text.pollinations.ai', 'POLLINATIONS_API_KEY', 'https://pollinations.ai/', ['openai-fast', 'openai', 'gpt-oss'], { hasFreeTier: true, requiresKey: false, modelsEndpoint: 'https://text.pollinations.ai/models' }),
  entry('poolside', 'Poolside AI', 'https://inference.poolside.ai/v1', 'POOLSIDE_API_KEY', 'https://platform.poolside.ai/', ['malibu-latest', 'point-latest']),
  entry('qwencloud', 'QwenCloud Token Plan', 'https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1', 'QWENCLOUD_API_KEY', 'https://home.qwencloud.com/api-keys', ['qwen3-coder-plus', 'qwen3-max'], { supportsReasoningParam: true }),
  entry('qwencloud_coding', 'QwenCloud Coding Plan', 'https://coding-intl.dashscope.aliyuncs.com/v1', 'QWENCLOUD_CODING_API_KEY', 'https://home.qwencloud.com/api-keys', ['qwen3-coder-plus'], { supportsReasoningParam: true }),
  entry('replicate', 'Replicate', 'https://api.replicate.com/v1', 'REPLICATE_API_TOKEN', 'https://replicate.com/', ['meta/llama-3.3-70b-instruct']),
  entry('requesty', 'Requesty', 'https://router.requesty.ai/v1', 'REQUESTY_API_KEY', 'https://www.requesty.ai/', ['anthropic/claude-sonnet-4', 'openai/gpt-4.1'], { hasFreeTier: true }),
  entry('sambanova', 'SambaNova Cloud', 'https://api.sambanova.ai/v1', 'SAMBANOVA_API_KEY', 'https://cloud.sambanova.ai/apis', ['Meta-Llama-3.3-70B-Instruct', 'DeepSeek-R1'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('scaleway', 'Scaleway Generative APIs', 'https://api.scaleway.ai/v1', 'SCW_SECRET_KEY', 'https://console.scaleway.com/iam/api-keys', ['llama-3.3-70b-instruct', 'qwen2.5-coder-32b-instruct'], { hasFreeTier: true }),
  entry('sglang', 'SGLang (Local)', 'http://127.0.0.1:30000/v1', 'SGLANG_API_KEY', 'https://docs.sglang.ai/', ['default'], { isLocal: true, requiresKey: false }),
  entry('siliconflow', 'SiliconFlow', 'https://api.siliconflow.com/v1', 'SILICONFLOW_API_KEY', 'https://cloud.siliconflow.com/account/ak', ['Qwen/Qwen2.5-Coder-32B-Instruct', 'deepseek-ai/DeepSeek-V3'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('stepfun', 'StepFun', 'https://api.stepfun.ai/v1', 'STEPFUN_API_KEY', 'https://platform.stepfun.ai/', ['step-2-16k']),
  entry('together', 'Together AI', 'https://api.together.xyz/v1', 'TOGETHER_API_KEY', 'https://api.together.ai/settings/api-keys', ['Qwen/Qwen2.5-Coder-32B-Instruct', 'meta-llama/Llama-3.3-70B-Instruct-Turbo']),
  entry('tokenrouter', 'TokenRouter', 'https://api.tokenrouter.com/v1', 'TOKENROUTER_API_KEY', 'https://www.tokenrouter.com/', ['deepseek/deepseek-chat:free', 'openai/gpt-4o-mini'], { hasFreeTier: true }),
  entry('upstage', 'Upstage Solar', 'https://api.upstage.ai/v1', 'UPSTAGE_API_KEY', 'https://console.upstage.ai/', ['solar-pro2']),
  entry('venice', 'Venice AI', 'https://api.venice.ai/api/v1', 'VENICE_API_KEY', 'https://venice.ai/', ['llama-3.3-70b', 'qwen-2.5-coder-32b']),
  entry('vercel', 'Vercel AI Gateway', 'https://ai-gateway.vercel.sh/v1', 'AI_GATEWAY_API_KEY', 'https://vercel.com/docs/ai-gateway', ['anthropic/claude-sonnet-4', 'openai/gpt-4.1']),
  entry('vertex', 'Google Vertex AI', 'https://aiplatform.googleapis.com', 'VERTEX_ACCESS_TOKEN', 'https://cloud.google.com/vertex-ai', ['gemini-2.5-pro', 'gemini-2.5-flash'], { protocol: 'gemini-native', supportsReasoningParam: true }),
  entry('vllm', 'vLLM (Local)', 'http://127.0.0.1:8000/v1', 'VLLM_API_KEY', 'https://docs.vllm.ai/', ['local-model'], { isLocal: true, requiresKey: false }),
  entry('wafer', 'Wafer', 'https://pass.wafer.ai/v1', 'WAFER_API_KEY', 'https://www.wafer.ai/pass', ['anthropic/claude-sonnet-4']),
  entry('wandb', 'W&B Inference', 'https://api.inference.wandb.ai/v1', 'WANDB_API_KEY', 'https://wandb.ai/settings', ['meta-llama/Llama-3.3-70B-Instruct']),
  entry('xai', 'xAI (Grok)', 'https://api.x.ai/v1', 'XAI_API_KEY', 'https://console.x.ai/team/default/api-keys', ['grok-3-beta', 'grok-3-mini-beta'], { supportsReasoningParam: true }),
  entry('xkiro', 'xKiro', 'https://api.xkiro.com/v1', 'XKIRO_API_KEY', 'https://xkiro.com/dashboard/api/keys', ['deepseek/deepseek-chat']),
  entry('zai', 'Z.ai Coding Plan', 'https://api.z.ai/api/coding/paas/v4', 'ZAI_API_KEY', 'https://z.ai/manage-apikey/apikey-list', ['glm-4.5', 'glm-4.5-air'], { supportsReasoningParam: true }),
  entry('zai_api', 'Z.ai API', 'https://api.z.ai/api/paas/v4', 'ZAI_API_KEY', 'https://z.ai/manage-apikey/apikey-list', ['glm-4.5', 'glm-4.5-flash'], { hasFreeTier: true, supportsReasoningParam: true }),
  entry('zenmux', 'ZenMux', 'https://zenmux.ai/api/v1', 'ZENMUX_API_KEY', 'https://zenmux.ai/platform/pay-as-you-go', ['deepseek/deepseek-chat:free', 'anthropic/claude-sonnet-4'], { hasFreeTier: true })
] as const;

const REGISTRY_MAP = new Map<string, ProviderRegistryEntry>();
for (const p of PROVIDER_REGISTRY) {
  REGISTRY_MAP.set(p.id, p);
}

/** Backward-compatible ID aliases for legacy CodePulse provider identifiers. */
const PROVIDER_ALIASES: Record<string, string> = {
  openrouter: 'open_router',
  'github-models': 'github_models',
  'openai-compatible': 'openai_custom',
  'anthropic-compatible': 'anthropic_custom',
  vertex_ai: 'vertex',
  qwen: 'alibaba_cloud',
  dashscope: 'alibaba_cloud',
  moonshot: 'kimi',
  google_ai_studio: 'gemini',
  openai_api: 'openai'
};

export function resolveCanonicalProviderId(providerId: string): string {
  return resolveProviderDescriptor(providerId)?.id ?? String(providerId ?? '').trim().toLowerCase();
}

export function getProviderEnvKeyName(providerId: string): string {
  return resolveProviderDescriptor(providerId)?.envKeyName ?? 'CODEPULSE_AI_API_KEY';
}

export function resolveProviderDescriptor(providerId: string): ProviderRegistryEntry | undefined {
  const key = String(providerId ?? '').trim().toLowerCase();
  if (!key) return undefined;
  const direct = REGISTRY_MAP.get(key);
  if (direct) return direct;
  const mapped = PROVIDER_ALIASES[key];
  return mapped ? REGISTRY_MAP.get(mapped) : undefined;
}

export function getRegisteredProvidersSorted(): ProviderRegistryEntry[] {
  return [...PROVIDER_REGISTRY].sort((a, b) => compareNaturalAlpha(a.name, b.name));
}

const NON_CHAT_MODEL_RE =
  /(?:^|[/._:-])(?:embed|embeddings?|rerank|reranker|tts|transcribe|transcription|whisper|audio|speech|voice|image|images|imagen|video|videos|veo|kling|seedance|seedream|lyria|nano-banana|ocr|parse|parser|guard|llamaguard|moderation|omni-moderation|dall-e|flux|sdxl|stable-diffusion|bge|e5-large|text-embedding|realtime|sora|midjourney)(?:$|[/._:-]|\d)/i;

/**
 * Filter out embeddings, rerankers, TTS/STT, image/video generators, OCR, and guard/moderation classifiers
 * so only usable text/code-audit LLMs appear in the default model picker.
 */
export function isChatCodeCapableModelId(modelId: string, outputModalities?: string[]): boolean {
  const id = String(modelId ?? '').trim();
  if (!id) return false;
  if (NON_CHAT_MODEL_RE.test(id)) return false;
  if (Array.isArray(outputModalities) && outputModalities.length > 0) {
    const lowerMods = outputModalities.map((m) => String(m).toLowerCase());
    if ((lowerMods.includes('image') || lowerMods.includes('video') || lowerMods.includes('audio')) && !lowerMods.includes('text')) {
      return false;
    }
  }
  return true;
}

export type FreeTierKind = 'zero_cost' | 'free_tier' | 'local' | 'paid';

const DEDICATED_FREE_TIER_PROVIDERS = new Set([
  'nvidia_nim',
  'groq',
  'cerebras',
  'gemini',
  'github_models',
  'ollama_cloud',
  'cloudflare',
  'mistral',
  'mistral_codestral',
  'zai_api',
  'pollinations-free',
  'llm7'
]);

export function classifyModelFreeTier(input: {
  id: string;
  displayName?: string;
  providerId: string;
  isLocal?: boolean;
  hasFreeTier?: boolean;
  pricingPrompt?: number | string | null;
  pricingCompletion?: number | string | null;
}): { isFree: boolean; freeTierKind: FreeTierKind } {
  const desc = resolveProviderDescriptor(input.providerId);
  const isLocal = Boolean(input.isLocal ?? desc?.isLocal);
  if (isLocal) return { isFree: true, freeTierKind: 'local' };

  const idLower = String(input.id ?? '').toLowerCase();
  const labelLower = String(input.displayName ?? '').toLowerCase();
  const parsePrice = (val: number | string | null | undefined): number | null => {
    if (val === null || val === undefined || val === '') return null;
    const n = typeof val === 'number' ? val : Number(val);
    return Number.isFinite(n) ? n : null;
  };
  const pIn = parsePrice(input.pricingPrompt);
  const pOut = parsePrice(input.pricingCompletion);

  if (pIn === 0 && pOut === 0) {
    return { isFree: true, freeTierKind: 'zero_cost' };
  }
  if (pIn !== null && pOut !== null && (pIn > 0 || pOut > 0)) {
    return { isFree: false, freeTierKind: 'paid' };
  }
  if (
    /:free\b|-free\b|\(free\)|^pollinations-free\//i.test(idLower) ||
    /:free\b|-free\b|\(free\)/i.test(labelLower) ||
    input.providerId === 'pollinations-free' ||
    input.providerId === 'llm7'
  ) {
    return { isFree: true, freeTierKind: 'zero_cost' };
  }
  if (DEDICATED_FREE_TIER_PROVIDERS.has(desc?.id || input.providerId)) {
    return { isFree: true, freeTierKind: 'free_tier' };
  }
  return { isFree: false, freeTierKind: 'paid' };
}
