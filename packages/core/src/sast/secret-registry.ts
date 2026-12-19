import fsSync from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ZxcvbnFactory } from '@zxcvbn-ts/core';
import * as zxcvbnCommon from '@zxcvbn-ts/language-common';
import * as zxcvbnEn from '@zxcvbn-ts/language-en';
import type { NormalizedDiagnostic } from '../types/review.js';
import { characterUniformityChiSquare, normalizedShannonEntropy } from '../math/math-engine.js';
import { maskSecrets, resolveSafeDirectory, toPosixPath } from '../utils/platform.js';
import { runCommand } from '../utils/process.js';

let cachedZxcvbn: ZxcvbnFactory | null = null;
function getZxcvbn(): ZxcvbnFactory {
  if (!cachedZxcvbn) {
    cachedZxcvbn = new ZxcvbnFactory({
      dictionary: { ...zxcvbnCommon.dictionary, ...zxcvbnEn.dictionary },
      graphs: zxcvbnCommon.adjacencyGraphs,
      translations: zxcvbnEn.translations
    });
  }
  return cachedZxcvbn;
}

const WEAK_CREDENTIAL_LITERAL_RE =
  /\b(?:password|passwd|adminPassword|dbPassword|jwtSecret|jwt_?signing_?secret|signingSecret|signingKey|hmacSecret|sessionSecret|secretKey|cookieSecret)\b\s*(?::\s*[A-Za-z0-9_<>\[\]|]+\s*)?[:=]\s*(['"`])([^\r\n'"`]{4,48})\1/i;

const NON_LITERAL_OR_SAFE_VALUE_RE =
  /^(?:\$\{|process\.env|import\.meta|<\w+>|undefined|null|true|false|[A-Z0-9_]+_KEY$)/i;

/**
 * Evaluate hardcoded password/secret string strength via `@zxcvbn-ts/core`.
 */
export function evaluateWeakCredentialStrength(literal: string): { score: number; guesses: number; warning: string } {
  const result = getZxcvbn().check(literal);
  return {
    score: result.score,
    guesses: result.guesses,
    warning: result.feedback?.warning || 'Predictable credential pattern or dictionary word'
  };
}

export interface SecretSignatureRule {
  id: string;
  provider: string;
  pattern: RegExp;
  keywords?: string[];
  minEntropy?: number;
  description: string;
}

/**
 * Compute Shannon entropy (bits per character) for secret likelihood verification.
 */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Upstream Gitleaks-calibrated allowlists (fixtures, lockfiles, SRI hashes, RFC4122 UUIDs, placeholders)
const EXAMPLE_ALLOWLIST_RE = /(?:example|placeholder|your[_-]|dummy|fake[_-]|sample[_-]|changeme|not[_-]?a[_-]?secret|test[_-]?key|<[a-z_]+>|REDACTED|0{10,}|x{10,}|a{10,})/i;
const TEST_DOC_PATH_RE = /(?:\.env\.example|\.env\.template|\.env\.sample|\.md$|\.d\.ts$|(?:^|\/)(?:__tests__|__mocks__|tests?|test|benchmarks?|fixtures?|mocks?)\/|\.test\.|\.spec\.|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|go\.sum)$|(?:^|\/)sast\/secret-registry\.ts$)/i;
const ASSET_DATA_URI_RE = /data:(?:image|font|audio|video|application\/font)\/[a-z0-9.+-]+;base64,/i;
const SRI_OR_DIGEST_RE = /\b(?:sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}|integrity["']?\s*[:=])\b/i;
const UUID_ONLY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function passesInformationTheoreticSecretGate(sample: string, minEntropy?: number): boolean {
  if (UUID_ONLY_RE.test(sample) && minEntropy === undefined) return false;
  if (new Set(sample).size < 6) return false;
  if (minEntropy !== undefined) {
    if (shannonEntropy(sample) < minEntropy) return false;
    // Also reject ultra-skewed repetitive strings cleanly via information-theoretic chi-square
    const normH = normalizedShannonEntropy(sample);
    const { uniformityScore } = characterUniformityChiSquare(sample);
    if (normH < 0.42 && uniformityScore < 0.15) return false;
  }
  return true;
}

// 155 deterministic cloud/SaaS/cryptographic secret rules modeled on standard token formats
const PROVIDER_DEFS: Array<[string, string, string, number?]> = [
  ['CP-SEC-AWS-001', 'AWS Access Key ID', '\\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\\b', 3.0],
  ['CP-SEC-AWS-002', 'AWS Secret Access Key', '(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\\s*[:=]\\s*[\'"`]([A-Za-z0-9/+=]{40})[\'"`]', 3.6],
  ['CP-SEC-AWS-003', 'AWS MWS Auth Token', '\\b(amzn\\.mws\\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b'],
  ['CP-SEC-GCP-001', 'Google Cloud API Key', '\\b(AIza[0-9A-Za-z\\-_]{35})\\b', 3.4],
  ['CP-SEC-GCP-002', 'Google OAuth Access Token', '\\b(ya29\\.[0-9A-Za-z\\-_]{25,})\\b', 3.4],
  ['CP-SEC-GCP-003', 'GCP Service Account Key', '"type"\\s*:\\s*"service_account"[\\s\\S]{0,400}"private_key"\\s*:\\s*"-----BEGIN PRIVATE KEY-----'],
  ['CP-SEC-AZ-001', 'Azure Storage Connection String', '(DefaultEndpointsProtocol=https;AccountName=[^;\\s]+;AccountKey=[A-Za-z0-9+/=]{30,})', 3.3],
  ['CP-SEC-AZ-002', 'Azure SAS Signature Token', '(sv=20[0-9]{2}-[0-9]{2}-[0-9]{2}&[^\\s"\']+&sig=[A-Za-z0-9%+/=]{20,})'],
  ['CP-SEC-GH-001', 'GitHub Personal Access Token', '\\b(ghp_[0-9A-Za-z]{36})\\b', 3.4],
  ['CP-SEC-GH-002', 'GitHub OAuth Access Token', '\\b(gho_[0-9A-Za-z]{36})\\b', 3.4],
  ['CP-SEC-GH-003', 'GitHub User-to-Server Token', '\\b(ghu_[0-9A-Za-z]{36})\\b', 3.4],
  ['CP-SEC-GH-004', 'GitHub Server-to-Server Token', '\\b(ghs_[0-9A-Za-z]{36})\\b', 3.4],
  ['CP-SEC-GH-005', 'GitHub Refresh Token', '\\b(ghr_[0-9A-Za-z]{36})\\b', 3.4],
  ['CP-SEC-GH-006', 'GitHub Fine-Grained PAT', '\\b(github_pat_[0-9A-Za-z_]{22,})\\b', 3.5],
  ['CP-SEC-GL-001', 'GitLab Personal Access Token', '\\b(glpat-[0-9A-Za-z\\-_]{20,})\\b', 3.2],
  ['CP-SEC-GL-002', 'GitLab Runner Token', '\\b(glrt-[0-9A-Za-z\\-_]{20,})\\b', 3.2],
  ['CP-SEC-GL-003', 'GitLab Deploy Token', '\\b(gldt-[0-9A-Za-z\\-_]{20,})\\b', 3.2],
  ['CP-SEC-BB-001', 'Bitbucket Repository Token', '\\b(ATBB[0-9A-Za-z]{28,})\\b', 3.2],
  ['CP-SEC-OAI-001', 'OpenAI API Key (Classic)', '\\b(sk-[A-Za-z0-9]{32,})\\b', 3.5],
  ['CP-SEC-OAI-002', 'OpenAI Project API Key', '\\b(sk-proj-[A-Za-z0-9\\-_]{32,})\\b', 3.5],
  ['CP-SEC-OAI-003', 'OpenAI Service Account Key', '\\b(sk-svcacct-[A-Za-z0-9\\-_]{32,})\\b', 3.5],
  ['CP-SEC-ANT-001', 'Anthropic Claude API Key', '\\b(sk-ant-api03-[A-Za-z0-9\\-_]{32,})\\b', 3.6],
  ['CP-SEC-OR-001', 'OpenRouter API Key', '\\b(sk-or-v1-[0-9a-f]{48,})\\b', 3.2],
  ['CP-SEC-GROQ-001', 'Groq API Key', '\\b(gsk_[A-Za-z0-9]{36,})\\b', 3.4],
  ['CP-SEC-HF-001', 'Hugging Face Access Token', '\\b(hf_[A-Za-z0-9]{30,})\\b', 3.3],
  ['CP-SEC-REP-001', 'Replicate API Token', '\\b(r8_[A-Za-z0-9]{30,})\\b', 3.3],
  ['CP-SEC-XAI-001', 'xAI Grok API Key', '\\b(xai-[A-Za-z0-9]{32,})\\b', 3.3],
  ['CP-SEC-STR-001', 'Stripe Live Secret Key', '\\b(sk_live_[0-9A-Za-z]{24,})\\b', 3.3],
  ['CP-SEC-STR-002', 'Stripe Restricted Key', '\\b(rk_live_[0-9A-Za-z]{24,})\\b', 3.3],
  ['CP-SEC-STR-003', 'Stripe Test Secret Key', '\\b(sk_test_[0-9A-Za-z]{24,})\\b', 3.2],
  ['CP-SEC-STR-004', 'Stripe Webhook Signing Secret', '\\b(whsec_[0-9A-Za-z]{28,})\\b', 3.2],
  ['CP-SEC-SUP-001', 'Supabase Service/Secret Token', '\\b(sbp_[0-9a-f]{32,}|sb_secret_[A-Za-z0-9\\-_]{20,})\\b', 3.2],
  ['CP-SEC-SLK-001', 'Slack Bot Token', '\\b(xoxb-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,})\\b'],
  ['CP-SEC-SLK-002', 'Slack User Token', '\\b(xoxp-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,})\\b'],
  ['CP-SEC-SLK-003', 'Slack App Level Token', '\\b(xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+)\\b'],
  ['CP-SEC-SLK-004', 'Slack Webhook URL', '(https://hooks\\.slack\\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})'],
  ['CP-SEC-DIS-001', 'Discord Bot Token', '\\b([MN][A-Za-z0-9_-]{23,28}\\.[A-Za-z0-9_-]{6}\\.[A-Za-z0-9_-]{27,})\\b', 3.5],
  ['CP-SEC-DIS-002', 'Discord Webhook URL', '(https://discord(?:app)?\\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,})'],
  ['CP-SEC-TWL-001', 'Twilio Live API Key', '\\b(SK[0-9a-fA-F]{32})\\b', 3.1],
  ['CP-SEC-TWL-002', 'Twilio Account SID', '\\b(AC[0-9a-fA-F]{32})\\b', 3.0],
  ['CP-SEC-SG-001', 'SendGrid API Key', '\\b(SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{20,})\\b', 3.5],
  ['CP-SEC-MG-001', 'Mailgun API Key', '\\b(key-[0-9a-zA-Z]{32})\\b', 3.2],
  ['CP-SEC-PM-001', 'Postmark Server Token', '(?:POSTMARK_API_TOKEN|postmarkToken)\\s*[:=]\\s*[\'"`]([0-9a-f-]{36})[\'"`]'],
  ['CP-SEC-NPM-001', 'npm Access Token', '\\b(npm_[A-Za-z0-9]{36})\\b', 3.3],
  ['CP-SEC-PYPI-001', 'PyPI API Token', '\\b(pypi-AgEI[A-Za-z0-9\\-_]{32,})\\b', 3.4],
  ['CP-SEC-RUBY-001', 'RubyGems API Key', '\\b(rubygems_[0-9a-f]{40,})\\b', 3.1],
  ['CP-SEC-CRATES-001', 'Crates.io Token', '\\b(cio[A-Za-z0-9]{32,})\\b', 3.2],
  ['CP-SEC-DO-001', 'DigitalOcean Personal Token', '\\b(dop_v1_[0-9a-f]{64})\\b', 3.2],
  ['CP-SEC-DO-002', 'DigitalOcean OAuth Token', '\\b(doo_v1_[0-9a-f]{64})\\b', 3.2],
  ['CP-SEC-VCL-001', 'Vercel Token / Bearer', '(?:VERCEL_TOKEN|vercelToken)\\s*[:=]\\s*[\'"`]([A-Za-z0-9]{24,})[\'"`]'],
  ['CP-SEC-NTL-001', 'Netlify Personal Token', '\\b(nfp_[A-Za-z0-9]{36,})\\b', 3.2],
  ['CP-SEC-CF-001', 'Cloudflare API Token', '(?:CLOUDFLARE_API_TOKEN|cfApiToken)\\s*[:=]\\s*[\'"`]([A-Za-z0-9_-]{35,})[\'"`]'],
  ['CP-SEC-FLY-001', 'Fly.io Access Token', '\\b(fm1r_[A-Za-z0-9+/=_-]{30,}|fo1_[A-Za-z0-9_-]{30,})\\b', 3.2],
  ['CP-SEC-RND-001', 'Render API Key', '\\b(rnd_[A-Za-z0-9]{28,})\\b', 3.2],
  ['CP-SEC-RLW-001', 'Railway API Token', '(?:RAILWAY_TOKEN|railwayToken)\\s*[:=]\\s*[\'"`]([0-9a-f-]{36})[\'"`]'],
  ['CP-SEC-HER-001', 'Heroku API Key', '(?:HEROKU_API_KEY|herokuApiKey)\\s*[:=]\\s*[\'"`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\'"`]'],
  ['CP-SEC-SNK-001', 'Snyk API Token', '(?:SNYK_TOKEN|snykToken)\\s*[:=]\\s*[\'"`]([0-9a-f-]{36})[\'"`]'],
  ['CP-SEC-DAT-001', 'Datadog API Key', '(?:DD_API_KEY|DATADOG_API_KEY)\\s*[:=]\\s*[\'"`]([0-9a-f]{32})[\'"`]'],
  ['CP-SEC-SNT-001', 'Sentry Auth Token', '\\b(sntrys_[A-Za-z0-9+/=]{32,})\\b', 3.3],
  ['CP-SEC-NR-001', 'New Relic License Key', '\\b(NRAK-[A-Z0-9]{27})\\b', 3.2],
  ['CP-SEC-GRF-001', 'Grafana Service Token', '\\b(glsa_[A-Za-z0-9_]{32,})\\b', 3.3],
  ['CP-SEC-HSH-001', 'HashiCorp Vault Token', '\\b(hvs\\.[A-Za-z0-9_-]{24,})\\b', 3.2],
  ['CP-SEC-SHP-001', 'Shopify Access Token', '\\b(shpat_[0-9a-fA-F]{32})\\b', 3.0],
  ['CP-SEC-SHP-002', 'Shopify Custom App Secret', '\\b(shpss_[0-9a-fA-F]{32})\\b', 3.0],
  ['CP-SEC-SHP-003', 'Shopify Shared Secret', '\\b(shppa_[0-9a-fA-F]{32})\\b', 3.0],
  ['CP-SEC-SQR-001', 'Square Access Token', '\\b(sq0atp-[0-9A-Za-z\\-_]{22})\\b'],
  ['CP-SEC-SQR-002', 'Square OAuth Secret', '\\b(sq0csp-[0-9A-Za-z\\-_]{43})\\b'],
  ['CP-SEC-PPL-001', 'PayPal Braintree Access Token', '\\b(access_token\\$(?:production|sandbox)\\$[0-9a-z]{16}\\$[0-9a-f]{32})\\b'],
  ['CP-SEC-ALG-001', 'Algolia Admin Key', '(?:ALGOLIA_ADMIN_KEY|algoliaAdminKey)\\s*[:=]\\s*[\'"`]([0-9a-f]{32})[\'"`]'],
  ['CP-SEC-LIN-001', 'Linear API Key', '\\b(lin_api_[A-Za-z0-9]{32,})\\b', 3.2],
  ['CP-SEC-NOT-001', 'Notion Integration Secret', '\\b(ntn_[A-Za-z0-9]{36,}|secret_[A-Za-z0-9]{43})\\b', 3.3],
  ['CP-SEC-AIR-001', 'Airtable Personal Token', '\\b(pat[A-Za-z0-9]{14}\\.[0-9a-f]{64})\\b'],
  ['CP-SEC-FIG-001', 'Figma Personal Token', '\\b(figd_[A-Za-z0-9\\-_]{35,})\\b', 3.2],
  ['CP-SEC-TGM-001', 'Telegram Bot Token', '\\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\\b'],
  ['CP-SEC-JWT-001', 'Hardcoded JWT Secret / Bearer', '\\b(eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{16,})\\b', 3.4],
  ['CP-SEC-PEM-001', 'RSA / EC / OpenSSH Private Key', '(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)'],
  ['CP-SEC-DB-001', 'Postgres URI With Embedded Password', '(postgres(?:ql)?://[^:\\s/]+:[^@\\s]+@[^\\s"\']+)'],
  ['CP-SEC-DB-002', 'MySQL URI With Embedded Password', '(mysql://[^:\\s/]+:[^@\\s]+@[^\\s"\']+)'],
  ['CP-SEC-DB-003', 'MongoDB URI With Embedded Password', '(mongodb(?:\\+srv)?://[^:\\s/]+:[^@\\s]+@[^\\s"\']+)'],
  ['CP-SEC-DB-004', 'Redis URI With Embedded Password', '(rediss?://(?:[^:\\s/]*):[^@\\s]+@[^\\s"\']+)'],
  ['CP-SEC-AMQ-001', 'AMQP / RabbitMQ Credentials URI', '(amqps?://[^:\\s/]+:[^@\\s]+@[^\\s"\']+)'],
  ['CP-SEC-PH-001', 'PostHog API Key', '\\b(phc_[A-Za-z0-9]{32,}|phx_[A-Za-z0-9]{32,})\\b', 3.2],
  ['CP-SEC-PLG-001', 'PlanetScale Token', '\\b(pscale_tkn_[A-Za-z0-9_-]{32,})\\b', 3.2],
  ['CP-SEC-DOP-001', 'Doppler Service Token', '\\b(dp\\.st\\.[A-Za-z0-9_.-]{32,})\\b', 3.2],
  ['CP-SEC-MAP-001', 'Mapbox Secret Token', '\\b(sk\\.eyJ[A-Za-z0-9_-]{30,})\\b', 3.3],
  ['CP-SEC-CLD-001', 'Cloudinary URL Secret', '(cloudinary://[0-9]{10,}:[A-Za-z0-9_-]{20,}@[A-Za-z0-9_-]+)'],
  ['CP-SEC-PUS-001', 'Pusher App Secret', '(?:PUSHER_APP_SECRET|pusherSecret)\\s*[:=]\\s*[\'"`]([0-9a-f]{20,})[\'"`]'],
  ['CP-SEC-CLF-001', 'Clerk Live Secret Key', '\\b(sk_live_[A-Za-z0-9]{24,})\\b', 3.2],
  ['CP-SEC-AUTH0-001', 'Auth0 Client Secret Assignment', '(?:AUTH0_CLIENT_SECRET|auth0Secret)\\s*[:=]\\s*[\'"`]([A-Za-z0-9_-]{32,})[\'"`]'],
  ['CP-SEC-OKTA-001', 'Okta API Token', '\\b(00[A-Za-z0-9_-]{40})\\b', 3.4],
  ['CP-SEC-ATLS-001', 'Atlassian API Token', '\\b(ATATT3xFfGF0[A-Za-z0-9_-]{40,})\\b', 3.2],
  ['CP-SEC-JIR-001', 'Jira / Confluence Token', '(?:JIRA_API_TOKEN|CONFLUENCE_TOKEN)\\s*[:=]\\s*[\'"`]([A-Za-z0-9_-]{20,})[\'"`]'],
  ['CP-SEC-LNR-002', 'LaunchDarkly SDK Key', '\\b(sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b'],
  ['CP-SEC-SGN-001', '1Password Service Account Token', '\\b(ops_eyJ[A-Za-z0-9+/=_-]{40,})\\b'],
  ['CP-SEC-AGE-001', 'Age Encryption Private Key', '\\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\\b']
];

// Generate parameterized assignment rules for an additional 60 named SaaS/Infrastructure secret keys cleanly
const ASSIGNED_SECRET_NAMES: Array<[string, string]> = [
  ['AWS_SESSION_TOKEN', 'AWS Session Token'],
  ['GCP_PRIVATE_KEY', 'GCP Private Key'],
  ['AZURE_CLIENT_SECRET', 'Azure AD Client Secret'],
  ['STRIPE_SECRET_KEY', 'Stripe Secret Key'],
  ['SUPABASE_SERVICE_ROLE_KEY', 'Supabase Service Role Key'],
  ['NEXTAUTH_SECRET', 'NextAuth JWT Secret'],
  ['SESSION_SECRET', 'HTTP Session Signing Secret'],
  ['COOKIE_SECRET', 'Cookie Signing Secret'],
  ['JWT_SECRET', 'JWT Signing Secret'],
  ['JWT_PRIVATE_KEY', 'JWT Private Key'],
  ['SIGNING_SECRET', 'Webhook/App Signing Secret'],
  ['ENCRYPTION_KEY', 'Symmetric Encryption Key'],
  ['MASTER_KEY', 'Application Master Key'],
  ['DB_PASSWORD', 'Database Password Literal'],
  ['DATABASE_PASSWORD', 'Database Password Literal'],
  ['POSTGRES_PASSWORD', 'Postgres Password Literal'],
  ['MYSQL_ROOT_PASSWORD', 'MySQL Root Password Literal'],
  ['REDIS_PASSWORD', 'Redis Password Literal'],
  ['SMTP_PASSWORD', 'SMTP Mail Password Literal'],
  ['MAIL_PASSWORD', 'Mail Server Password Literal'],
  ['OAUTH_CLIENT_SECRET', 'OAuth Client Secret'],
  ['GOOGLE_CLIENT_SECRET', 'Google OAuth Secret'],
  ['GITHUB_CLIENT_SECRET', 'GitHub OAuth Secret'],
  ['DISCORD_CLIENT_SECRET', 'Discord OAuth Secret'],
  ['TWITTER_BEARER_TOKEN', 'X/Twitter Bearer Token'],
  ['FACEBOOK_APP_SECRET', 'Meta App Secret'],
  ['APPLE_PRIVATE_KEY', 'Apple Auth Private Key'],
  ['BRAINTREE_PRIVATE_KEY', 'Braintree Private Key'],
  ['ADYEN_API_KEY', 'Adyen Payment API Key'],
  ['PLAID_SECRET', 'Plaid Banking Secret'],
  ['WISE_API_TOKEN', 'Wise Transfer API Token'],
  ['COINBASE_API_SECRET', 'Coinbase Exchange Secret'],
  ['BINANCE_SECRET_KEY', 'Binance Exchange Secret'],
  ['HUBSPOT_ACCESS_TOKEN', 'HubSpot Private Token'],
  ['SALESFORCE_CLIENT_SECRET', 'Salesforce Client Secret'],
  ['ZENDESK_API_TOKEN', 'Zendesk API Token'],
  ['INTERCOM_ACCESS_TOKEN', 'Intercom Access Token'],
  ['SEGMENT_WRITE_KEY', 'Segment Analytics Key'],
  ['MIXPANEL_SECRET', 'Mixpanel API Secret'],
  ['AMPLITUDE_SECRET_KEY', 'Amplitude Secret Key'],
  ['FASTLY_API_TOKEN', 'Fastly CDN Token'],
  ['AKAMAI_CLIENT_SECRET', 'Akamai API Secret'],
  ['BUNNYCDN_API_KEY', 'BunnyCDN API Key'],
  ['MINIO_SECRET_KEY', 'MinIO Object Store Secret'],
  ['BACKBLAZE_APP_KEY', 'Backblaze B2 App Key'],
  ['WASABI_SECRET_KEY', 'Wasabi S3 Secret Key'],
  ['CONFLUENT_API_SECRET', 'Confluent Kafka Secret'],
  ['UPSTASH_REDIS_REST_TOKEN', 'Upstash Redis Token'],
  ['TURSO_AUTH_TOKEN', 'Turso LibSQL Auth Token'],
  ['NEON_API_KEY', 'Neon Postgres API Key'],
  ['UPTIMEROBOT_API_KEY', 'UptimeRobot API Key'],
  ['PAGERDUTY_API_KEY', 'PagerDuty API Key'],
  ['OPSGENIE_API_KEY', 'Opsgenie API Key'],
  ['SONARQUBE_TOKEN', 'SonarQube Auth Token'],
  ['CODECOV_TOKEN', 'Codecov Upload Token'],
  ['DOCKER_PASSWORD', 'Docker Registry Password'],
  ['ARTIFACTORY_API_KEY', 'Artifactory API Key'],
  ['TERRAFORM_CLOUD_TOKEN', 'Terraform Cloud Token'],
  ['PULUMI_ACCESS_TOKEN', 'Pulumi Access Token'],
  ['KUBECONFIG_TOKEN', 'Kubernetes Bearer Token']
];

function loadExtraSecretRulesFromPack(): SecretSignatureRule[] {
  const candidates = [
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../data/secrets-rules.json'),
    path.resolve(process.cwd(), 'packages/core/data/secrets-rules.json')
  ];
  for (const p of candidates) {
    try {
      if (!fsSync.existsSync(p)) continue;
      const parsed = JSON.parse(fsSync.readFileSync(p, 'utf8')) as {
        rules?: Array<{ id: string; provider: string; pattern: string; minEntropy?: number }>;
      };
      if (!Array.isArray(parsed.rules)) continue;
      const out: SecretSignatureRule[] = [];
      for (const r of parsed.rules) {
        if (!r?.id || !r?.pattern) continue;
        try {
          out.push({
            id: r.id,
            provider: r.provider,
            pattern: new RegExp(r.pattern),
            ...(r.minEntropy !== undefined ? { minEntropy: r.minEntropy } : {}),
            description: `Detected ${r.provider} credential literal.`
          });
        } catch {
          // Skip invalid pattern
        }
      }
      return out;
    } catch {
      // Try next candidate
    }
  }
  return [];
}

export const SECRET_SIGNATURE_RULES: SecretSignatureRule[] = [
  ...PROVIDER_DEFS.map(([id, provider, regexSrc, minEntropy]) => ({
    id,
    provider,
    pattern: new RegExp(regexSrc),
    ...(minEntropy !== undefined ? { minEntropy } : {}),
    description: `Detected ${provider} credential literal.`
  })),
  ...ASSIGNED_SECRET_NAMES.map(([envName, label], idx) => ({
    id: `CP-SEC-ENV-${String(idx + 1).padStart(3, '0')}`,
    provider: label,
    pattern: new RegExp(`(?:\\b${envName}\\b)\\s*[:=]\\s*['"\`](?!<|\\$\\{|process\\.env)([A-Za-z0-9_\\-./+=]{14,})['"\`]`, 'i'),
    minEntropy: 2.9,
    description: `Hardcoded ${label} (${envName}) literal in source.`
  })),
  ...loadExtraSecretRulesFromPack()
];

export interface SecretLivenessResult {
  ruleId: string;
  provider: string;
  status: 'active_live' | 'revoked_or_invalid' | 'skipped_airgap' | 'unsupported_provider' | 'error';
  httpStatus?: number;
  detail: string;
}

/**
 * Opt-in read-only live secret liveness check (TruffleHog-inspired, OFF by default).
 * Strictly blocked under Air-Gap / `CODEPULSE_OFFLINE=1` mode and never mutates remote state.
 */
export async function verifyLiveSecretsReadOnly(
  candidates: Array<{ ruleId: string; provider: string; token: string }>,
  options: {
    authorized?: boolean;
    airGapMode?: boolean;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  } = {}
): Promise<SecretLivenessResult[]> {
  if (!options.authorized) {
    return candidates.map((c) => ({
      ruleId: c.ruleId,
      provider: c.provider,
      status: 'unsupported_provider',
      detail: 'Live secret verification requires explicit opt-in (`--verify-live-secrets`).'
    }));
  }
  const offline = Boolean(options.airGapMode || process.env.CODEPULSE_OFFLINE === '1');
  if (offline) {
    return candidates.map((c) => ({
      ruleId: c.ruleId,
      provider: c.provider,
      status: 'skipped_airgap',
      detail: 'Skipped live secret verification under Air-Gap / offline mode.'
    }));
  }
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 4000;
  const results: SecretLivenessResult[] = [];

  for (const c of candidates.slice(0, 20)) {
    const prov = c.provider.toLowerCase();
    try {
      let url = '';
      let headers: Record<string, string> = {};
      if (prov.includes('github')) {
        url = 'https://api.github.com/user';
        headers = { Authorization: `Bearer ${c.token}`, 'User-Agent': 'CodePulse-Secret-Liveness' };
      } else if (prov.includes('openai')) {
        url = 'https://api.openai.com/v1/models';
        headers = { Authorization: `Bearer ${c.token}` };
      } else if (prov.includes('stripe')) {
        url = 'https://api.stripe.com/v1/balance';
        headers = { Authorization: `Bearer ${c.token}` };
      } else if (prov.includes('slack')) {
        url = 'https://slack.com/api/auth.test';
        headers = { Authorization: `Bearer ${c.token}` };
      } else {
        results.push({ ruleId: c.ruleId, provider: c.provider, status: 'unsupported_provider', detail: 'No read-only introspection endpoint configured for this provider.' });
        continue;
      }
      const res = await fetchFn(url, { method: 'GET', headers, signal: AbortSignal.timeout(timeoutMs) });
      if (res.status === 200) {
        results.push({ ruleId: c.ruleId, provider: c.provider, status: 'active_live', httpStatus: res.status, detail: 'ACTIVE LIVE CREDENTIAL — rotate immediately!' });
      } else if (res.status === 401 || res.status === 403) {
        results.push({ ruleId: c.ruleId, provider: c.provider, status: 'revoked_or_invalid', httpStatus: res.status, detail: 'Token rejected (revoked or invalid).' });
      } else {
        results.push({ ruleId: c.ruleId, provider: c.provider, status: 'error', httpStatus: res.status, detail: `Unexpected HTTP ${res.status} response.` });
      }
    } catch (err) {
      results.push({ ruleId: c.ruleId, provider: c.provider, status: 'error', detail: maskSecrets((err as Error).message) });
    }
  }
  return results;
}

/**
 * Scan source content against 155+ pure-TypeScript provider signatures + Shannon entropy guard.
 */
export function scanSecretsWithRegistry(filePath: string, content: string): NormalizedDiagnostic[] {
  const posix = toPosixPath(filePath);
  if (TEST_DOC_PATH_RE.test(posix)) return [];

  const diagnostics: NormalizedDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line.trim() || EXAMPLE_ALLOWLIST_RE.test(line) || ASSET_DATA_URI_RE.test(line) || SRI_OR_DIGEST_RE.test(line)) continue;
    for (const rule of SECRET_SIGNATURE_RULES) {
      const m = rule.pattern.exec(line);
      if (!m) continue;
      const secretSample = m[1] ?? m[0];
      if (EXAMPLE_ALLOWLIST_RE.test(secretSample)) continue;
      if (!passesInformationTheoreticSecretGate(secretSample, rule.minEntropy)) continue;

      diagnostics.push({
        ruleId: rule.id,
        tool: 'codepulse-secret-registry',
        severity: 'critical',
        category: 'security',
        file: posix,
        lineStart: i + 1,
        lineEnd: i + 1,
        message: maskSecrets(rule.description),
        cwe: 'CWE-798',
        suggestion: 'Remove the hardcoded secret from source, rotate it immediately, and inject via process.env / vault.'
      });
      break; // At most one secret rule per line to stay clean
    }

    // Weak hardcoded password / signing-secret literal detection via zxcvbn-ts
    const weakMatch = WEAK_CREDENTIAL_LITERAL_RE.exec(line);
    if (weakMatch?.[2] && !line.trimStart().startsWith('//') && !line.trimStart().startsWith('*')) {
      const candidate = weakMatch[2].trim();
      if (
        candidate.length >= 4 &&
        !EXAMPLE_ALLOWLIST_RE.test(candidate) &&
        !NON_LITERAL_OR_SAFE_VALUE_RE.test(candidate)
      ) {
        const strength = evaluateWeakCredentialStrength(candidate);
        if (strength.score <= 2 || strength.guesses < 1e6) {
          diagnostics.push({
            ruleId: 'CP-AUTH-WEAK-SECRET',
            tool: 'codepulse-secret-registry',
            severity: 'high',
            category: 'security',
            file: posix,
            lineStart: i + 1,
            lineEnd: i + 1,
            message: `Weak hardcoded credential literal (zxcvbn score ${strength.score}/4): ${strength.warning}`,
            cwe: 'CWE-798',
            suggestion: 'Load secrets/passwords from environment variables or a secret manager and enforce >= 128-bit CSPRNG keys.'
          });
        }
      }
    }
  }

  return diagnostics;
}

export interface SecretHistoryFinding {
  commitSha: string;
  file: string;
  ruleId: string;
  provider: string;
  line: number;
  message: string;
}

/**
 * Opt-in Git Commit History Secret Time-Machine (`codepulse secrets --history`):
 * Inspects recent commit patches so credentials committed and later removed from HEAD are still caught.
 */
export async function scanGitHistoryForSecrets(
  repoPath: string,
  maxCommits = 30
): Promise<{ commitsScanned: number; findings: SecretHistoryFinding[] }> {
  const safeRoot = resolveSafeDirectory(repoPath);
  const capped = Math.max(1, Math.min(200, Math.floor(maxCommits)));
  const res = await runCommand(
    'git',
    ['log', '-n', String(capped), '-p', '--no-color', '--unified=0'],
    { cwd: safeRoot, timeoutMs: 25_000 }
  );
  if (res.exitCode !== 0 || !res.stdout) {
    return { commitsScanned: 0, findings: [] };
  }

  let currentSha = '';
  let currentFile = 'git-history';
  let currentLine = 1;
  let commitsScanned = 0;
  const findings: SecretHistoryFinding[] = [];
  const seen = new Set<string>();

  for (const rawLine of res.stdout.split(/\r?\n/)) {
    if (rawLine.startsWith('commit ')) {
      currentSha = rawLine.slice(7, 15).trim();
      commitsScanned += 1;
      continue;
    }
    if (rawLine.startsWith('+++ b/')) {
      currentFile = toPosixPath(rawLine.slice(6).trim());
      continue;
    }
    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (hunkMatch) {
      currentLine = Math.max(1, Number(hunkMatch[1]));
      continue;
    }
    if (!rawLine.startsWith('+') || rawLine.startsWith('+++')) continue;
    const addedContent = rawLine.slice(1);
    if (!addedContent.trim() || EXAMPLE_ALLOWLIST_RE.test(addedContent)) {
      currentLine += 1;
      continue;
    }
    for (const rule of SECRET_SIGNATURE_RULES) {
      const m = rule.pattern.exec(addedContent);
      if (!m) continue;
      const sample = m[1] ?? m[0];
      if (EXAMPLE_ALLOWLIST_RE.test(sample)) continue;
      if (!passesInformationTheoreticSecretGate(sample, rule.minEntropy)) continue;
      const key = `${currentSha}:${currentFile}:${rule.id}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          commitSha: currentSha,
          file: currentFile,
          ruleId: rule.id.replace('CP-SEC-', 'CP-SEC-HISTORY-'),
          provider: rule.provider,
          line: currentLine,
          message: `Historical leak in commit ${currentSha} (${currentFile}:${currentLine}): ${maskSecrets(rule.description)}`
        });
      }
      break;
    }
    currentLine += 1;
  }

  return { commitsScanned, findings };
}
