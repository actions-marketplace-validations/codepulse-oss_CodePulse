import fs from 'node:fs/promises';
import YAML from 'yaml';
import { resolveSafeDirectory, safeResolveInside } from '../utils/platform.js';

export interface AttributionConfig {
  enabled: boolean;
  showTokenSavings: boolean;
  repoUrl: string;
}

export type ArchitectureRuleType =
  | 'forbidden'
  | 'orphan'
  | 'reachable'
  | 'moreUnstable'
  | 'viaOnly'
  | 'circular';

export interface ArchitectureRuleConfig {
  name: string;
  type?: ArchitectureRuleType;
  from: string;
  to: string;
  via?: string;
  viaNot?: string;
  message?: string;
}

export interface ArchitectureConfig {
  forbidCircular: boolean;
  rules: ArchitectureRuleConfig[];
}

export interface PrReviewRepoConfig {
  inlineLimit: number;
  incremental: boolean;
  reviewNoise: 'quiet' | 'standard';
}

export interface CodePulseRepoConfig {
  privacyFirewall: boolean;
  attribution: AttributionConfig;
  architecture: ArchitectureConfig;
  prReview: PrReviewRepoConfig;
  riskFormula?: string;
}

export const DEFAULT_CODEPULSE_REPO_CONFIG: CodePulseRepoConfig = {
  privacyFirewall: true,
  attribution: {
    enabled: true,
    showTokenSavings: true,
    repoUrl: 'https://github.com/codepulse-oss/CodePulse'
  },
  architecture: {
    forbidCircular: true,
    rules: []
  },
  prReview: {
    inlineLimit: 25,
    incremental: true,
    reviewNoise: 'quiet'
  }
};

/**
 * Parses `.codepulse.yml` using `yaml` (ISC) for repository-level settings
 * (`privacy_firewall`, `attribution.*`, `architecture.forbidCircular`, and `architecture.rules`).
 */
export function parseCodePulseYamlConfig(rawYaml: string): CodePulseRepoConfig {
  const cfg: CodePulseRepoConfig = {
    privacyFirewall: DEFAULT_CODEPULSE_REPO_CONFIG.privacyFirewall,
    attribution: { ...DEFAULT_CODEPULSE_REPO_CONFIG.attribution },
    architecture: {
      forbidCircular: DEFAULT_CODEPULSE_REPO_CONFIG.architecture.forbidCircular,
      rules: []
    },
    prReview: { ...DEFAULT_CODEPULSE_REPO_CONFIG.prReview }
  };

  try {
    const doc = YAML.parse(rawYaml) as Record<string, unknown> | null;
    if (!doc || typeof doc !== 'object') return cfg;

    if (doc.privacy_firewall !== undefined) {
      cfg.privacyFirewall = doc.privacy_firewall !== false && String(doc.privacy_firewall) !== 'false';
    }

    if (doc.attribution && typeof doc.attribution === 'object') {
      const attr = doc.attribution as Record<string, unknown>;
      if (attr.enabled !== undefined) {
        cfg.attribution.enabled = attr.enabled !== false && String(attr.enabled) !== 'false';
      }
      if (attr.show_token_savings !== undefined) {
        cfg.attribution.showTokenSavings =
          attr.show_token_savings !== false && String(attr.show_token_savings) !== 'false';
      }
      if (typeof attr.repo_url === 'string' && attr.repo_url.trim()) {
        cfg.attribution.repoUrl = attr.repo_url.trim();
      }
    }

    if (doc.architecture && typeof doc.architecture === 'object') {
      const arch = doc.architecture as Record<string, unknown>;
      if (arch.forbidCircular !== undefined || arch.forbid_circular !== undefined) {
        const val = arch.forbidCircular ?? arch.forbid_circular;
        cfg.architecture.forbidCircular = val !== false && String(val) !== 'false';
      }
      if (Array.isArray(arch.rules)) {
        const VALID_TYPES = new Set<ArchitectureRuleType>([
          'forbidden',
          'orphan',
          'reachable',
          'moreUnstable',
          'viaOnly',
          'circular'
        ]);
        cfg.architecture.rules = arch.rules
          .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
          .filter((r) => typeof r.from === 'string' && (typeof r.to === 'string' || r.type === 'orphan' || r.type === 'circular'))
          .map((r, idx) => {
            const rawType = typeof r.type === 'string' ? (r.type as ArchitectureRuleType) : undefined;
            return {
              name: typeof r.name === 'string' && r.name.trim() ? r.name.trim() : `layer-rule-${idx + 1}`,
              ...(rawType && VALID_TYPES.has(rawType) ? { type: rawType } : {}),
              from: String(r.from),
              to: typeof r.to === 'string' ? r.to : '.*',
              ...(typeof r.via === 'string' && r.via.trim() ? { via: r.via.trim() } : {}),
              ...(typeof r.viaNot === 'string' && r.viaNot.trim() ? { viaNot: r.viaNot.trim() } : {}),
              ...(typeof r.message === 'string' && r.message.trim() ? { message: r.message.trim() } : {})
            };
          });
      }
    }
    const rawFormula = doc.riskFormula ?? doc.risk_formula;
    if (typeof rawFormula === 'string' && rawFormula.trim()) {
      cfg.riskFormula = rawFormula.trim();
    }
    const prSection = (doc.pr_review ?? doc.prReview ?? doc) as Record<string, unknown>;
    if (prSection && typeof prSection === 'object') {
      const rawInline = prSection.inlineLimit ?? prSection.inline_limit ?? prSection.maxInlineComments;
      if (typeof rawInline === 'number' && Number.isFinite(rawInline)) {
        cfg.prReview.inlineLimit = Math.max(1, Math.min(50, Math.round(rawInline)));
      }
      if (prSection.incremental !== undefined) {
        cfg.prReview.incremental = prSection.incremental !== false && String(prSection.incremental) !== 'false';
      }
      const rawNoise = prSection.review_noise ?? prSection.reviewNoise;
      if (rawNoise === 'standard' || rawNoise === 'quiet') {
        cfg.prReview.reviewNoise = rawNoise;
      }
    }
  } catch {
    // Malformed YAML safely falls back to defaults
  }

  return cfg;
}

export async function loadCodePulseRepoConfig(repoPath: string): Promise<CodePulseRepoConfig> {
  const safeRoot = resolveSafeDirectory(repoPath);
  for (const filename of ['.codepulse.yml', '.codepulse.yaml']) {
    try {
      const cfgPath = safeResolveInside(safeRoot, filename);
      const content = await fs.readFile(cfgPath, 'utf8');
      return parseCodePulseYamlConfig(content);
    } catch {
      // try next
    }
  }
  return {
    privacyFirewall: true,
    attribution: { ...DEFAULT_CODEPULSE_REPO_CONFIG.attribution },
    architecture: { forbidCircular: true, rules: [] },
    prReview: { ...DEFAULT_CODEPULSE_REPO_CONFIG.prReview }
  };
}
