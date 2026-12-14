import type { FindingSeverity, ReviewFinding } from '../../types/review.js';
import { trimTrailingSlashes } from '../../utils/platform.js';

export interface AiCrawlerPolicyEntry {
  bot: string;
  role: 'search_citation' | 'training_scraper';
  status: 'Allowed' | 'Blocked' | 'Default';
}

export const AI_SEARCH_CITATION_BOTS = [
  'OAI-SearchBot',
  'ChatGPT-User',
  'PerplexityBot',
  'Perplexity-User',
  'Claude-SearchBot',
  'Claude-User',
  'Google-Extended',
  'Applebot-Extended',
  'DuckAssistBot',
  'YouBot'
] as const;

export const AI_TRAINING_SCRAPER_BOTS = [
  'GPTBot',
  'ClaudeBot',
  'CCBot',
  'Bytespider',
  'Meta-ExternalAgent',
  'Amazonbot'
] as const;

export function computeSeoGeoScores(findings: ReviewFinding[]): { seoScore: number; geoScore: number } {
  const penaltyFor = (sev: FindingSeverity) =>
    sev === 'critical' ? 24 : sev === 'high' ? 14 : sev === 'medium' ? 7 : 3;

  let seoPenalty = 0;
  let geoPenalty = 0;
  for (const f of findings) {
    if (f.status === 'dismissed' || f.status === 'verified_fixed' || f.status === 'ignored' || f.status === 'suppressed') {
      continue;
    }
    if (f.category === 'seo') seoPenalty += penaltyFor(f.severity);
    if (f.category === 'geo') geoPenalty += penaltyFor(f.severity);
  }
  return {
    seoScore: Math.max(0, Math.min(100, 100 - seoPenalty)),
    geoScore: Math.max(0, Math.min(100, 100 - geoPenalty))
  };
}

export function evaluateAiBotPolicyMatrix(robotsText: string): AiCrawlerPolicyEntry[] {
  const blocks: Array<{ agents: string[]; disallowAll: boolean; allowRoot: boolean }> = [];
  let activeAgents: string[] = [];
  let sawRuleInGroup = false;
  let disallowAll = false;
  let allowRoot = false;

  const flush = () => {
    if (activeAgents.length > 0) {
      blocks.push({ agents: [...activeAgents], disallowAll, allowRoot });
    }
    activeAgents = [];
    sawRuleInGroup = false;
    disallowAll = false;
    allowRoot = false;
  };

  for (const rawLine of robotsText.split(/\r?\n/)) {
    const line = rawLine.split('#')[0]?.trim() ?? '';
    if (!line) {
      if (sawRuleInGroup) flush();
      continue;
    }
    if (line.slice(0, 11).toLowerCase() === 'user-agent:') {
      const uaVal = line.slice(11).trim();
      if (uaVal) {
        if (sawRuleInGroup) flush();
        activeAgents.push(uaVal);
        continue;
      }
    }
    if (/^Disallow:\s*\/\s*$/i.test(line)) {
      disallowAll = true;
      sawRuleInGroup = true;
    } else if (/^Allow:\s*\/\s*$/i.test(line)) {
      allowRoot = true;
      sawRuleInGroup = true;
    } else if (/^(?:Disallow|Allow|Crawl-delay):/i.test(line)) {
      sawRuleInGroup = true;
    }
  }
  flush();

  const wildcard = blocks.find((b) => b.agents.includes('*'));
  const resolveStatus = (bot: string): 'Allowed' | 'Blocked' | 'Default' => {
    const specific = blocks.find((b) => b.agents.some((a) => a.toLowerCase() === bot.toLowerCase()));
    if (specific) {
      return specific.disallowAll && !specific.allowRoot ? 'Blocked' : 'Allowed';
    }
    if (wildcard?.disallowAll && !wildcard.allowRoot) return 'Blocked';
    if (wildcard?.allowRoot) return 'Allowed';
    return 'Default';
  };

  const out: AiCrawlerPolicyEntry[] = [];
  for (const bot of AI_SEARCH_CITATION_BOTS) {
    out.push({ bot, role: 'search_citation', status: resolveStatus(bot) });
  }
  for (const bot of AI_TRAINING_SCRAPER_BOTS) {
    out.push({ bot, role: 'training_scraper', status: resolveStatus(bot) });
  }
  return out;
}

export function buildSearchVsTrainingRobotsPreset(siteUrl = 'https://example.com'): string {
  const cleanBase = trimTrailingSlashes(siteUrl);
  return [
    '# CodePulse Recommended Policy: Allow AI Search Citations + Block Bulk Training Scrapers',
    'User-agent: *',
    'Allow: /',
    'Disallow: /api/',
    'Disallow: /admin/',
    'Disallow: /dashboard/',
    '',
    '# Allow Real-Time AI Search & Answer Citation Bots',
    ...AI_SEARCH_CITATION_BOTS.flatMap((b) => [`User-agent: ${b}`, 'Allow: /', '']),
    '# Block Bulk Foundation-Model Training Corpus Scrapers',
    ...AI_TRAINING_SCRAPER_BOTS.flatMap((b) => [`User-agent: ${b}`, 'Disallow: /', '']),
    `Sitemap: ${cleanBase}/sitemap.xml`
  ].join('\n');
}
