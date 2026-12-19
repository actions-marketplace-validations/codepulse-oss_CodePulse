import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { parseRepairedJson, type ByokAiClient } from '../ai/provider.js';
import {
  mapSeverityToTier,
  type FindingSeverity,
  type NormalizedDiagnostic,
  type ReviewFinding
} from '../types/review.js';
import {
  IGNORED_WALK_DIRS,
  isIgnoredAssetFile,
  isLikelyMinifiedContent,
  maskSecrets,
  toPosixPath,
  trimTrailingSlashes,
  yieldEventLoop
} from '../utils/platform.js';
import { detectProjectFramework } from './framework-detector.js';
import {
  AI_SEARCH_CITATION_BOTS,
  AI_TRAINING_SCRAPER_BOTS,
  buildSearchVsTrainingRobotsPreset,
  computeSeoGeoScores,
  evaluateAiBotPolicyMatrix,
  type AiCrawlerPolicyEntry
} from './seo/robots-geo.js';
import {
  COMMON_BAD_HREFLANGS,
  VALID_HREFLANG_RE,
  extractDescSample,
  extractJsonLdObjects,
  extractPrimaryH1,
  extractTitleSample,
  inferRouteFromRelPath,
  validateSchemaOrgEntity
} from './seo/meta-structured.js';
export {
  AI_SEARCH_CITATION_BOTS,
  AI_TRAINING_SCRAPER_BOTS,
  buildSearchVsTrainingRobotsPreset,
  computeSeoGeoScores,
  evaluateAiBotPolicyMatrix,
  type AiCrawlerPolicyEntry
};

export interface SeoGeoScanOptions {
  repoPath: string;
  files?: string[];
  aiClient?: ByokAiClient;
  /** When true (PR regression shield), skip repo-wide missing-file alerts unless those files are in `files`. */
  changedOnly?: boolean;
  onProgress?: (progress: number, message: string) => void;
}

export interface RouteMetadataRow {
  route: string;
  file: string;
  isPrivate: boolean;
  title: string;
  titleChars: number;
  titleInherited: boolean;
  description: string;
  descriptionChars: number;
  canonical: string;
  hasOg: boolean;
  hasTwitter: boolean;
  jsonLdTypes: string[];
  renderMode: 'SSR' | 'CSR' | 'Static';
  h1Count: number;
  status: 'healthy' | 'warning' | 'critical';
}

export interface GeoDimensionBreakdown {
  aiCrawlerAccess: number;
  ssrReadability: number;
  entityGraphClarity: number;
  answerCapsuleStructure: number;
  quantitativeProofDensity: number;
  eeatAndFreshness: number;
}

export interface AiCitabilitySynthesis {
  entityClarityScore: number;
  howAiDescribesBrand: string;
  missingEntityFacts: string[];
  recommendedFaqQuestions: string[];
  tailoredLlmsTxtSummary: string;
  synthesizedByAi: boolean;
}

export interface SeoGeoScanResult {
  findings: ReviewFinding[];
  diagnostics: NormalizedDiagnostic[];
  seoScore: number;
  geoScore: number;
  checkedFiles: number;
  routeMatrix?: RouteMetadataRow[];
  aiBotPolicyMatrix?: AiCrawlerPolicyEntry[];
  geoBreakdown?: GeoDimensionBreakdown;
  citabilitySynthesis?: AiCitabilitySynthesis;
  previewCard?: {
    url: string;
    title: string;
    description: string;
    ogTitle: string;
    ogDescription: string;
    ogImage: string;
    brandName: string;
  };
}

const LEGACY_CORE_AI_CRAWLERS = ['GPTBot', 'OAI-SearchBot', 'PerplexityBot', 'ClaudeBot', 'Google-Extended'];

const PRIVATE_ROUTE_RE =
  /(?:^|\/)(?:\((?:auth|dashboard|admin|internal|private|portal)\)|admin|dashboard|settings|auth|login|signin|signup|register|checkout|cart|account|billing|onboarding|internal|portal|api|_next)(?:\/|$)/i;

function isPrivateOrAppRoute(relFile: string): boolean {
  const posix = toPosixPath(relFile);
  return PRIVATE_ROUTE_RE.test(posix);
}

function makeFinding(input: {
  ruleId: string;
  severity: FindingSeverity;
  category: 'seo' | 'geo' | 'performance';
  title: string;
  body: string;
  file: string;
  line: number;
  recommendation: string;
  patchSuggestion?: string;
  confidence?: number;
}): { finding: ReviewFinding; diag: NormalizedDiagnostic } {
  const id = `${input.category}-${crypto
    .createHash('sha1')
    .update(`${input.ruleId}:${input.file}:${input.line}:${input.title.slice(0, 40)}`)
    .digest('hex')
    .slice(0, 10)}`;
  const finding: ReviewFinding = {
    id,
    severity: input.severity,
    tier: mapSeverityToTier(input.severity),
    confidence: input.confidence ?? 0.91,
    category: input.category,
    title: input.title,
    body: input.body,
    file: toPosixPath(input.file),
    line_start: Math.max(1, input.line),
    line_end: Math.max(1, input.line),
    source: 'sast',
    rule_id: input.ruleId,
    corroborated_by: ['codepulse-seo-geo'],
    blast_radius: {
      risk_score:
        input.severity === 'critical' ? 85 : input.severity === 'high' ? 68 : input.severity === 'medium' ? 42 : 20,
      direct_callers: [],
      affected_tests: [],
      impacted_files: []
    },
    recommendation: input.recommendation,
    ...(input.patchSuggestion ? { patch_suggestion: input.patchSuggestion } : {}),
    status: 'open'
  };
  const diag: NormalizedDiagnostic = {
    ruleId: input.ruleId,
    tool: 'codepulse-seo-geo',
    severity: input.severity,
    category: input.category,
    file: finding.file,
    lineStart: finding.line_start,
    lineEnd: finding.line_end,
    message: input.title,
    suggestion: input.recommendation
  };
  return { finding, diag };
}

async function walkRepoFiles(root: string, limit = 4000): Promise<string[]> {
  const out: string[] = [];
  async function walk(dir: string) {
    if (out.length >= limit) return;
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    // Sort web/marketing/docs directories first so monorepos always index web apps before hitting any cap
    entries.sort((a, b) => {
      const priority = (name: string) =>
        /^(?:app|pages|public|src|apps|sites|web|marketing|docs|packages)$/i.test(name) ? 0 : 1;
      return priority(a.name) - priority(b.name) || a.name.localeCompare(b.name);
    });
    for (let i = 0; i < entries.length; i++) {
      if (out.length >= limit) break;
      const e = entries[i]!;
      if (IGNORED_WALK_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        await walk(full);
      } else if (e.isFile()) {
        if (isIgnoredAssetFile(e.name)) continue;
        out.push(toPosixPath(path.relative(root, full)));
      }
      if ((i + 1) % 40 === 0) await yieldEventLoop();
    }
  }
  await walk(root);
  return out;
}

interface LayoutMetadataInfo {
  file: string;
  dir: string;
  hasMetadataBase: boolean;
  hasTitle: boolean;
  hasTitleTemplate: boolean;
  titleSample: string;
  hasDescription: boolean;
  descSample: string;
  hasCanonical: boolean;
  hasOg: boolean;
  hasTwitter: boolean;
  jsonLdTypes: string[];
  hasLangRtl: boolean;
}

export async function scanSeoAndGeo(options: SeoGeoScanOptions): Promise<SeoGeoScanResult> {
  const { repoPath, aiClient, changedOnly = false, onProgress } = options;
  onProgress?.(12, 'Discovering web apps, ancestor layouts, routes, robots.txt, sitemaps, and llms.txt...');

  const fullRepoFiles = await walkRepoFiles(repoPath);
  const framework = await detectProjectFramework(repoPath, fullRepoFiles);
  const targetFiles =
    options.files && options.files.length > 0 ? options.files.map(toPosixPath) : fullRepoFiles;
  const targetFileSet = new Set(targetFiles);
  const allFiles = changedOnly ? fullRepoFiles : targetFiles;

  const findings: ReviewFinding[] = [];
  const diagnostics: NormalizedDiagnostic[] = [];
  const push = (item: { finding: ReviewFinding; diag: NormalizedDiagnostic }) => {
    if (changedOnly && !targetFileSet.has(item.finding.file)) return;
    findings.push(item.finding);
    diagnostics.push(item.diag);
  };

  const webFiles = targetFiles.filter(
    (f) =>
      /\.(html|htm|tsx|jsx|astro|svelte|vue)$/i.test(f) &&
      !/(?:__tests__|tests?|e2e|fixtures?|\.test\.|\.spec\.|\.stories\.|node_modules|vendor\/)/i.test(f)
  );
  const cssFiles = targetFiles.filter(
    (f) => /\.(css|scss)$/i.test(f) && !/(?:node_modules|dist|build|_astro|_next|out|vendor\/)/i.test(f)
  );
  const isWebProject =
    webFiles.length > 0 ||
    allFiles.some((f) => /(^|\/)(next\.config|astro\.config|nuxt\.config|vite\.config|robots\.txt|sitemap)/i.test(f));

  if (!isWebProject) {
    return { findings: [], diagnostics: [], seoScore: 100, geoScore: 100, checkedFiles: 0, routeMatrix: [] };
  }

  const anchorFile =
    targetFiles.find((f) => /^(package\.json|README\.md|index\.html)$/i.test(path.basename(f))) ??
    webFiles[0] ??
    targetFiles[0];

  // 0. Build Ancestor Layout & Framework Config Metadata Inheritance Map across full repo
  const layoutCandidates = fullRepoFiles.filter((f) =>
    /(?:^|\/)(?:layout|_app|_document)\.(?:tsx|ts|jsx|js)$|(?:^|\/)(?:nuxt\.config|next\.config|astro\.config)\.[A-Za-z0-9]+$/i.test(
      f
    )
  );
  const layoutMap = new Map<string, LayoutMetadataInfo>();
  let nextConfigText = '';
  for (const lf of layoutCandidates) {
    const raw = await fs.readFile(path.join(repoPath, lf), 'utf8').catch(() => '');
    if (!raw) continue;
    if (/next\.config\./i.test(lf)) nextConfigText += `\n${raw}`;
    const dir = path.posix.dirname(lf);
    const ldObjs = extractJsonLdObjects(raw);
    const ldTypes: string[] = [];
    for (const o of ldObjs) {
      const p = o.parsed;
      if (!p) continue;
      if (typeof p['@type'] === 'string') ldTypes.push(p['@type']);
      if (Array.isArray(p['@graph'])) {
        for (const g of p['@graph'] as Array<Record<string, unknown>>) {
          if (typeof g?.['@type'] === 'string') ldTypes.push(String(g['@type']));
        }
      }
      if (Array.isArray(p._jsxTypes)) ldTypes.push(...(p._jsxTypes as string[]));
    }
    const titleSample = extractTitleSample(raw);
    const descSample = extractDescSample(raw);
    layoutMap.set(dir, {
      file: lf,
      dir,
      hasMetadataBase: /\bmetadataBase\s*:/i.test(raw),
      hasTitle:
        Boolean(titleSample) ||
        /<title>[^<]{2,}<\/title>/i.test(raw) ||
        (/\btitle\s*:/.test(raw) && /(metadata|generateMetadata|head|app\.head)/i.test(raw)),
      hasTitleTemplate: /\btemplate\s*:\s*["'`][^"'`]*%s/i.test(raw),
      titleSample,
      hasDescription: Boolean(descSample),
      descSample,
      hasCanonical: /rel=["']canonical["']/i.test(raw) || /alternates\s*:\s*\{[\s\S]{0,200}?canonical/i.test(raw),
      hasOg: /property=["']og:(?:title|description|image)["']/i.test(raw) || /\bopenGraph\s*:/i.test(raw),
      hasTwitter: /name=["']twitter:card["']/i.test(raw) || /\btwitter\s*:/i.test(raw),
      jsonLdTypes: ldTypes,
      hasLangRtl: /\bdir\s*=\s*["'{]?rtl/i.test(raw)
    });

    // CP-SEO-012: Next.js root layout openGraph / relative OG image without metadataBase
    const isRootAppLayout = /(?:^|\/)app\/layout\.(?:tsx|ts|jsx|js)$/i.test(lf);
    if (
      isRootAppLayout &&
      (!changedOnly || targetFileSet.has(lf)) &&
      /\bopenGraph\s*:/i.test(raw) &&
      !/\bmetadataBase\s*:/i.test(raw)
    ) {
      const ogLine = raw.split(/\r?\n/).findIndex((l) => /\bopenGraph\s*:/.test(l)) + 1;
      push(
        makeFinding({
          ruleId: 'CP-SEO-012',
          severity: 'high',
          category: 'seo',
          title: 'Next.js root `layout` defines `openGraph` without `metadataBase`',
          body: `\`${lf}:${Math.max(1, ogLine)}\` configures \`openGraph\` without \`metadataBase: new URL(...)\`, causing relative OG/canonical URLs to resolve to \`http://localhost:3000\` or fail during static generation.`,
          file: lf,
          line: Math.max(1, ogLine),
          recommendation:
            'Add `metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL || "https://yourdomain.com")` to the root layout `metadata` export.',
          patchSuggestion: `export const metadata: Metadata = {\n  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL || 'https://example.com'),`
        })
      );
    }
  }

  const getInheritedLayout = (relFile: string): Omit<LayoutMetadataInfo, 'file' | 'dir'> => {
    const acc = {
      hasMetadataBase: false,
      hasTitle: false,
      hasTitleTemplate: false,
      titleSample: '',
      hasDescription: false,
      descSample: '',
      hasCanonical: false,
      hasOg: false,
      hasTwitter: false,
      jsonLdTypes: [] as string[],
      hasLangRtl: false
    };
    let cur = path.posix.dirname(toPosixPath(relFile));
    const visited = new Set<string>();
    while (cur && !visited.has(cur)) {
      visited.add(cur);
      const info = layoutMap.get(cur);
      if (info && info.file !== relFile) {
        if (info.hasMetadataBase) acc.hasMetadataBase = true;
        if (info.hasTitle) acc.hasTitle = true;
        if (info.hasTitleTemplate) acc.hasTitleTemplate = true;
        if (!acc.titleSample && info.titleSample) acc.titleSample = info.titleSample;
        if (info.hasDescription) acc.hasDescription = true;
        if (!acc.descSample && info.descSample) acc.descSample = info.descSample;
        if (info.hasCanonical) acc.hasCanonical = true;
        if (info.hasOg) acc.hasOg = true;
        if (info.hasTwitter) acc.hasTwitter = true;
        if (info.hasLangRtl) acc.hasLangRtl = true;
        acc.jsonLdTypes.push(...info.jsonLdTypes);
      }
      if (cur === '.') break;
      const parent = path.posix.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    return acc;
  };

  // 1. Check robots.txt / sitemap.xml / llms.txt / manifest across BOTH root AND public/
  const assetSearchFiles = Array.from(new Set([...allFiles, ...fullRepoFiles]));
  const robotsRel = assetSearchFiles.find((f) => /(?:^|\/)(?:public\/|app\/|src\/app\/)?robots\.(?:txt|ts|js)$/i.test(f));
  const sitemapRel = assetSearchFiles.find((f) => /(?:^|\/)(?:public\/|app\/|src\/app\/)?sitemap\.(?:xml|ts|js)$/i.test(f));
  const llmsRel = assetSearchFiles.find((f) => /(?:^|\/)(?:public\/)?llms\.txt$/i.test(f));
  const llmsFullRel = assetSearchFiles.find((f) => /(?:^|\/)(?:public\/)?llms-full\.txt$/i.test(f));
  const manifestRel = assetSearchFiles.find((f) =>
    /(?:^|\/)(?:public\/|app\/|src\/app\/)?manifest\.(?:webmanifest|json|ts|js)$/i.test(f)
  );
  const faviconRel = assetSearchFiles.find((f) =>
    /(?:^|\/)(?:public\/|app\/|src\/app\/)?(?:favicon\.(?:ico|svg|png)|icon\.(?:png|svg|tsx))$/i.test(f)
  );
  const ogImageRel = assetSearchFiles.find((f) =>
    /(?:^|\/)(?:public\/|app\/|src\/app\/)?(?:opengraph-image|og-image|og)\.(?:png|jpe?g|webp|tsx|jsx)$/i.test(f)
  );

  let robotsText = '';
  let aiBotPolicyMatrix: AiCrawlerPolicyEntry[] = evaluateAiBotPolicyMatrix('');
  const disallowedPrefixes: string[] = [];

  if (!robotsRel && !changedOnly && anchorFile) {
    push(
      makeFinding({
        ruleId: 'CP-SEO-006',
        severity: 'medium',
        category: 'seo',
        title: 'Missing robots.txt crawl policy',
        body: 'No `robots.txt` or framework robots route was found. Search engines and AI bots lack explicit crawl directives and sitemap references.',
        file: anchorFile,
        line: 1,
        recommendation:
          framework.id === 'nextjs-app' || framework.id === 'nextjs-pages'
            ? 'Add `public/robots.txt` (or Next.js `app/robots.ts`) allowing crawlable routes and referencing `Sitemap: https://yourdomain.com/sitemap.xml`.'
            : `Add \`${framework.robotsPath}\` allowing crawlable routes and referencing \`Sitemap: https://yourdomain.com/sitemap.xml\`.`,
        patchSuggestion: buildSearchVsTrainingRobotsPreset('https://example.com')
      })
    );
  } else if (robotsRel) {
    robotsText = await fs.readFile(path.join(repoPath, robotsRel), 'utf8').catch(() => '');
    aiBotPolicyMatrix = evaluateAiBotPolicyMatrix(robotsText);

    // CP-SEO-015 on robots.txt Sitemap localhost/preview leak
    const badSitemapHost = /Sitemap:\s*(https?:\/\/(?:localhost|127\.0\.0\.1|[^\s/]+\.ngrok[^\s/]*|[^\s/]+-[^\s/]+\.vercel\.app)[^\s]*)/i.exec(
      robotsText
    );
    if (badSitemapHost) {
      const line = robotsText.slice(0, badSitemapHost.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-015',
          severity: 'critical',
          category: 'seo',
          title: `Dev/preview URL leaked in \`${robotsRel}\` Sitemap directive (${badSitemapHost[1]})`,
          body: `\`${robotsRel}:${line}\` points crawlers to a non-production URL \`${badSitemapHost[1]}\`.`,
          file: robotsRel,
          line,
          recommendation: 'Replace localhost/preview hosts with your canonical production HTTPS domain.'
        })
      );
    }

    const rLines = robotsText.split(/\r?\n/);
    let currentAgents: string[] = [];
    let sawDirective = false;
    const blockedSearchBots = new Set<string>();
    let blockedSearchLine = 1;

    for (let i = 0; i < rLines.length; i++) {
      const l = (rLines[i] ?? '').split('#')[0]?.trim() ?? '';
      if (!l) {
        if (sawDirective) {
          currentAgents = [];
          sawDirective = false;
        }
        continue;
      }
      const ua = /^User-agent:\s*(.+)$/i.exec(l);
      if (ua?.[1]) {
        if (sawDirective) {
          currentAgents = [];
          sawDirective = false;
        }
        currentAgents.push(ua[1].trim());
        continue;
      }
      const disMatch = /^Disallow:\s*(\/\S*)\s*$/i.exec(l);
      if (disMatch?.[1]) {
        sawDirective = true;
        const disPath = disMatch[1];
        if (currentAgents.includes('*') && disPath !== '/') {
          disallowedPrefixes.push(disPath.replace(/\*.*$/, ''));
        }
        if (disPath === '/') {
          if (currentAgents.includes('*')) {
            push(
              makeFinding({
                ruleId: 'CP-SEO-006',
                severity: 'critical',
                category: 'seo',
                title: 'robots.txt blocks entire site with `Disallow: /` for `User-agent: *`',
                body: `\`${robotsRel}:${i + 1}\` contains a root \`Disallow: /\` directive under \`User-agent: *\`, preventing indexing by all search engines.`,
                file: robotsRel,
                line: i + 1,
                recommendation: 'Replace `Disallow: /` with `Allow: /` and only disallow private paths such as `/api/` or `/admin/`.',
                patchSuggestion: `User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /admin/`
              })
            );
          }
          const blockedLegacy = currentAgents.filter((a) =>
            LEGACY_CORE_AI_CRAWLERS.some((c) => c.toLowerCase() === a.toLowerCase())
          );
          if (blockedLegacy.length > 0) {
            push(
              makeFinding({
                ruleId: 'CP-GEO-004',
                severity: 'high',
                category: 'geo',
                title: `robots.txt blocks AI Search Crawler(s): ${blockedLegacy.join(', ')}`,
                body: `\`${robotsRel}:${i + 1}\` disallows \`${blockedLegacy.join(', ')}\` from indexing public pages, hiding your product/docs from ChatGPT, Perplexity, Claude, and AI Overviews.`,
                file: robotsRel,
                line: i + 1,
                recommendation:
                  'Use `Allow: /` for AI search citation bots (`OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, `Claude-SearchBot`, `Google-Extended`) even if you block bulk training corpus scrapers (`CCBot`, `Bytespider`).'
              })
            );
          }
          for (const a of currentAgents) {
            const matchSearch = AI_SEARCH_CITATION_BOTS.find((b) => b.toLowerCase() === a.toLowerCase());
            if (matchSearch) {
              blockedSearchBots.add(matchSearch);
              blockedSearchLine = i + 1;
            }
          }
        }
      }
    }

    if (blockedSearchBots.size > 0) {
      const list = Array.from(blockedSearchBots);
      push(
        makeFinding({
          ruleId: 'CP-GEO-007',
          severity: 'high',
          category: 'geo',
          title: `Real-time AI Search Citation Bot(s) blocked (${list.join(', ')}) — separates Search vs Training`,
          body: `\`${robotsRel}:${blockedSearchLine}\` blocks real-time AI Search Citation Bots (\`${list.join(', ')}\`). Blocking citation bots removes your brand from live ChatGPT Search, Perplexity, and Claude answers. If your goal is IP protection against foundation-model training, block only training scrapers (\`CCBot\`, \`Bytespider\`, \`GPTBot\`, \`ClaudeBot\`) while allowing citation bots.`,
          file: robotsRel,
          line: blockedSearchLine,
          recommendation:
            'Adopt the split Search-vs-Training `robots.txt` policy: `Allow: /` for `OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, `Claude-SearchBot`, `Google-Extended`, and `Disallow: /` only for bulk training scrapers.',
          patchSuggestion: buildSearchVsTrainingRobotsPreset('https://example.com')
        })
      );
    }
  }

  let sitemapPaths: Array<{ loc: string; pathname: string; line: number }> = [];
  if (!sitemapRel && !changedOnly && anchorFile) {
    push(
      makeFinding({
        ruleId: 'CP-SEO-006',
        severity: 'medium',
        category: 'seo',
        title: 'Missing sitemap.xml / sitemap.ts discovery file',
        body: 'No `sitemap.xml` or dynamic `sitemap.ts` was detected. Sitemaps accelerate discovery of canonical URLs and updated pages.',
        file: anchorFile,
        line: 1,
        recommendation: 'Add `public/sitemap.xml` or Next.js `app/sitemap.ts` exporting canonical routes.'
      })
    );
  } else if (sitemapRel) {
    const smText = await fs.readFile(path.join(repoPath, sitemapRel), 'utf8').catch(() => '');
    for (const m of smText.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
      const loc = m[1] ?? '';
      const line = smText.slice(0, m.index ?? 0).split(/\r?\n/).length;
      if (/^https?:\/\/(?:localhost|127\.0\.0\.1|[^/]+\.ngrok[^/]*|[^/]+-[^/]+\.vercel\.app)\b/i.test(loc)) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-015',
            severity: 'critical',
            category: 'seo',
            title: `Hardcoded localhost/preview URL in \`${sitemapRel}\` (\`${loc}\`)`,
            body: `\`${sitemapRel}:${line}\` publishes a non-production URL \`${loc}\` inside \`<loc>\`, poisoning canonical indexing.`,
            file: sitemapRel,
            line,
            recommendation: 'Generate `sitemap.xml` using your production HTTPS origin.'
          })
        );
      }
      try {
        const u = new URL(loc, 'https://example.com');
        sitemapPaths.push({ loc, pathname: u.pathname || '/', line });
      } catch {
        // ignore invalid URL
      }
    }
    for (const sp of sitemapPaths) {
      const blockedByRobots = disallowedPrefixes.find((pre) => pre.length > 1 && sp.pathname.startsWith(pre));
      if (blockedByRobots) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-014',
            severity: 'critical',
            category: 'seo',
            title: `Sitemap vs \`robots.txt\` contradiction: \`${sp.pathname}\` is listed in sitemap but blocked by \`Disallow: ${blockedByRobots}\``,
            body: `\`${sitemapRel}:${sp.line}\` submits \`${sp.loc}\` for indexing, while \`${robotsRel}\` disallows \`${blockedByRobots}\`. Search Console flags this as "Indexed, though blocked by robots.txt" / crawl contradiction.`,
            file: sitemapRel,
            line: sp.line,
            recommendation: 'Either remove disallowed private URLs from `sitemap.xml` or unblock the public route in `robots.txt`.'
          })
        );
        break;
      }
    }
  }

  // Known public route set for dead-link & orphan checks
  const allWebInRepo = fullRepoFiles.filter((f) => /\.(html|htm|tsx|jsx|astro|svelte|vue|md|mdx)$/i.test(f));
  const knownRoutes = new Set<string>(['/']);
  for (const wf of allWebInRepo) {
    knownRoutes.add(inferRouteFromRelPath(wf).replace(/\/+$/, '') || '/');
  }
  for (const pf of fullRepoFiles) {
    if (pf.startsWith('public/')) {
      knownRoutes.add(`/${pf.slice('public/'.length)}`);
    }
  }

  // 2. GEO Check: llms.txt & llms-full.txt presence + CP-GEO-009 deep spec & dead-link linter
  if (!llmsRel && !changedOnly && anchorFile) {
    push(
      makeFinding({
        ruleId: 'CP-GEO-001',
        severity: 'medium',
        category: 'geo',
        title: 'Missing `llms.txt` AI Search & LLM Citation Index',
        body: 'No `/llms.txt` file was found. `llms.txt` provides AI answer engines and coding agents a clean, structured Markdown index of your product, docs, pricing, and canonical entity facts.',
        file: anchorFile,
        line: 1,
        recommendation: `Create \`${framework.llmsPath}\` (and optionally \`${framework.llmsFullPath}\`) summarizing your entity, core features, and canonical URLs.`,
        patchSuggestion: `# ${framework.brandName}\n> Concise 1-sentence factual summary of what ${framework.brandName} does.\n\n## Key Pages\n- [Home](https://example.com/): Overview\n- [Docs](https://example.com/docs): Documentation\n`
      })
    );
  } else if (llmsRel) {
    const llmsContent = await fs.readFile(path.join(repoPath, llmsRel), 'utf8').catch(() => '');
    const trimmed = llmsContent.trim();
    if (trimmed.length < 60) {
      push(
        makeFinding({
          ruleId: 'CP-GEO-001',
          severity: 'medium',
          category: 'geo',
          title: `Incomplete \`${llmsRel}\` lacks structured summary or links`,
          body: `\`${llmsRel}\` is too short (<60 characters) to give AI engines authoritative product facts and key links.`,
          file: llmsRel,
          line: 1,
          recommendation: 'Include an `# H1` title, factual `>` blockquote summary, and categorized `## Section` Markdown links.'
        })
      );
    } else {
      const hasH1 = /^#\s+\S+/m.test(trimmed);
      const hasBlockquote = /^>\s+\S+/m.test(trimmed);
      const hasH2Section = /^##\s+\S+/m.test(trimmed);
      const mdLinks = [...trimmed.matchAll(/\[([^\]]+)\]\(([^)\s]+)\)/g)];
      const specIssues: string[] = [];
      if (!hasH1) specIssues.push('missing top-level `# Brand Title` H1');
      if (!hasBlockquote) specIssues.push('missing `> 1-sentence entity summary` blockquote');
      if (!hasH2Section) specIssues.push('missing `## Section` H2 grouping');
      if (mdLinks.length === 0) specIssues.push('missing `- [Page](URL): description` links');
      const approxTokens = Math.ceil(trimmed.length / 4);
      if (approxTokens > 6000) {
        specIssues.push(`index exceeds 6,000-token budget (~${approxTokens} tokens; move long prose to llms-full.txt)`);
      }
      if (specIssues.length > 0) {
        push(
          makeFinding({
            ruleId: 'CP-GEO-009',
            severity: 'medium',
            category: 'geo',
            title: `\`${llmsRel}\` violates llmstxt.org structure spec (${specIssues[0]})`,
            body: `\`${llmsRel}\` has structural issue(s): ${specIssues.join('; ')}. Clean \`llms.txt\` formatting ensures single-pass ingestion by LLM answer engines.`,
            file: llmsRel,
            line: 1,
            recommendation:
              'Format `llms.txt` per llmstxt.org: start with `# Brand`, `> Factual summary`, `## Core Pages`, and `- [Title](https://domain/path): 1-line description` (< 6,000 tokens).'
          })
        );
      }

      // Verify internal relative paths in llms.txt resolve against known repo routes/files
      for (const lm of mdLinks) {
        const href = lm[2] ?? '';
        if (href.startsWith('/') && !href.startsWith('//')) {
          const cleanPath = href.split(/[?#]/)[0]?.replace(/\/+$/, '') || '/';
          const matchesDynamicOrKnown =
            knownRoutes.has(cleanPath) ||
            Array.from(knownRoutes).some(
              (kr) => kr.includes('[') && cleanPath.startsWith(kr.split('/[')[0] || '__none__')
            );
          if (!matchesDynamicOrKnown) {
            const line = llmsContent.slice(0, lm.index ?? 0).split(/\r?\n/).length;
            push(
              makeFinding({
                ruleId: 'CP-GEO-009',
                severity: 'high',
                category: 'geo',
                title: `Dead internal route \`${cleanPath}\` referenced in \`${llmsRel}\``,
                body: `\`${llmsRel}:${line}\` points AI agents to \`${href}\`, which does not match any discovered route or static file in \`public/\`.`,
                file: llmsRel,
                line,
                recommendation: 'Update the link in `llms.txt` to a valid canonical route.'
              })
            );
            break;
          }
        }
      }
    }
    if (!llmsFullRel && !changedOnly) {
      push(
        makeFinding({
          ruleId: 'CP-GEO-001',
          severity: 'low',
          category: 'geo',
          title: 'Optional `llms-full.txt` missing alongside `llms.txt`',
          body: `Providing \`${framework.llmsFullPath}\` lets AI engines ingest deep documentation without multi-hop crawling.`,
          file: llmsRel,
          line: 1,
          recommendation: `Add \`${framework.llmsFullPath}\` containing extended product specs and FAQ answers.`
        })
      );
    }
  }

  // CP-GEO-008 check on next.config headers
  if (/noai|noimageai/i.test(nextConfigText)) {
    const ncFile = layoutCandidates.find((f) => /next\.config\./i.test(f));
    if (ncFile) {
      push(
        makeFinding({
          ruleId: 'CP-GEO-008',
          severity: 'high',
          category: 'geo',
          title: '`X-Robots-Tag: noai` directive in Next.js config suppresses AI citation snippets',
          body: `\`${ncFile}\` sets \`noai\` / \`noimageai\` headers globally, instructing AI search engines to exclude your pages from synthesized answers.`,
          file: ncFile,
          line: 1,
          recommendation: 'Scope `noai` headers strictly to private/user-generated paths rather than public marketing or docs routes.'
        })
      );
    }
  }

  // CP-SEO-020 on CSS files (@import google fonts / @font-face missing font-display)
  for (const cf of cssFiles.slice(0, 60)) {
    const css = await fs.readFile(path.join(repoPath, cf), 'utf8').catch(() => '');
    if (!css || isLikelyMinifiedContent(css, cf)) continue;
    const importFontIdx = css.split(/\r?\n/).findIndex((l) => /@import\s+url\([^)]*fonts\.googleapis\.com/i.test(l));
    if (importFontIdx >= 0) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-020',
          severity: 'medium',
          category: 'seo',
          title: 'Render-blocking CSS `@import` of Google Fonts hurts FCP/LCP',
          body: `\`${cf}:${importFontIdx + 1}\` chains external font discovery via CSS \`@import\`, adding extra network round-trips before text paint.`,
          file: cf,
          line: importFontIdx + 1,
          recommendation: 'Use `next/font/google` (self-hosted zero-CLS fonts) or `<link rel="preconnect">` + `<link rel="stylesheet">`.'
        })
      );
    } else {
      const fontFaces = [...css.matchAll(/@font-face\s*\{([^}]*)\}/gi)];
      for (const ff of fontFaces) {
        if (!/font-display\s*:\s*(?:swap|optional|fallback)/i.test(ff[1] ?? '')) {
          const line = css.slice(0, ff.index ?? 0).split(/\r?\n/).length;
          push(
            makeFinding({
              ruleId: 'CP-SEO-020',
              severity: 'low',
              category: 'seo',
              title: '`@font-face` missing `font-display: swap` or `optional` (FOIT / CLS risk)',
              body: `\`${cf}:${line}\` defines \`@font-face\` without \`font-display: swap|optional\`, risking Flash of Invisible Text during font load.`,
              file: cf,
              line,
              recommendation: 'Add `font-display: swap;` (or `optional;`) inside `@font-face`.'
            })
          );
          break;
        }
      }
    }
  }

  onProgress?.(55, `Inspecting ${webFiles.length} web page(s)/template(s) with layout inheritance & route matrix...`);

  // 3. Per-file Technical SEO + GEO inspection across page/layout/HTML files
  const pageLikeFiles = webFiles.filter((f) => {
    if (
      f.endsWith('.html') ||
      /(?:^|\/)(?:index\.html|layout\.(?:tsx|jsx)|page\.(?:tsx|jsx|astro|svelte|vue))$/i.test(f)
    ) {
      return true;
    }
    return (
      f.includes('src/pages/') ||
      f.startsWith('pages/') ||
      f.includes('/pages/') ||
      ((f.startsWith('app/') || f.includes('/app/')) && /(?:page|layout)\./.test(f))
    );
  });
  const inspectedList = pageLikeFiles.length > 0 ? pageLikeFiles : webFiles;

  let foundAnyJsonLd = Array.from(layoutMap.values()).some((l) => l.jsonLdTypes.length > 0);
  const isLocalizedRepo = allFiles.some((f) => /(?:i18n|locales?|lang|translations)/i.test(f));

  const routeMatrix: RouteMetadataRow[] = [];
  const seenTitles = new Map<string, { route: string; file: string; line: number }>();
  const seenH1s = new Map<string, { route: string; file: string; line: number }>();
  const inboundLinkedRoutes = new Set<string>(['/']);

  // Collect inbound internal links across all web components for orphan detection
  for (const wf of webFiles.slice(0, 200)) {
    const raw = await fs.readFile(path.join(repoPath, wf), 'utf8').catch(() => '');
    for (const m of raw.matchAll(/\bhref\s*=\s*["'](\/[^"'#?]*)["']/gi)) {
      const target = (m[1] || '/').replace(/\/+$/, '') || '/';
      inboundLinkedRoutes.add(target);
    }
  }

  // Stats for 6-dimension GEO Breakdown
  let publicRoutesCount = 0;
  let ssrPublicRoutesCount = 0;
  let answerCapsuleRoutesCount = 0;
  let quantProofRoutesCount = 0;
  let eeatRoutesCount = 0;
  let validJsonLdEntities = 0;

  let firstPublicPreview: SeoGeoScanResult['previewCard'] | undefined;

  for (const rel of inspectedList) {
    const text = await fs.readFile(path.join(repoPath, rel), 'utf8').catch(() => '');
    if (!text.trim()) continue;
    const lower = text.toLowerCase();
    const isLayoutFile = /(?:^|\/)layout\.(?:tsx|jsx|astro|svelte|vue)$/i.test(rel);
    const isLayoutOrPage =
      /\.html?$/i.test(rel) ||
      /(^|\/)(layout|page|index|home|landing)\.(tsx|jsx|astro|svelte|vue)$/i.test(rel) ||
      /(?:^|\/)pages\/.+\.(tsx|jsx|astro|svelte|vue)$/i.test(rel);

    const routePath = inferRouteFromRelPath(rel);
    const privateRoute = isPrivateOrAppRoute(rel) || isPrivateOrAppRoute(routePath);
    const inherited = getInheritedLayout(rel);
    const findingCountBeforeFile = findings.length;

    // JSON-LD presence, syntax & CP-GEO-010 Schema.org required-field validation
    const ldBlocks = extractJsonLdObjects(text);
    const localJsonLdTypes: string[] = [];
    if (ldBlocks.length > 0 || /schema\.org/i.test(text)) {
      foundAnyJsonLd = true;
      for (const blk of ldBlocks) {
        if (!blk.parsed) {
          push(
            makeFinding({
              ruleId: 'CP-GEO-002',
              severity: 'high',
              category: 'geo',
              title: 'Malformed JSON-LD `application/ld+json` structured data',
              body: `\`${rel}:${blk.line}\` contains invalid JSON inside \`<script type="application/ld+json">\`, causing search engines and AI parsers to discard your schema.org graph.`,
              file: rel,
              line: blk.line,
              recommendation: 'Validate JSON-LD syntax using Schema.org / Rich Results Test and ensure valid quoted keys/values.'
            })
          );
          continue;
        }
        const entities: Array<Record<string, unknown>> = Array.isArray(blk.parsed['@graph'])
          ? (blk.parsed['@graph'] as Array<Record<string, unknown>>)
          : [blk.parsed];
        for (const ent of entities) {
          if (!ent || typeof ent !== 'object') continue;
          if (typeof ent['@type'] === 'string') localJsonLdTypes.push(ent['@type']);
          if (Array.isArray(ent._jsxTypes)) localJsonLdTypes.push(...(ent._jsxTypes as string[]));
          if (ent['@type']) {
            const missingFields = validateSchemaOrgEntity(ent);
            if (missingFields.length > 0 && !privateRoute) {
              push(
                makeFinding({
                  ruleId: 'CP-GEO-010',
                  severity: 'medium',
                  category: 'geo',
                  title: `Incomplete Schema.org \`${String(ent['@type'])}\` JSON-LD (missing ${missingFields.slice(0, 2).join(', ')})`,
                  body: `\`${rel}:${blk.line}\` embeds \`@type: "${String(ent['@type'])}"\` without recommended entity disambiguation properties: ${missingFields.join(', ')}.`,
                  file: rel,
                  line: blk.line,
                  recommendation: `Populate ${missingFields.join(', ')} in your Schema.org JSON-LD graph so Google Rich Results and LLM entity graphs resolve your brand accurately.`
                })
              );
            } else {
              validJsonLdEntities++;
            }
          }
        }
      }
    }

    // Skip public marketing/indexing penalties on private authenticated/admin/dashboard/auth routes!
    if (privateRoute) {
      if (!isLayoutFile && isLayoutOrPage) {
        routeMatrix.push({
          route: routePath,
          file: rel,
          isPrivate: true,
          title: extractTitleSample(text) || inherited.titleSample || '(Private App Route)',
          titleChars: (extractTitleSample(text) || inherited.titleSample).length,
          titleInherited: !extractTitleSample(text) && Boolean(inherited.titleSample),
          description: extractDescSample(text) || inherited.descSample || '',
          descriptionChars: (extractDescSample(text) || inherited.descSample).length,
          canonical: '',
          hasOg: inherited.hasOg,
          hasTwitter: inherited.hasTwitter,
          jsonLdTypes: Array.from(new Set([...inherited.jsonLdTypes, ...localJsonLdTypes])),
          renderMode: /^\s*['"]use client['"]/m.test(text) ? 'CSR' : 'SSR',
          h1Count: (text.match(/<h1\b/gi) ?? []).length,
          status: 'healthy'
        });
      }
      continue;
    }

    // --- Public Route Checks Below ---

    // CP-SEO-005 & CP-SEO-014: Accidental noindex + Sitemap contradiction
    const noindexIdx = text
      .split(/\r?\n/)
      .findIndex((l) => /name\s*=\s*["']robots["'][^>]*noindex|robots:\s*\{[^}]*index:\s*false/i.test(l));
    if (noindexIdx >= 0) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-005',
          severity: 'critical',
          category: 'seo',
          title: 'Accidental `noindex` directive blocks search indexing on public route',
          body: `\`${rel}:${noindexIdx + 1}\` instructs search engines NOT to index public route \`${routePath}\` (\`noindex\` / \`robots.index: false\`).`,
          file: rel,
          line: noindexIdx + 1,
          recommendation: 'Remove `noindex` on public pages unless intentionally hiding a staging/private route.'
        })
      );
      if (sitemapPaths.some((sp) => (sp.pathname.replace(/\/+$/, '') || '/') === (routePath.replace(/\/+$/, '') || '/'))) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-014',
            severity: 'critical',
            category: 'seo',
            title: `Sitemap vs \`noindex\` contradiction on \`${routePath}\``,
            body: `\`${rel}:${noindexIdx + 1}\` marks \`${routePath}\` as \`noindex\`, yet \`${sitemapRel}\` includes \`${routePath}\` as an indexable canonical URL.`,
            file: rel,
            line: noindexIdx + 1,
            recommendation: 'Remove `noindex` from the route or exclude it from `sitemap.xml`.'
          })
        );
      }
    }

    // CP-GEO-008: noai / noimageai meta directive on public route
    const noaiIdx = text
      .split(/\r?\n/)
      .findIndex((l) => /name\s*=\s*["']robots["'][^>]*\bno(?:image)?ai\b|robots\s*:[\s\S]{0,80}\bnoai\b/i.test(l));
    if (noaiIdx >= 0) {
      push(
        makeFinding({
          ruleId: 'CP-GEO-008',
          severity: 'high',
          category: 'geo',
          title: '`noai` robots meta directive blocks AI citation & answer synthesis on public page',
          body: `\`${rel}:${noaiIdx + 1}\` outputs a \`noai\` / \`noimageai\` directive on public route \`${routePath}\`.`,
          file: rel,
          line: noaiIdx + 1,
          recommendation: 'Remove `noai` from public landing and documentation pages if you want AI search engines to cite them.'
        })
      );
    }

    // CP-SEO-015: Localhost / ngrok / preview URL in canonical, og:url, og:image, or metadataBase
    const previewLeak =
      /(?:rel=["']canonical["'][^>]*href=|property=["']og:(?:url|image)["'][^>]*content=|canonical\s*:\s*|metadataBase\s*:\s*new\s+URL\()\s*["'`](https?:\/\/(?:localhost|127\.0\.0\.1|[^"'`\s/]+\.ngrok[^"'`\s/]*|[^"'`\s/]+-[^"'`\s/]+\.vercel\.app)[^"'`]*)["'`]/i.exec(
        text
      );
    if (previewLeak?.[1]) {
      const line = text.slice(0, previewLeak.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-015',
          severity: 'critical',
          category: 'seo',
          title: `Hardcoded dev/preview URL (\`${previewLeak[1]}\`) in canonical / OpenGraph metadata`,
          body: `\`${rel}:${line}\` hardcodes non-production host \`${previewLeak[1]}\` in canonical or social metadata.`,
          file: rel,
          line,
          recommendation: 'Read canonical origin from `process.env.NEXT_PUBLIC_SITE_URL` or production `metadataBase`.'
        })
      );
    }

    // CSR Empty-HTML AI Trap check (CP-GEO-003)
    const isClientOnlyComponent = /^\s*['"]use client['"]/m.test(text);
    const isPublicMarketingRoute = /(^|\/)(page|index|home|landing|pricing|about)\.(tsx|jsx)$/i.test(rel);
    const hasMetadataExport = /export\s+(?:const\s+metadata|async\s+function\s+generateMetadata|function\s+generateMetadata)/i.test(
      text
    );
    if (isClientOnlyComponent && isPublicMarketingRoute && !hasMetadataExport && !inherited.hasTitle) {
      push(
        makeFinding({
          ruleId: 'CP-GEO-003',
          severity: 'high',
          category: 'geo',
          title: 'Client-only `"use client"` public page risks empty HTML for AI crawlers',
          body: `\`${rel}\` declares \`"use client"\` at the top of a public page without server metadata. AI bots that do not execute client hydration (\`GPTBot\`, \`PerplexityBot\`, \`ClaudeBot\`) may see minimal or empty content.`,
          file: rel,
          line: 1,
          recommendation:
            'Keep public pages as Server Components (or export `metadata` / `generateMetadata()` in the parent server route) and isolate interactive islands cleanly.'
        })
      );
    }

    if (!isLayoutOrPage) continue;

    // CP-SEO-013: Dynamic route `[slug]` / `[id]` using static metadata instead of generateMetadata
    const isDynamicSegmentRoute = /\[[^/\]]+\]/.test(rel) && !isLayoutFile;
    const hasGenerateMetadata = /\bfunction\s+generateMetadata\b/.test(text);
    const hasStaticMetadataConst = /\bexport\s+const\s+metadata\b/.test(text);
    if (isDynamicSegmentRoute && !hasGenerateMetadata && (hasStaticMetadataConst || /<title>[^<{]+<\/title>/i.test(text))) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-013',
          severity: 'high',
          category: 'seo',
          title: `Dynamic route \`${routePath}\` uses static metadata instead of \`generateMetadata()\``,
          body: `\`${rel}\` serves dynamic URL parameter(s) (\`${routePath}\`) with a single hardcoded static title/metadata block, causing every dynamic slug/item page to share identical duplicate SERP titles.`,
          file: rel,
          line: 1,
          recommendation:
            'Export `async function generateMetadata({ params })` (or interpolate dynamic entity fields into `<Head>`/`<title>`) including per-slug canonical URL and OpenGraph tags.'
        })
      );
    }

    // CP-SEO-018: Client-side meta refresh or mount-time router.replace redirect trap
    const metaRefresh = /<meta[^>]+http-equiv=["']refresh["']/i.exec(text);
    const jsMountRedirect = /useEffect\s*\(\s*\(\)\s*=>\s*\{\s*(?:window\.location\.(?:href|replace)|router\.(?:replace|push))\s*\(/m.exec(
      text
    );
    if (metaRefresh || jsMountRedirect) {
      const idx = metaRefresh?.index ?? jsMountRedirect?.index ?? 0;
      const line = text.slice(0, idx).split(/\r?\n/).length;
      const visibleTextLen = (() => {
        let inTag = false;
        let skipTag: 'script' | 'style' | null = null;
        let count = 0;
        let lastSpace = true;
        const lower = text.toLowerCase();
        for (let i = 0; i < text.length; i++) {
          const ch = text[i]!;
          if (skipTag) {
            const closeTok = `</${skipTag}`;
            if (ch === '<' && lower.startsWith(closeTok, i)) {
              const gt = text.indexOf('>', i + closeTok.length);
              i = gt >= 0 ? gt : text.length;
              skipTag = null;
            }
            continue;
          }
          if (inTag) {
            if (ch === '>') inTag = false;
            continue;
          }
          if (ch === '<') {
            if (lower.startsWith('<script', i) && /[\s>/]/.test(lower[i + 7] ?? ' ')) {
              skipTag = 'script';
              const gt = text.indexOf('>', i + 7);
              i = gt >= 0 ? gt : text.length;
            } else if (lower.startsWith('<style', i) && /[\s>/]/.test(lower[i + 6] ?? ' ')) {
              skipTag = 'style';
              const gt = text.indexOf('>', i + 6);
              i = gt >= 0 ? gt : text.length;
            } else {
              inTag = true;
            }
            if (!lastSpace) { count++; lastSpace = true; }
            continue;
          }
          if (/\s/.test(ch)) {
            if (!lastSpace && count > 0) { count++; lastSpace = true; }
          } else {
            count++;
            lastSpace = false;
          }
        }
        return lastSpace && count > 0 ? count - 1 : count;
      })();
      const isRedirectStubHtml = Boolean(metaRefresh) && /\.html?$/i.test(rel) && visibleTextLen < 240;
      push(
        makeFinding({
          ruleId: 'CP-SEO-018',
          severity: 'medium',
          category: 'seo',
          title: isRedirectStubHtml
            ? `Redirect stub HTML (\`${rel}\`) uses \`<meta http-equiv="refresh">\` instead of HTTP 301/308`
            : metaRefresh
              ? 'Client-side `<meta http-equiv="refresh">` redirect drops link equity'
              : 'Client-only `useEffect` mount redirect hides destination from non-JS crawlers',
          body: isRedirectStubHtml
            ? `\`${rel}:${line}\` is a client-side redirect stub. Replace it with a permanent server-side HTTP 301/308 redirect and delete the HTML stub (all missing-SEO notices on this stub are consolidated here).`
            : `\`${rel}:${line}\` redirects visitors on the client side instead of issuing an HTTP 301/308 server redirect, wasting crawl budget and failing for non-JS AI bots.`,
          file: rel,
          line,
          recommendation: framework.redirectHint
        })
      );
      if (isRedirectStubHtml) {
        continue;
      }
    }

    // CP-SEO-019: Public route forcing `dynamic = 'force-dynamic'` or `revalidate = 0` without request-time APIs
    const forcedNoCache = /export\s+const\s+(?:dynamic\s*=\s*['"]force-dynamic['"]|revalidate\s*=\s*0\b)/.exec(text);
    if (forcedNoCache && !/\b(?:cookies|headers|draftMode)\s*\(|searchParams\b/.test(text)) {
      const line = text.slice(0, forcedNoCache.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-019',
          severity: 'medium',
          category: 'seo',
          title: `Public route \`${routePath}\` disables SSG/ISR caching (\`${forcedNoCache[0].trim()}\`) unnecessarily`,
          body: `\`${rel}:${line}\` forces per-request SSR with zero caching even though it does not read \`cookies()\`, \`headers()\`, or \`searchParams\`, degrading TTFB and Core Web Vitals.`,
          file: rel,
          line,
          recommendation: 'Allow static rendering or set ISR `export const revalidate = 3600` for fast edge TTFB.'
        })
      );
    }

    // CP-SEO-017: Uncrawlable JS pseudo-links (`href="#"`, `javascript:`, `<button onClick={() => router.push('/...')}>`)
    const badPseudoLink =
      /<a\b[^>]+href\s*=\s*["'](?:#|javascript:[^"']*)["'][^>]*>/i.exec(text) ??
      /<(?:button|div|span)\b[^>]*onClick\s*=\s*\{[^}]*router\.push\(\s*['"]\/(?!api|admin|dashboard|login)[^'"]+['"]/i.exec(
        text
      );
    if (badPseudoLink) {
      const line = text.slice(0, badPseudoLink.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-017',
          severity: 'medium',
          category: 'seo',
          title: 'Uncrawlable JavaScript pseudo-link blocks crawler link discovery',
          body: `\`${rel}:${line}\` uses \`href="#"\` / \`javascript:\` or an \`onClick => router.push(...)\` element instead of a real \`<a href="/...">\` / \`<Link href="/...">\` anchor.`,
          file: rel,
          line,
          recommendation: 'Use `<Link href="/path">` or semantic `<a href="/path">` for internal page navigation; use `<button type="button">` for non-navigation actions.'
        })
      );
    }

    // CP-SEO-020 on JSX/HTML: Next `<Image fill` without `sizes` or blocking third-party GTM script
    const nextImgFillNoSizes = /<Image\b[^>]*\bfill\b(?![^>]*\bsizes\s*=)[^>]*>/m.exec(text);
    if (nextImgFillNoSizes) {
      const line = text.slice(0, nextImgFillNoSizes.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-020',
          severity: 'low',
          category: 'seo',
          title: 'Next.js `<Image fill>` missing `sizes` prop downloads oversized full-viewport srcset',
          body: `\`${rel}:${line}\` uses \`<Image fill>\` without \`sizes="..."\`, forcing browsers to download ` +
            '100vw desktop images even for small thumbnails/cards and hurting mobile LCP.',
          file: rel,
          line,
          recommendation: 'Add `sizes="(max-width: 768px) 100vw, 50vw"` matching the image container layout.'
        })
      );
    }

    // CP-SEO-021: hreflang ISO validation, x-default, & RTL dir="rtl" check
    const hreflangMatches = [
      ...text.matchAll(/hreflang\s*=\s*["']([^"']+)["']/gi),
      ...text.matchAll(/alternates\s*:\s*\{[\s\S]{0,300}?languages\s*:\s*\{([^}]+)\}/gi)
    ];
    const extractedLangCodes: string[] = [];
    for (const hm of hreflangMatches) {
      if (hm[0].toLowerCase().startsWith('hreflang')) {
        extractedLangCodes.push((hm[1] ?? '').trim());
      } else if (hm[1]) {
        for (const km of hm[1].matchAll(/['"]([A-Za-z-]+)['"]\s*:/g)) {
          extractedLangCodes.push(km[1]!);
        }
      }
    }
    for (const code of extractedLangCodes) {
      const lowerCode = code.toLowerCase();
      if (COMMON_BAD_HREFLANGS[lowerCode] || !VALID_HREFLANG_RE.test(code)) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-021',
            severity: 'medium',
            category: 'seo',
            title: `Invalid \`hreflang="${code}"\` locale code${COMMON_BAD_HREFLANGS[lowerCode] ? ` (use \`${COMMON_BAD_HREFLANGS[lowerCode]}\`)` : ''}`,
            body: `\`${rel}\` declares non-ISO 639-1 / ISO 3166-1 \`hreflang="${code}"\`, which Google and Bing ignore during international URL targeting.`,
            file: rel,
            line: 1,
            recommendation: COMMON_BAD_HREFLANGS[lowerCode]
              ? `Replace \`${code}\` with valid BCP-47 code \`${COMMON_BAD_HREFLANGS[lowerCode]}\`.`
              : 'Use valid ISO 639-1 language + optional ISO 3166-1 region codes (e.g. `en-GB`, `ar-EG`, `x-default`).'
          })
        );
        break;
      }
    }
    if (extractedLangCodes.length >= 2 && !extractedLangCodes.some((c) => c.toLowerCase() === 'x-default')) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-021',
          severity: 'low',
          category: 'seo',
          title: 'Localized `hreflang` cluster missing `hreflang="x-default"` fallback',
          body: `\`${rel}\` declares ${extractedLangCodes.length} \`hreflang\` alternates without an \`x-default\` fallback URL.`,
          file: rel,
          line: 1,
          recommendation: 'Add `<link rel="alternate" hreflang="x-default" href="..." />` (or `"x-default"` in `alternates.languages`).'
        })
      );
    }
    const rtlHtmlLang = /<html\b[^>]*\blang\s*=\s*["'](?:ar|he|fa|ur)(?:-[A-Za-z]+)?["'][^>]*>/i.exec(text);
    if (rtlHtmlLang && !/\bdir\s*=\s*["']rtl["']/i.test(rtlHtmlLang[0]) && !inherited.hasLangRtl) {
      const line = text.slice(0, rtlHtmlLang.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-021',
          severity: 'medium',
          category: 'seo',
          title: 'RTL language `<html lang="ar|he|fa|ur">` missing `dir="rtl"` attribute',
          body: `\`${rel}:${line}\` sets an RTL document language without \`dir="rtl"\`, breaking bidirectional layout and accessibility reading order.`,
          file: rel,
          line,
          recommendation: 'Add `dir="rtl"` to the root `<html lang="..." dir="rtl">` tag.'
        })
      );
    }

    // Title checks (CP-SEO-001, CP-SEO-016 duplicate title, CP-SEO-022 empty title)
    const emptyTitle = /<title>\s*<\/title>|\btitle\s*:\s*["'`]\s*["'`]/i.exec(text);
    if (emptyTitle) {
      const line = text.slice(0, emptyTitle.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-022',
          severity: 'high',
          category: 'seo',
          title: 'Empty `<title>` / `metadata.title` string rendered',
          body: `\`${rel}:${line}\` defines an empty page title.`,
          file: rel,
          line,
          recommendation: 'Provide a descriptive 30–60 character page title.'
        })
      );
    }

    const localTitleSample = extractTitleSample(text);
    const hasLocalTitle =
      Boolean(localTitleSample) ||
      /<title>[^<]{3,}<\/title>/i.test(text) ||
      hasGenerateMetadata ||
      (/\btitle\s*:/.test(text) && /(metadata|generateMetadata|head|seo)/i.test(lower));
    const effectiveHasTitle = hasLocalTitle || inherited.hasTitle || inherited.hasTitleTemplate;
    const effectiveTitleSample = localTitleSample || inherited.titleSample;

    if (!effectiveHasTitle) {
      const pageStem = path.posix
        .basename(rel, path.posix.extname(rel))
        .replace(/^(?:index|page)$/i, '')
        .replace(/[-_]+/g, ' ')
        .trim();
      const pageLabel = pageStem
        ? pageStem.replace(/\b[a-z]/g, (c) => c.toUpperCase())
        : 'Overview';
      const titleRec =
        framework.id === 'nextjs-app' || framework.id === 'nextjs-pages'
          ? 'Add a unique, keyword-clear 30–60 character `<title>` tag or export `metadata = { title: "..." }`.'
          : 'Add a unique, keyword-clear 30–60 character `<title>` tag inside `<head>`.';
      push(
        makeFinding({
          ruleId: 'CP-SEO-001',
          severity: 'medium',
          category: 'seo',
          title: 'Missing `<title>` metadata',
          body: `\`${rel}\` has no page \`<title>\` tag or ancestor layout title template.`,
          file: rel,
          line: 1,
          recommendation: titleRec,
          patchSuggestion: `<title>${framework.brandName} — ${pageLabel}</title>`
        })
      );
    } else if (localTitleSample) {
      const genericTitle = /^(?:Vite App|React App|Create Next App|Document|Home|Untitled)$/i.exec(localTitleSample);
      if (genericTitle) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-001',
            severity: 'medium',
            category: 'seo',
            title: `Generic boilerplate \`<title>\` ("${localTitleSample}") detected`,
            body: `\`${rel}\` uses boilerplate title "${localTitleSample}", hurting organic click-through rate and brand recall.`,
            file: rel,
            line: 1,
            recommendation: 'Replace with a descriptive brand + value proposition title.'
          })
        );
      } else if (!isLayoutFile && !isDynamicSegmentRoute) {
        const normT = localTitleSample.toLowerCase();
        const prevT = seenTitles.get(normT);
        if (prevT && prevT.route !== routePath) {
          push(
            makeFinding({
              ruleId: 'CP-SEO-016',
              severity: 'medium',
              category: 'seo',
              title: `Duplicate page \`<title>\` cannibalization across \`${prevT.route}\` and \`${routePath}\``,
              body: `Both \`${prevT.file}\` (\`${prevT.route}\`) and \`${rel}\` (\`${routePath}\`) declare identical static title "${localTitleSample}", splitting search ranking signals.`,
              file: rel,
              line: 1,
              recommendation: 'Give every public route a distinct intent-specific `<title>`.'
            })
          );
        } else {
          seenTitles.set(normT, { route: routePath, file: rel, line: 1 });
        }
      }
    }

    // Meta description checks (CP-SEO-002 & CP-SEO-022 empty content)
    const emptyDesc = /<meta[^>]+name=["']description["'][^>]*content=["']\s*["']/i.exec(text);
    if (emptyDesc) {
      const line = text.slice(0, emptyDesc.index).split(/\r?\n/).length;
      push(
        makeFinding({
          ruleId: 'CP-SEO-022',
          severity: 'medium',
          category: 'seo',
          title: 'Empty `<meta name="description" content="">` tag',
          body: `\`${rel}:${line}\` renders an empty meta description attribute.`,
          file: rel,
          line,
          recommendation: 'Populate `content="..."` with a 110–160 character summary.'
        })
      );
    }

    const localDesc = extractDescSample(text);
    const descText = localDesc || (inherited.hasDescription ? inherited.descSample : '');
    if (!descText && !hasGenerateMetadata) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-002',
          severity: 'medium',
          category: 'seo',
          title: 'Missing meta description (`<meta name="description">`)',
          body: `\`${rel}\` lacks a meta description tag, \`metadata.description\`, or inherited layout description.`,
          file: rel,
          line: 1,
          recommendation: 'Add a concise 120–160 character meta description summarizing the page value.',
          patchSuggestion: `<meta name="description" content="Concise 120-160 character summary for search engines and AI snippets." />`
        })
      );
    } else if (localDesc && (localDesc.length < 50 || localDesc.length > 165)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-002',
          severity: 'low',
          category: 'seo',
          title: `Meta description length (${localDesc.length} chars) outside optimal 50–165 char range`,
          body: `\`${rel}\` has a ${localDesc.length}-character description, which may be truncated or ignored in search snippets.`,
          file: rel,
          line: 1,
          recommendation: 'Keep meta descriptions crisp between 110 and 160 characters.'
        })
      );
    }

    // Canonical & hreflang & OpenGraph/Twitter with ancestor layout inheritance
    const hasLocalCanonical =
      /rel=["']canonical["']/i.test(text) || /alternates\s*:\s*\{[\s\S]{0,200}?canonical/i.test(text);
    const hasCanonical = hasLocalCanonical || inherited.hasCanonical || inherited.hasMetadataBase || hasGenerateMetadata;
    if (!hasCanonical) {
      const canonicalRec =
        framework.id === 'nextjs-app' || framework.id === 'nextjs-pages'
          ? 'Set `<link rel="canonical" href="https://example.com/..." />` or Next.js `alternates.canonical`.'
          : 'Set `<link rel="canonical" href="https://example.com/..." />` inside `<head>`.';
      push(
        makeFinding({
          ruleId: 'CP-SEO-003',
          severity: 'medium',
          category: 'seo',
          title: 'Missing canonical URL (`rel="canonical"`)',
          body: `\`${rel}\` does not specify a canonical URL, risking duplicate-content dilution across query params or trailing slashes.`,
          file: rel,
          line: 1,
          recommendation: canonicalRec,
          patchSuggestion: `<link rel="canonical" href="https://example.com${routePath === '/' ? '/' : routePath}" />`
        })
      );
    }

    if (
      isLocalizedRepo &&
      /\.html?$/i.test(rel) &&
      !/hreflang=/i.test(text) &&
      !/alternates\s*:\s*\{[^}]*languages/i.test(text)
    ) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-003',
          severity: 'low',
          category: 'seo',
          title: 'Multi-language site missing `hreflang` alternate links',
          body: `Repository contains localization files, but \`${rel}\` declares no \`hreflang\` alternate links for localized URLs.`,
          file: rel,
          line: 1,
          recommendation: 'Add `<link rel="alternate" hreflang="..." />` or `alternates.languages` for each supported locale.'
        })
      );
    }

    const hasOg =
      /property=["']og:(?:title|description|image)["']/i.test(text) ||
      /\bopenGraph\s*:/i.test(text) ||
      inherited.hasOg ||
      Boolean(ogImageRel);
    const hasTwitter =
      /name=["']twitter:card["']/i.test(text) || /\btwitter\s*:/i.test(text) || inherited.hasTwitter;
    if ((!hasOg || !hasTwitter) && !hasGenerateMetadata) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-004',
          severity: 'low',
          category: 'seo',
          title: `Incomplete social sharing metadata (${!hasOg ? 'missing OpenGraph `og:*`' : ''}${!hasOg && !hasTwitter ? ' & ' : ''}${!hasTwitter ? 'missing `twitter:card`' : ''})`,
          body: `\`${rel}\` omits OpenGraph / Twitter Card meta tags (and none were inherited from a parent layout).`,
          file: rel,
          line: 1,
          recommendation: 'Add `og:title`, `og:description`, `og:image`, and `twitter:card` metadata in your root layout or page.'
        })
      );
    }

    // Images missing alt attribute & H1 checks (CP-SEO-007, CP-SEO-022 multiple H1s, CP-SEO-016 duplicate H1)
    const lines = text.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const lineText = lines[idx] ?? '';
      if (/<img\b(?![^>]*\balt\s*=)/i.test(lineText)) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-007',
            severity: 'medium',
            category: 'seo',
            title: 'Image `<img>` missing descriptive `alt` attribute',
            body: `\`${rel}:${idx + 1}\` renders an \`<img>\` tag without an \`alt\` attribute, hurting image search ranking and accessibility.`,
            file: rel,
            line: idx + 1,
            recommendation: 'Add a descriptive `alt="..."` attribute (or `alt=""` if purely decorative).'
          })
        );
        break;
      }
    }

    const h1Count = (text.match(/<h1\b/gi) ?? []).length;
    if (h1Count > 1 && !isLayoutFile) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-022',
          severity: 'medium',
          category: 'seo',
          title: `Multiple conflicting \`<h1>\` headings (${h1Count} found) dilute primary topic hierarchy`,
          body: `\`${rel}\` renders ${h1Count} \`<h1>\` elements on the same page. Search crawlers and screen readers rely on a single primary \`<h1>\` for topic disambiguation.`,
          file: rel,
          line: 1,
          recommendation: 'Keep one primary `<h1>` per route and demote secondary section headers to `<h2>`.'
        })
      );
    } else if (/\.html?$/i.test(rel) && h1Count === 0 && /<body\b/i.test(text) && text.length > 300) {
      if (/<(p|h2|section|article)\b/i.test(text)) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-007',
            severity: 'medium',
            category: 'seo',
            title: 'Public page missing semantic `<h1>` primary heading',
            body: `\`${rel}\` has content sections without an \`<h1>\` primary heading, reducing topic clarity for crawlers and screen readers.`,
            file: rel,
            line: 1,
            recommendation: 'Include a single clear `<h1>` heading matching the primary search & AI answer topic.'
          })
        );
      }
    }

    const primaryH1 = extractPrimaryH1(text);
    if (primaryH1.length >= 6 && !isLayoutFile && !isDynamicSegmentRoute) {
      const normH1 = primaryH1.toLowerCase();
      const prevH1 = seenH1s.get(normH1);
      if (prevH1 && prevH1.route !== routePath) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-016',
            severity: 'medium',
            category: 'seo',
            title: `Duplicate primary \`<h1>\` ("${primaryH1.slice(0, 48)}") across \`${prevH1.route}\` and \`${routePath}\``,
            body: `\`${prevH1.file}\` and \`${rel}\` share the exact same primary \`<h1>\` heading, creating keyword cannibalization.`,
            file: rel,
            line: 1,
            recommendation: 'Differentiate each public route `<h1>` around its distinct search intent.'
          })
        );
      } else {
        seenH1s.set(normH1, { route: routePath, file: rel, line: 1 });
      }
    }

    // Citability & GEO dimensions tracking on non-layout public routes
    if (!isLayoutFile) {
      publicRoutesCount++;
      if (!isClientOnlyComponent) ssrPublicRoutesCount++;
      const hasFaqOrCapsule = /(faq|frequently asked|<table|<details|<dl\b|schema\.org)/i.test(text);
      if (hasFaqOrCapsule) answerCapsuleRoutesCount++;
      const hasQuantProof = /\b\d+(?:\.\d+)?(?:\s*%|\s*ms|\s*x\b|\+\s*(?:users|teams|repos|downloads|languages|checks))/i.test(
        text
      );
      if (hasQuantProof) quantProofRoutesCount++;
      const hasEeat = /(datePublished|dateModified|article:modified_time|author|rel=["']author["']|<time\b)/i.test(text);
      if (hasEeat) eeatRoutesCount++;
    }

    // Citability check on landing/marketing pages (CP-GEO-005 & CP-GEO-006)
    if (/(landing|home|page|index)\.(tsx|jsx|html|astro)$/i.test(rel) && text.length > 400 && !isLayoutFile) {
      const hasFaqOrComparison = /(faq|frequently asked|<table|<details|schema\.org)/i.test(text);
      if (!hasFaqOrComparison && h1Count > 0) {
        push(
          makeFinding({
            ruleId: 'CP-GEO-005',
            severity: 'low',
            category: 'geo',
            title: 'Low AI-citation structure (no FAQ block, comparison table, or structured entity section)',
            body: `\`${rel}\` could improve Generative Engine Optimization (GEO) citability by adding concise answer-first Q&A / FAQ blocks or comparison tables that LLMs quote verbatim.`,
            file: rel,
            line: 1,
            recommendation:
              'Add an answer-first product definition paragraph, comparison table, and FAQ section paired with `FAQPage` JSON-LD.'
          })
        );
      }
      if (!/(datePublished|dateModified|article:modified_time|author|rel=["']author["']|<time\b)/i.test(text)) {
        push(
          makeFinding({
            ruleId: 'CP-GEO-006',
            severity: 'low',
            category: 'geo',
            title: 'Weak E-E-A-T metadata (missing author / published or modified timestamp)',
            body: `\`${rel}\` omits author attribution or publish/update timestamps, lowering E-E-A-T trust signals for search and AI citations.`,
            file: rel,
            line: 1,
            recommendation: 'Add `author` and `datePublished` / `dateModified` metadata in frontmatter or JSON-LD.'
          })
        );
      }
    }

    // Framework & Asset SEO rules (CP-SEO-008..011)
    if (/http:\/\/(?!localhost|127\.0\.0\.1)[^\s"'`>]+\.(?:png|jpe?g|webp|svg|css|js)/i.test(text)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-008',
          severity: 'medium',
          category: 'seo',
          title: 'Mixed insecure HTTP asset URL hurts HTTPS trust & indexing',
          body: `\`${rel}\` references an external image, script, or stylesheet over plain \`http://\`.`,
          file: rel,
          line: 1,
          recommendation: 'Upgrade asset URLs to HTTPS (`https://`) to prevent mixed-content penalties.'
        })
      );
    }

    if (/<img\b[^>]*(?:hero|banner|logo|lcp)[^>]*loading=["']lazy["']/i.test(text)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-009',
          severity: 'medium',
          category: 'seo',
          title: 'Above-the-fold hero/LCP image uses `loading="lazy"`',
          body: `\`${rel}\` applies \`loading="lazy"\` to a hero/LCP image candidate, delaying Largest Contentful Paint.`,
          file: rel,
          line: 1,
          recommendation:
            'Remove `loading="lazy"` on above-the-fold hero images and set `fetchpriority="high"` with explicit `width` and `height`.'
        })
      );
    } else if (/<img\b(?![^>]*\b(?:width|height)\s*=)[^>]*>/i.test(text)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-009',
          severity: 'low',
          category: 'seo',
          title: 'Image `<img>` missing explicit `width` / `height` dimensions (CLS risk)',
          body: `\`${rel}\` renders an \`<img>\` tag without explicit intrinsic \`width\` and \`height\` attributes, increasing Cumulative Layout Shift (CLS).`,
          file: rel,
          line: 1,
          recommendation: 'Set explicit `width` and `height` attributes (or CSS `aspect-ratio`) on every `<img>`.'
        })
      );
    }

    // Core Web Vitals LCP preload check for above-the-fold hero images
    const heroImgMatch = /<img\b[^>]*(?:hero|banner|lcp)[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/i.exec(text);
    if (heroImgMatch?.[1] && !/rel\s*=\s*["']preload["'][^>]*as\s*=\s*["']image["']/i.test(text) && !/fetchpriority\s*=\s*["']high["']/i.test(heroImgMatch[0])) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-LCP-PRELOAD',
          severity: 'low',
          category: 'performance',
          title: 'Hero/LCP image lacks `preload` or `fetchpriority="high"` hint',
          body: `\`${rel}\` renders hero image \`${heroImgMatch[1]}\` without a \`<link rel="preload" as="image">\` or \`fetchpriority="high"\` hint.`,
          file: rel,
          line: text.slice(0, heroImgMatch.index).split(/\r?\n/).length,
          recommendation: `Add \`fetchpriority="high"\` on the hero \`<img>\` and \`<link rel="preload" as="image" href="${heroImgMatch[1]}">\` inside \`<head>\`.`
        })
      );
    }

    if (/<head[\s>][\s\S]*?<script\b(?![^>]*\b(?:async|defer|type=["']module["']|application\/ld\+json))[^>]*src=/i.test(text)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-010',
          severity: 'medium',
          category: 'seo',
          title: 'Render-blocking `<script src>` in `<head>` without `defer` or `async`',
          body: `\`${rel}\` loads a synchronous external script inside \`<head>\`, blocking HTML parsing and delaying FCP/LCP.`,
          file: rel,
          line: 1,
          recommendation: 'Add `defer`, `async`, or `type="module"` to head scripts.'
        })
      );
    }

    if (/<h1\b/i.test(text) && /<h3\b/i.test(text) && !/<h2\b/i.test(text)) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-011',
          severity: 'low',
          category: 'seo',
          title: 'Heading hierarchy skips level (`<h1>` jumps directly to `<h3>`)',
          body: `\`${rel}\` jumps from \`<h1>\` to \`<h3>\` without an intermediate \`<h2>\`, weakening outline structure for crawlers and screen readers.`,
          file: rel,
          line: 1,
          recommendation: 'Keep sequential heading hierarchy (`h1 -> h2 -> h3`).'
        })
      );
    }

    // Record Route Metadata Matrix Row for non-layout page files
    if (!isLayoutFile) {
      const addedFindingsOnFile = findings.slice(findingCountBeforeFile);
      const hasCritOrHigh = addedFindingsOnFile.some((f) => f.severity === 'critical' || f.severity === 'high');
      const rowStatus: RouteMetadataRow['status'] = hasCritOrHigh
        ? 'critical'
        : addedFindingsOnFile.length > 0
          ? 'warning'
          : 'healthy';
      const combinedLdTypes = Array.from(new Set([...inherited.jsonLdTypes, ...localJsonLdTypes]));
      const canonicalSample =
        (/<link[^>]+rel=["']canonical["'][^>]*href=["']([^"']+)["']/i.exec(text)?.[1] ??
          /canonical\s*:\s*["'`]([^"'`]+)["'`]/i.exec(text)?.[1] ??
          (inherited.hasMetadataBase ? routePath : '')).trim();

      routeMatrix.push({
        route: routePath,
        file: rel,
        isPrivate: false,
        title: effectiveTitleSample || (hasGenerateMetadata ? '[dynamic generateMetadata]' : '(missing)'),
        titleChars: effectiveTitleSample.length,
        titleInherited: !localTitleSample && Boolean(inherited.titleSample || inherited.hasTitleTemplate),
        description: descText || (hasGenerateMetadata ? '[dynamic generateMetadata]' : ''),
        descriptionChars: descText.length,
        canonical: canonicalSample,
        hasOg,
        hasTwitter,
        jsonLdTypes: combinedLdTypes,
        renderMode: isClientOnlyComponent ? 'CSR' : /\.html?$/i.test(rel) ? 'Static' : 'SSR',
        h1Count,
        status: rowStatus
      });

      if (!firstPublicPreview) {
        const ogTitle =
          (/property=["']og:title["'][^>]*content=["']([^"']+)["']/i.exec(text)?.[1] ??
            effectiveTitleSample ??
            path.basename(repoPath)).trim();
        const ogDesc =
          (/property=["']og:description["'][^>]*content=["']([^"']+)["']/i.exec(text)?.[1] ?? descText).trim();
        const ogImg =
          (/property=["']og:image["'][^>]*content=["']([^"']+)["']/i.exec(text)?.[1] ??
            (ogImageRel ? `/${ogImageRel.replace(/^public\//, '')}` : '')).trim();
        firstPublicPreview = {
          url: `https://example.com${routePath === '/' ? '' : routePath}`,
          title: effectiveTitleSample || path.basename(repoPath),
          description: descText || 'Add a 120–158 character meta description for rich Google & AI citations.',
          ogTitle: ogTitle || path.basename(repoPath),
          ogDescription: ogDesc || descText || 'OpenGraph card preview description.',
          ogImage: ogImg,
          brandName: path.basename(repoPath)
        };
      }

      // CP-SEO-017 Orphan public route check (only when repo has >= 3 public static routes)
      const normalizedRoute = routePath.replace(/\/+$/, '') || '/';
      if (
        !changedOnly &&
        normalizedRoute !== '/' &&
        !isDynamicSegmentRoute &&
        inspectedList.length >= 3 &&
        !inboundLinkedRoutes.has(normalizedRoute) &&
        !sitemapPaths.some((sp) => (sp.pathname.replace(/\/+$/, '') || '/') === normalizedRoute)
      ) {
        push(
          makeFinding({
            ruleId: 'CP-SEO-017',
            severity: 'low',
            category: 'seo',
            title: `Orphan public route \`${normalizedRoute}\` has zero internal \`<a href>\` links or sitemap entry`,
            body: `\`${rel}\` defines public route \`${normalizedRoute}\`, but no internal anchor link or \`sitemap.xml\` entry points to it.`,
            file: rel,
            line: 1,
            recommendation: `Link to \`${normalizedRoute}\` from navigation/footer components and include it in \`sitemap.xml\`.`
          })
        );
      }
    }
  }

  // 4. Repo-wide Missing JSON-LD schema.org check (CP-GEO-002) & CP-SEO-023 Manifest/Icon completeness
  if (!foundAnyJsonLd && !changedOnly && anchorFile) {
    push(
      makeFinding({
        ruleId: 'CP-GEO-002',
        severity: 'medium',
        category: 'geo',
        title: 'Missing Schema.org JSON-LD (`application/ld+json`) structured entity markup',
        body: 'No `schema.org` JSON-LD block (`Organization`, `SoftwareApplication`, `Product`, `FAQPage`, or `Article`) was found in inspected pages. AI engines rely heavily on JSON-LD for canonical entity disambiguation.',
        file: anchorFile,
        line: 1,
        recommendation:
          'Embed valid `<script type="application/ld+json">` describing your SoftwareApplication / Organization / FAQPage.',
        patchSuggestion: `<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"${framework.brandName}"}</script>`
      })
    );
  }

  if (!changedOnly && anchorFile && (!manifestRel || !faviconRel || !ogImageRel)) {
    const assetPrefix = framework.publicDir === '.' ? '' : `${framework.publicDir}/`;
    const missingAssets = [
      !manifestRel ? 'Web App Manifest (`manifest.webmanifest`)' : '',
      !faviconRel ? '`favicon` / `icon`' : '',
      !ogImageRel ? 'default `opengraph-image`' : ''
    ].filter(Boolean);
    if (missingAssets.length >= 2) {
      push(
        makeFinding({
          ruleId: 'CP-SEO-023',
          severity: 'low',
          category: 'seo',
          title: `Missing brand discovery assets: ${missingAssets.join(', ')}`,
          body: `Repository is missing ${missingAssets.join(', ')}, weakening mobile SERP favicons, PWA metadata, and default social link previews.`,
          file: anchorFile,
          line: 1,
          recommendation: `Add \`${assetPrefix}manifest.webmanifest\`, \`${assetPrefix}favicon.svg\` (or \`favicon.ico\`), \`${assetPrefix}apple-touch-icon.png\`, and a 1200×630 \`${assetPrefix}og-image.png\`.`
        })
      );
    }
  }

  // 5. Compute Quantitative 6-Dimension GEO Breakdown (0-100 each)
  const allowedSearchBots = aiBotPolicyMatrix.filter(
    (b) => b.role === 'search_citation' && b.status !== 'Blocked'
  ).length;
  const denomRoutes = Math.max(1, publicRoutesCount);
  const geoBreakdown: GeoDimensionBreakdown = {
    aiCrawlerAccess: Math.round((allowedSearchBots / AI_SEARCH_CITATION_BOTS.length) * (robotsRel ? 100 : 80)),
    ssrReadability: Math.round((ssrPublicRoutesCount / denomRoutes) * 100),
    entityGraphClarity: foundAnyJsonLd
      ? Math.min(100, 65 + Math.min(35, validJsonLdEntities * 18) + (llmsRel ? 15 : 0))
      : llmsRel
        ? 45
        : 15,
    answerCapsuleStructure: Math.min(100, Math.round((answerCapsuleRoutesCount / denomRoutes) * 100)),
    quantitativeProofDensity: Math.min(100, Math.round((quantProofRoutesCount / denomRoutes) * 100)),
    eeatAndFreshness: Math.min(100, Math.round((eeatRoutesCount / denomRoutes) * 100))
  };

  // 6. Real Structured AI Citability & Entity Disambiguation Synthesis (zero wasted dummy tokens!)
  const brandFallback = firstPublicPreview?.brandName || path.basename(repoPath) || 'Project';
  let citabilitySynthesis: AiCitabilitySynthesis = {
    entityClarityScore: Math.round((geoBreakdown.entityGraphClarity + geoBreakdown.ssrReadability) / 2),
    howAiDescribesBrand: firstPublicPreview?.description
      ? `${firstPublicPreview.title} — ${firstPublicPreview.description}`
      : `${brandFallback} web application (${routeMatrix.filter((r) => !r.isPrivate).length} public route(s) discovered).`,
    missingEntityFacts: [
      !llmsRel ? 'Authoritative `/llms.txt` product summary & canonical URL directory' : '',
      !foundAnyJsonLd ? 'Schema.org `@graph` (`Organization` + `SoftwareApplication`/`Product` + `sameAs`)' : '',
      answerCapsuleRoutesCount === 0 ? 'Answer-first FAQ / comparison table for direct LLM quotation' : '',
      eeatRoutesCount === 0 ? 'Explicit author / `dateModified` freshness signals' : ''
    ].filter(Boolean),
    recommendedFaqQuestions: [
      `What problem does ${brandFallback} solve and who is it built for?`,
      `How does ${brandFallback} compare to traditional alternatives on speed, security, or pricing?`,
      `How do developers or teams get started with ${brandFallback} in under 5 minutes?`
    ],
    tailoredLlmsTxtSummary: `# ${firstPublicPreview?.title || brandFallback}\n> ${firstPublicPreview?.description || 'Authoritative product overview and documentation index.'}`,
    synthesizedByAi: false
  };

  if (aiClient?.isConfigured() && !changedOnly && inspectedList.length > 0) {
    onProgress?.(82, 'Running BYOK AI Entity Disambiguation & Citability synthesis...');
    try {
      const sampleFile = inspectedList.find((f) => !isPrivateOrAppRoute(f)) ?? inspectedList[0]!;
      const sampleText = await fs.readFile(path.join(repoPath, sampleFile), 'utf8').catch(() => '');
      const readmeText = await fs.readFile(path.join(repoPath, 'README.md'), 'utf8').catch(() => '');
      const contextPayload = maskSecrets(
        `Routes: ${routeMatrix
          .filter((r) => !r.isPrivate)
          .slice(0, 12)
          .map((r) => `${r.route} (${r.title})`)
          .join(', ')}\n\nSample Page (${sampleFile}):\n${sampleText.slice(0, 2000)}\n\nREADME:\n${readmeText.slice(0, 1200)}`
      );
      if (contextPayload.trim()) {
        const aiRes = await aiClient.complete({
          systemPrompt:
            'You are a Principal Generative Engine Optimization (GEO) & Entity Search Architect. Analyze the repository web routes and copy, and return ONLY valid JSON: { "entityClarityScore": 0-100, "howAiDescribesBrand": "2-sentence factual summary an AI answer engine would generate today", "missingEntityFacts": ["up to 4 concrete missing facts hindering citation"], "recommendedFaqQuestions": ["3 high-intent buyer/developer questions to answer on the site"], "tailoredLlmsTxtSummary": "# Brand\\n> Crisp 1-sentence authoritative summary" }',
          userPrompt: contextPayload,
          maxOutputTokens: 420,
          temperature: 0.15,
          jsonMode: true
        });
        const cleaned = aiRes.text.trim().replace(/^```(?:json)?\s*/i, '').replace(/```\s*$/i, '').trim();
        const start = cleaned.indexOf('{');
        const end = cleaned.lastIndexOf('}');
        if (start >= 0 && end > start) {
          const parsed = parseRepairedJson<Partial<AiCitabilitySynthesis>>(cleaned.slice(start, end + 1));
          if (typeof parsed.howAiDescribesBrand === 'string' && parsed.howAiDescribesBrand.trim()) {
            citabilitySynthesis = {
              entityClarityScore: Math.max(
                0,
                Math.min(100, Number(parsed.entityClarityScore ?? citabilitySynthesis.entityClarityScore))
              ),
              howAiDescribesBrand: parsed.howAiDescribesBrand.trim(),
              missingEntityFacts: Array.isArray(parsed.missingEntityFacts)
                ? parsed.missingEntityFacts.map(String).slice(0, 5)
                : citabilitySynthesis.missingEntityFacts,
              recommendedFaqQuestions: Array.isArray(parsed.recommendedFaqQuestions)
                ? parsed.recommendedFaqQuestions.map(String).slice(0, 4)
                : citabilitySynthesis.recommendedFaqQuestions,
              tailoredLlmsTxtSummary:
                typeof parsed.tailoredLlmsTxtSummary === 'string' && parsed.tailoredLlmsTxtSummary.trim()
                  ? parsed.tailoredLlmsTxtSummary.trim()
                  : citabilitySynthesis.tailoredLlmsTxtSummary,
              synthesizedByAi: true
            };
          }
        }
      }
    } catch {
      // Deterministic SEO/GEO results & fallback synthesis remain 100% authoritative
    }
  }

  const { seoScore, geoScore } = computeSeoGeoScores(findings);
  onProgress?.(95, `SEO Score: ${seoScore}/100 · GEO AI Visibility Score: ${geoScore}/100`);

  return {
    findings,
    diagnostics,
    seoScore,
    geoScore,
    checkedFiles: inspectedList.length,
    routeMatrix,
    aiBotPolicyMatrix,
    geoBreakdown,
    citabilitySynthesis,
    ...(firstPublicPreview ? { previewCard: firstPublicPreview } : {})
  };
}

export interface GeneratedSeoGeoAssets {
  siteName: string;
  baseUrl: string;
  discoveredRoutes: string[];
  robotsTxt: string;
  robotsTxtSearchOnlyPreset: string;
  sitemapXml: string;
  nextSitemapTs: string;
  llmsTxt: string;
  llmsFullTxt: string;
  jsonLdSnippet: string;
}

/**
 * Generates tailored `robots.txt` (both Open + Search-vs-Training Preset), `sitemap.xml` / `app/sitemap.ts`,
 * `llms.txt` & `llms-full.txt`, and Schema.org `@graph` JSON-LD using REAL discovered routes and headings in the repo.
 */
export async function generateSeoGeoAssetsForRepo(
  repoPath: string,
  siteUrl = 'https://example.com',
  opts?: { allowSearchBlockTraining?: boolean }
): Promise<GeneratedSeoGeoAssets> {
  let siteName = path.basename(repoPath) || 'Web App';
  let description = 'Software application built for reliability, speed, and AI search visibility.';
  let repoUrl = '';
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(repoPath, 'package.json'), 'utf8')) as {
      name?: string;
      description?: string;
      homepage?: string;
      repository?: string | { url?: string };
    };
    if (pkg.name) siteName = pkg.name.replace(/^@[^/]+\//, '');
    if (pkg.description) description = pkg.description;
    if (pkg.homepage && /^https?:\/\//i.test(pkg.homepage) && siteUrl === 'https://example.com') {
      siteUrl = trimTrailingSlashes(pkg.homepage);
    }
    const rawRepo = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url || '';
    if (rawRepo) {
      repoUrl = rawRepo.replace(/^git\+/, '').replace(/\.git$/, '');
    }
  } catch {
    // Fallback defaults
  }

  // Discover real public routes and headings from the codebase
  const repoFiles = await walkRepoFiles(repoPath, 1500);
  const pageFiles = repoFiles.filter(
    (f) =>
      !isPrivateOrAppRoute(f) &&
      !/(?:__tests__|tests?|e2e|fixtures?|\.test\.|\.spec\.|\.stories\.)/i.test(f) &&
      (/(?:^|\/)(?:app|src\/app)\/.*page\.(?:tsx|jsx|astro|svelte|vue)$/i.test(f) ||
        /(?:^|\/)(?:pages|src\/pages)\/(?!_|api\/).+\.(?:tsx|jsx|astro|svelte|vue)$/i.test(f) ||
        /(?:^|\/)(?:public\/)?index\.html$/i.test(f) ||
        /^[^/]+\.html$/i.test(f))
  );

  const routeDescriptions = new Map<string, string>();
  const faqEntries: Array<{ q: string; a: string }> = [];
  routeDescriptions.set('/', 'Primary overview and core capabilities');

  for (const pf of pageFiles.slice(0, 40)) {
    const route = inferRouteFromRelPath(pf).replace(/\/+$/, '') || '/';
    if (route.includes('[')) continue; // skip unresolved dynamic param placeholders in static XML sitemap
    const content = await fs.readFile(path.join(repoPath, pf), 'utf8').catch(() => '');
    const t = extractTitleSample(content) || extractPrimaryH1(content);
    const d = extractDescSample(content);
    if (route === '/' && t && siteName === path.basename(repoPath)) {
      siteName = t.split(/[—|-]/)[0]?.trim() || siteName;
    }
    if (route === '/' && d && description.startsWith('Software application built')) {
      description = d;
    }
    routeDescriptions.set(route, d || t || `Public ${route.slice(1) || 'home'} page`);

    for (const qm of content.matchAll(/<h[23][^>]*>([^<]{10,90}\?)<\/h[23]>\s*<p[^>]*>([^<]{15,240})<\/p>/gi)) {
      if (faqEntries.length < 5) {
        faqEntries.push({ q: qm[1]!.trim(), a: qm[2]!.trim() });
      }
    }
  }

  // Also check README headings for llms-full.txt enrichment
  const readmeRaw = await fs.readFile(path.join(repoPath, 'README.md'), 'utf8').catch(() => '');
  const readmeSections = readmeRaw
    ? readmeRaw
        .split(/\r?\n/)
        .filter((l) => /^##\s+/.test(l))
        .slice(0, 8)
        .map((l) => l.replace(/^##\s+/, '').trim())
    : [];

  const discoveredRoutes = Array.from(routeDescriptions.keys()).sort((a, b) =>
    a === '/' ? -1 : b === '/' ? 1 : a.localeCompare(b)
  );

  const cleanBase = trimTrailingSlashes(siteUrl);
  const openRobotsTxt = [
    'User-agent: *',
    'Allow: /',
    'Disallow: /api/',
    'Disallow: /admin/',
    'Disallow: /dashboard/',
    '',
    'User-agent: OAI-SearchBot',
    'Allow: /',
    '',
    'User-agent: ChatGPT-User',
    'Allow: /',
    '',
    'User-agent: GPTBot',
    'Allow: /',
    '',
    'User-agent: Claude-SearchBot',
    'Allow: /',
    '',
    'User-agent: ClaudeBot',
    'Allow: /',
    '',
    'User-agent: PerplexityBot',
    'Allow: /',
    '',
    'User-agent: Google-Extended',
    'Allow: /',
    '',
    `Sitemap: ${cleanBase}/sitemap.xml`
  ].join('\n');

  const robotsTxtSearchOnlyPreset = buildSearchVsTrainingRobotsPreset(cleanBase);
  const robotsTxt = opts?.allowSearchBlockTraining ? robotsTxtSearchOnlyPreset : openRobotsTxt;

  const today = new Date().toISOString().slice(0, 10);
  const sitemapXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...discoveredRoutes.map((r) => {
      const loc = r === '/' ? `${cleanBase}/` : `${cleanBase}${r}`;
      const prio = r === '/' ? '1.0' : r.split('/').length <= 2 ? '0.8' : '0.6';
      return `  <url><loc>${loc}</loc><lastmod>${today}</lastmod><priority>${prio}</priority></url>`;
    }),
    '</urlset>'
  ].join('\n');

  const nextSitemapTs = [
    "import type { MetadataRoute } from 'next';",
    '',
    'export default function sitemap(): MetadataRoute.Sitemap {',
    `  const base = process.env.NEXT_PUBLIC_SITE_URL || '${cleanBase}';`,
    '  const now = new Date();',
    '  return [',
    ...discoveredRoutes.map((r) => {
      const prio = r === '/' ? '1.0' : r.split('/').length <= 2 ? '0.8' : '0.6';
      return `    { url: \`\${base}${r === '/' ? '' : r}\`, lastModified: now, changeFrequency: 'weekly', priority: ${prio} },`;
    }),
    '  ];',
    '}'
  ].join('\n');

  const llmsTxt = [
    `# ${siteName}`,
    `> ${description}`,
    '',
    '## Core Pages',
    ...discoveredRoutes.map((r) => {
      const loc = r === '/' ? `${cleanBase}/` : `${cleanBase}${r}`;
      const label = r === '/' ? 'Home' : r.slice(1).replace(/[-/]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
      return `- [${label}](${loc}): ${routeDescriptions.get(r) || label}`;
    }),
    ...(readmeSections.length > 0
      ? ['', '## Key Capabilities', ...readmeSections.map((s) => `- ${s}`)]
      : [])
  ].join('\n');

  const llmsFullTxt = [
    llmsTxt,
    '',
    '## Extended Architecture & Product Reference',
    readmeRaw ? maskSecrets(readmeRaw.slice(0, 6000).trim()) : `${siteName} — ${description}`
  ].join('\n');

  const graphEntities: Array<Record<string, unknown>> = [
    {
      '@type': 'Organization',
      name: siteName,
      url: cleanBase,
      ...(repoUrl && /^https?:\/\//i.test(repoUrl) ? { sameAs: [repoUrl] } : {})
    },
    {
      '@type': 'WebSite',
      name: siteName,
      url: cleanBase,
      description
    },
    {
      '@type': 'SoftwareApplication',
      name: siteName,
      url: cleanBase,
      description,
      applicationCategory: 'DeveloperApplication',
      operatingSystem: 'Web, Windows, macOS, Linux'
    }
  ];
  if (faqEntries.length > 0) {
    graphEntities.push({
      '@type': 'FAQPage',
      mainEntity: faqEntries.map((f) => ({
        '@type': 'Question',
        name: f.q,
        acceptedAnswer: { '@type': 'Answer', text: f.a }
      }))
    });
  }

  const jsonLdObj = {
    '@context': 'https://schema.org',
    '@graph': graphEntities
  };
  const jsonLdSnippet = `<script type="application/ld+json">\n${JSON.stringify(jsonLdObj, null, 2)}\n</script>`;

  return {
    siteName,
    baseUrl: cleanBase,
    discoveredRoutes,
    robotsTxt,
    robotsTxtSearchOnlyPreset,
    sitemapXml,
    nextSitemapTs,
    llmsTxt,
    llmsFullTxt,
    jsonLdSnippet
  };
}
