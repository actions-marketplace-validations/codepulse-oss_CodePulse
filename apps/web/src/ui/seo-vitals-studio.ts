import { api, showToast, withButtonLoading } from './api';
import { safeConfirmDialog } from './modal-manager';
import { logToRunnerTerminal } from './terminal-runner';
import { escapeHtml, state } from './types';

interface VitalsCardData {
  viewport: 'desktop' | 'mobile';
  lcpMs: number | null;
  lcpRating: string;
  lcpElement?: string;
  lcpUrl?: string;
  clsScore: number | null;
  clsRating: string;
  inpOrTbtMs: number | null;
  inpRating: string;
  fcpMs: number | null;
  fcpRating: string;
  ttfbMs: number | null;
  ttfbRating: string;
  vitalsScore: number;
  domNodeCount: number;
  maxDomDepth: number;
  renderBlockingCount: number;
  oversizedImagesCount: number;
  payload: { totalKb: number; jsKb: number; cssKb: number; imagesKb: number; fontsKb: number; htmlKb: number };
  compressionHeader: string;
  cacheControlHeader: string;
}

interface AiBotMatrixRow {
  bot: string;
  role?: 'search_citation' | 'training_scraper';
  status: string;
}

interface LiveSeoGeoResponse {
  runId?: string;
  url: string;
  reachable: boolean;
  httpStatus?: number;
  redirectChain?: Array<{ url: string; status: number }>;
  hydratedTitle: string;
  metaDescription: string;
  canonicalUrl?: string;
  canonicalStatus?: string;
  hreflangs?: Array<{ lang: string; href: string }>;
  headingTree?: Array<{ level: number; text: string }>;
  socialCard?: { ogTitle: string; ogDescription: string; ogImage: string; twitterCard: string };
  securityHeaders?: { hsts: string; csp: string; xContentTypeOptions: string; xRobotsTag: string };
  robotsTxt?: { present: boolean; url: string; aiBotMatrix: AiBotMatrixRow[] };
  sitemap?: {
    present: boolean;
    url: string;
    validXml: boolean;
    urlCount: number;
    sampledPages: Array<{ url: string; status: number; title: string; loadMs: number }>;
  };
  llmsTxt?: {
    present: boolean;
    length: number;
    fullPresent: boolean;
    generatedLlmsTxt: string;
    generatedJsonLd: string;
  };
  jsonLdCount: number;
  jsonLdTypes?: string[];
  ssrTextLength: number;
  hydratedTextLength?: number;
  ssrVsHydratedDeltaPercent?: number;
  eeatScore?: number;
  desktopVitals?: VitalsCardData;
  mobileVitals?: VitalsCardData;
  vitalsScore?: number;
  geoScore?: number;
  a11yScore: number;
  liveSeoScore: number;
  axeUsed?: boolean;
  brokenInternalLinks?: Array<{ url: string; status: number }>;
  domainIntel?: {
    skippedReason?: string;
    domain: string;
    dns?: { hasSpf: boolean; hasDmarc: boolean; hasCaa: boolean; hasIpv6: boolean; caaCount: number };
    rdap?: {
      registeredAt?: string;
      expiresAt?: string;
      ageDays?: number;
      daysUntilExpiry?: number;
      expiringSoon: boolean;
      registrar?: string;
    };
    w3c?: { checked: boolean; errorCount: number; warningCount: number };
  };
  findings: Array<{
    severity: string;
    category: string;
    rule_id?: string;
    title: string;
    body: string;
    recommendation: string;
    file?: string;
    line_start?: number;
  }>;
  passiveDast?: {
    checked: boolean;
    securityHeadersMissing: string[];
    cookieIssues: string[];
    exposedEndpoints: string[];
    corsMisconfigured: boolean;
    vulnerableClientLibs: Array<{ library: string; detectedVersion: string; minSafeVersion: string; advisory: string }>;
    skippedReason?: string;
  };
  error?: string;
}

interface RouteMetadataRowUi {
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

interface GeoBreakdownUi {
  aiCrawlerAccess: number;
  ssrReadability: number;
  entityGraphClarity: number;
  answerCapsuleStructure: number;
  quantitativeProofDensity: number;
  eeatAndFreshness: number;
}

interface AiCitabilitySynthesisUi {
  entityClarityScore: number;
  howAiDescribesBrand: string;
  missingEntityFacts: string[];
  recommendedFaqQuestions: string[];
  tailoredLlmsTxtSummary: string;
  synthesizedByAi: boolean;
}

interface CodeSeoGeoAssetsUi {
  siteName?: string;
  baseUrl?: string;
  discoveredRoutes?: string[];
  robotsTxt: string;
  robotsTxtSearchOnlyPreset?: string;
  sitemapXml: string;
  nextSitemapTs?: string;
  llmsTxt: string;
  llmsFullTxt?: string;
  jsonLdSnippet: string;
}

interface CodeSeoGeoSnapshot {
  runId?: string;
  seoScore: number;
  geoScore: number;
  checkedFiles: number;
  findings: Array<{
    severity: string;
    category: string;
    rule_id?: string;
    file: string;
    line_start: number;
    title: string;
    body: string;
    recommendation: string;
    patch_suggestion?: string;
  }>;
  routeMatrix?: RouteMetadataRowUi[];
  aiBotPolicyMatrix?: AiBotMatrixRow[];
  geoBreakdown?: GeoBreakdownUi;
  citabilitySynthesis?: AiCitabilitySynthesisUi;
  previewCard?: {
    url: string;
    title: string;
    description: string;
    ogTitle: string;
    ogDescription: string;
    ogImage: string;
    brandName: string;
  };
  assets?: CodeSeoGeoAssetsUi;
}

let activeSeoSubMode: 'live' | 'code' | 'history' = 'live';
let lastLiveRunId: string | null = null;
let lastGeneratedSnippets: Record<string, string> = {};
let lastCodeSeoSnapshot: CodeSeoGeoSnapshot | null = null;
let codeSeoFilterCategory: 'all' | 'seo' | 'geo' | 'cwv' = 'all';
let useSearchOnlyRobotsPreset = false;

function ratingPill(rating: string): string {
  const cls = rating === 'good' ? 'pill-ok' : rating === 'needs-improvement' ? 'pill-warn' : 'pill-danger';
  const lbl = rating === 'good' ? 'Good' : rating === 'needs-improvement' ? 'Needs Work' : 'Poor';
  return `<span class="pill ${cls}">${lbl}</span>`;
}

function buildSeoFixPromptText(f: {
  rule_id?: string;
  severity: string;
  category: string;
  file?: string;
  line_start?: number;
  title: string;
  body: string;
  recommendation: string;
  patch_suggestion?: string;
}): string {
  return [
    `Fix this ${f.severity.toUpperCase()} ${f.category.toUpperCase()} issue (${f.rule_id || 'CodePulse SEO/GEO'}):`,
    f.file ? `- Location: ${f.file}${f.line_start ? `:${f.line_start}` : ''}` : '',
    `- Issue: ${f.title}`,
    `- Details: ${f.body}`,
    `- Required Remediation: ${f.recommendation}`,
    f.patch_suggestion ? `- Suggested Patch:\n${f.patch_suggestion}` : ''
  ]
    .filter(Boolean)
    .join('\n');
}

export function copySeoFindingFixPrompt(idx: number, source: 'code' | 'live' = 'code'): void {
  const item =
    source === 'code'
      ? lastCodeSeoSnapshot?.findings[idx]
      : lastLiveFindingsCache[idx];
  if (!item) return void showToast('err', 'Finding not found.');
  void navigator.clipboard.writeText(buildSeoFixPromptText(item));
  showToast('ok', 'Copied AI Fix Prompt to clipboard.');
}

let lastLiveFindingsCache: LiveSeoGeoResponse['findings'] = [];

function renderVisualPreviewStrip(params: {
  url: string;
  title: string;
  description: string;
  ogTitle?: string;
  ogDescription?: string;
  ogImage?: string;
  aiSummary?: string;
  entityClarityScore?: number;
  missingFacts?: string[];
  faqSuggestions?: string[];
}): string {
  const titleLen = params.title.length;
  const descLen = params.description.length;
  const displayTitle = titleLen > 60 ? `${params.title.slice(0, 58)}…` : params.title;
  const displayDesc = descLen > 160 ? `${params.description.slice(0, 158)}…` : params.description;
  const titleBadgeCls = titleLen >= 25 && titleLen <= 60 ? 'pill-ok' : 'pill-warn';
  const descBadgeCls = descLen >= 70 && descLen <= 160 ? 'pill-ok' : 'pill-warn';

  return `
    <div class="seo-preview-strip" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px">
      <div class="card form-stack" data-testid="seo-serp-preview">
        <div class="card-header">
          <strong>Google SERP Snippet Preview</strong>
          <span class="row-gap">
            <span class="pill ${titleBadgeCls}" title="Optimal title: 30–60 chars">T: ${titleLen}c</span>
            <span class="pill ${descBadgeCls}" title="Optimal description: 110–160 chars">D: ${descLen}c</span>
          </span>
        </div>
        <div style="background:var(--surface-2);padding:10px;border-radius:8px;border:1px solid var(--border)">
          <div class="muted mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(params.url)}</div>
          <div style="color:#58a6ff;font-weight:600;font-size:14px;margin-top:2px;line-height:1.3">${escapeHtml(displayTitle || '(Missing <title>)')}</div>
          <div class="muted" style="font-size:12px;margin-top:4px;line-height:1.4">${escapeHtml(displayDesc || '(Missing meta description)')}</div>
        </div>
      </div>

      <div class="card form-stack" data-testid="seo-social-preview">
        <div class="card-header">
          <strong>Social OpenGraph / X Card Preview</strong>
          <span class="pill ${params.ogImage ? 'pill-ok' : 'pill-warn'}">${params.ogImage ? 'OG Image Set' : 'No og:image'}</span>
        </div>
        <div style="background:var(--surface-2);padding:10px;border-radius:8px;border:1px solid var(--border)">
          <div class="mono muted" style="font-size:10.5px;padding:8px;border-radius:6px;background:var(--bg);margin-bottom:6px;text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
            ${params.ogImage ? `1200×630 Image: ${escapeHtml(params.ogImage)}` : 'Missing 1200×630 og:image / opengraph-image'}
          </div>
          <strong style="font-size:13px;display:block">${escapeHtml((params.ogTitle || params.title || '(no og:title)').slice(0, 70))}</strong>
          <div class="muted" style="font-size:11.5px;margin-top:2px">${escapeHtml((params.ogDescription || params.description || '(no og:description)').slice(0, 130))}</div>
        </div>
      </div>

      <div class="card form-stack" data-testid="seo-ai-citation-preview">
        <div class="card-header">
          <strong>AI Answer Engine Citation Preview</strong>
          ${
            params.entityClarityScore !== undefined
              ? `<span class="pill ${params.entityClarityScore >= 75 ? 'pill-ok' : params.entityClarityScore >= 50 ? 'pill-warn' : 'pill-danger'}">Clarity ${params.entityClarityScore}/100</span>`
              : `<span class="pill pill-accent">GEO / AEO</span>`
          }
        </div>
        <div style="background:var(--surface-2);padding:10px;border-radius:8px;border:1px solid var(--border);font-size:12px">
          <div>${escapeHtml(params.aiSummary || `${params.title} — ${params.description}`)}</div>
          ${
            params.missingFacts && params.missingFacts.length > 0
              ? `<div class="muted" style="margin-top:6px;font-size:11px"><strong>Missing Entity Signals:</strong> ${escapeHtml(params.missingFacts.slice(0, 2).join(' · '))}</div>`
              : '<div style="margin-top:6px;font-size:11px;color:var(--green)">Canonical entity signals ready for ChatGPT / Perplexity / Claude citation.</div>'
          }
        </div>
      </div>
    </div>`;
}

function renderAiBotSplitMatrix(bots: AiBotMatrixRow[]): string {
  if (!bots || bots.length === 0) return '';
  const searchBots = bots.filter((b) => b.role === 'search_citation' || (!b.role && /Search|User|Perplexity|Extended|Assist|YouBot/i.test(b.bot)));
  const trainingBots = bots.filter((b) => !searchBots.includes(b));
  const pillFor = (b: AiBotMatrixRow) =>
    `<span class="pill ${b.status === 'Allowed' ? 'pill-ok' : b.status === 'Blocked' ? 'pill-danger' : 'pill-muted'}">${escapeHtml(b.bot)}: ${escapeHtml(b.status)}</span>`;

  return `
    <div class="form-stack" style="gap:6px">
      <div>
        <div class="muted" style="font-size:11px;margin-bottom:4px"><strong>Real-Time AI Search Citation Bots (${searchBots.length})</strong> — Keep Allowed for live brand citations</div>
        <div class="row-gap" style="flex-wrap:wrap">${searchBots.map(pillFor).join('')}</div>
      </div>
      ${
        trainingBots.length > 0
          ? `<div>
              <div class="muted" style="font-size:11px;margin-bottom:4px"><strong>Foundation-Model Training Scrapers (${trainingBots.length})</strong> — Safe to block without losing search visibility</div>
              <div class="row-gap" style="flex-wrap:wrap">${trainingBots.map(pillFor).join('')}</div>
            </div>`
          : ''
      }
    </div>`;
}

function renderVitalsCard(v?: VitalsCardData): string {
  if (!v) return '';
  const title = v.viewport === 'desktop' ? 'Desktop Core Web Vitals (1440×900)' : 'Mobile Core Web Vitals (390×844)';
  return `
    <div class="card form-stack">
      <div class="card-header">
        <strong>${title}</strong>
        <span class="pill ${v.vitalsScore >= 85 ? 'pill-ok' : v.vitalsScore >= 60 ? 'pill-warn' : 'pill-danger'}">Vitals ${v.vitalsScore}/100</span>
      </div>
      <div class="vitals-grid">
        <div class="vital-chip"><span class="muted">LCP</span><strong>${v.lcpMs ?? '-'}ms</strong>${ratingPill(v.lcpRating)}</div>
        <div class="vital-chip"><span class="muted">CLS</span><strong>${v.clsScore ?? 0}</strong>${ratingPill(v.clsRating)}</div>
        <div class="vital-chip"><span class="muted">INP / TBT</span><strong>${v.inpOrTbtMs ?? 0}ms</strong>${ratingPill(v.inpRating)}</div>
        <div class="vital-chip"><span class="muted">FCP</span><strong>${v.fcpMs ?? '-'}ms</strong>${ratingPill(v.fcpRating)}</div>
        <div class="vital-chip"><span class="muted">TTFB</span><strong>${v.ttfbMs ?? '-'}ms</strong>${ratingPill(v.ttfbRating)}</div>
      </div>
      <div class="muted mono" style="font-size:11px">
        DOM: ${v.domNodeCount} nodes (depth ${v.maxDomDepth}) · Blocking: ${v.renderBlockingCount} · Oversized Imgs: ${v.oversizedImagesCount}<br/>
        Payload ${v.payload.totalKb}KB (JS ${v.payload.jsKb}KB · CSS ${v.payload.cssKb}KB · Img ${v.payload.imagesKb}KB · Font ${v.payload.fontsKb}KB · HTML ${v.payload.htmlKb}KB)<br/>
        Encoding: ${escapeHtml(v.compressionHeader)} · Cache: ${escapeHtml(v.cacheControlHeader)}
        ${v.lcpElement ? `<br/>LCP Element: <code>${escapeHtml(v.lcpElement)}</code>` : ''}
      </div>
    </div>`;
}

let seoShellInitialized = false;
export function renderSeoVitalsStudioShell(): void {
  const root = document.getElementById('seoVitalsStudioRoot');
  if (!root || (seoShellInitialized && root.innerHTML.trim().length > 0)) return;
  seoShellInitialized = true;
  root.innerHTML = `
    <div class="card form-stack">
      <div class="card-header">
        <strong>SEO, GEO AI Visibility &amp; Core Web Vitals Studio</strong>
        <div class="row-gap">
          <button type="button" class="btn btn-xs btn-primary seo-sub-btn" data-seomode="live" onclick="setSeoStudioSubMode('live')" data-tip="Inspect a live local or deployed URL for SEO, GEO AI signals, and Web Vitals">Live Website URL &amp; Vitals</button>
          <button type="button" class="btn btn-xs btn-ghost seo-sub-btn" data-seomode="code" onclick="setSeoStudioSubMode('code')" data-tip="Scan HTML/JSX/Next.js/Astro/Vue/Svelte source files inside the active repository">Codebase SEO &amp; GEO</button>
          <button type="button" class="btn btn-xs btn-ghost seo-sub-btn" data-seomode="history" onclick="setSeoStudioSubMode('history')" data-tip="Browse previously saved website SEO and Web Vitals reports">Saved History</button>
        </div>
      </div>

      <div id="seoPaneLive" class="form-stack">
        <div class="row-gap">
          <input type="url" id="seoLiveUrlInput" placeholder="https://example.com or http://localhost:3000 (works with ZERO repo!)" style="flex:1;min-width:240px" />
          <label class="toggle-pill" data-tip="Also crawl up to 5 pages listed in sitemap.xml"><input type="checkbox" id="seoCrawlSitemapChk" /> <span>Crawl Sitemap (Top 5 Pages)</span></label>
          <label class="toggle-pill" data-tip="Validate rendered HTML against W3C markup rules"><input type="checkbox" id="seoW3cValidatorChk" /> <span>W3C HTML5 Check</span></label>
          <label class="toggle-pill" data-tip="Check HTTP security headers, cookies, CORS, and outdated client JS libraries"><input type="checkbox" id="seoPassiveDastChk" checked /> <span>Passive DAST &amp; JS Libs</span></label>
          <button type="button" id="runLiveSeoBtn" class="btn btn-sm btn-primary" onclick="runLiveSeoVitalsStudioUi(this)" data-tip="Launch headless browser to audit Desktop &amp; Mobile Web Vitals, SEO, and AI visibility">Scan URL &amp; Desktop/Mobile Vitals</button>
          <button type="button" id="exportSeoHtmlBtn" class="btn btn-sm btn-secondary hidden" onclick="exportLastSeoHtmlReport()" data-tip="Open or save an interactive HTML report of this live site audit">Export Interactive HTML</button>
        </div>
        <div id="seoLiveOutput" class="form-stack">
          <div class="muted">Enter any public website or localhost dev URL to inspect Desktop (1440×900) &amp; Mobile (390×844) Core Web Vitals (LCP, CLS, INP/TBT, FCP, TTFB), 16-bot Search-vs-Training AI crawler policy, SSR vs Hydrated JS delta, and JSON-LD/GEO signals.</div>
        </div>
      </div>

      <div id="seoPaneCode" class="form-stack hidden">
        <div class="row-gap" style="flex-wrap:wrap">
          <button type="button" id="runCodeSeoBtn" class="btn btn-sm btn-primary" onclick="runCodeSeoGeoStudioUi(this)" data-tip="Scan workspace layouts, routes, metadata, Schema.org JSON-LD, llms.txt &amp; AI crawler policies">Run Source Code SEO &amp; GEO Audit</button>
          <input type="url" id="seoCodeSiteUrlInput" placeholder="Production origin (optional, e.g. https://yourdomain.com)" style="min-width:240px;flex:1;max-width:340px" />
          <label class="toggle-pill" data-tip="Allow OAI-SearchBot / PerplexityBot / Claude-SearchBot while blocking bulk training scrapers (CCBot, Bytespider, GPTBot)">
            <input type="checkbox" id="seoSearchOnlyRobotsChk" onchange="toggleSeoRobotsPresetUi(this.checked)" />
            <span>Allow AI Search · Block Bulk Training</span>
          </label>
        </div>
        <div id="seoCodeOutput" class="form-stack">
          <div class="muted">Click "Run Source Code SEO &amp; GEO Audit" to inspect route metadata inheritance, 16-bot AI crawler matrix, Schema.org JSON-LD, <code>llms.txt</code>, and visual SERP/Social/AI previews.</div>
        </div>
      </div>

      <div id="seoPaneHistory" class="form-stack hidden">
        <div id="seoHistoryOutput" class="list"></div>
      </div>
    </div>`;
  setSeoStudioSubMode(activeSeoSubMode);
}

export function setSeoStudioSubMode(mode: 'live' | 'code' | 'history'): void {
  activeSeoSubMode = mode;
  document.querySelectorAll<HTMLElement>('.seo-sub-btn').forEach((b) => {
    b.classList.toggle('btn-primary', b.dataset.seomode === mode);
    b.classList.toggle('btn-ghost', b.dataset.seomode !== mode);
  });
  document.getElementById('seoPaneLive')?.classList.toggle('hidden', mode !== 'live');
  document.getElementById('seoPaneCode')?.classList.toggle('hidden', mode !== 'code');
  document.getElementById('seoPaneHistory')?.classList.toggle('hidden', mode !== 'history');
  if (mode === 'history') void loadSeoGeoHistoryUi();
}

export function toggleSeoRobotsPresetUi(checked: boolean): void {
  useSearchOnlyRobotsPreset = checked;
  if (lastCodeSeoSnapshot?.assets) {
    lastGeneratedSnippets.robotsTxt =
      checked && lastCodeSeoSnapshot.assets.robotsTxtSearchOnlyPreset
        ? lastCodeSeoSnapshot.assets.robotsTxtSearchOnlyPreset
        : lastCodeSeoSnapshot.assets.robotsTxt;
  }
}

export function copySeoGeneratedSnippet(key: string): void {
  const txt = lastGeneratedSnippets[key] || '';
  if (!txt) {
    showToast('err', 'Run an audit first to generate snippet.');
    return;
  }
  void navigator.clipboard.writeText(txt);
  showToast('ok', `Copied ${key} to clipboard.`);
}

export async function writeSeoAssetsToRepoUi(btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) {
    return void showToast('err', 'Select a local repository first.');
  }
  const siteUrl = (document.getElementById('seoCodeSiteUrlInput') as HTMLInputElement | null)?.value.trim() || undefined;
  const okWrite = await safeConfirmDialog(
    `Write generated robots.txt, sitemap.xml, llms.txt, and llms-full.txt into the active repository${useSearchOnlyRobotsPreset ? ' (using Search-Allowed / Training-Blocked robots.txt policy)' : ''}?`,
    { title: 'Write SEO & GEO Assets', confirmText: 'Write Files' }
  );
  if (!okWrite) {
    return;
  }

  await withButtonLoading(btnEl, async () => {
    const attemptWrite = async (allowOverwrite: boolean) =>
      fetch('/api/seo-geo/write-assets', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(state.authToken ? { Authorization: `Bearer ${state.authToken}` } : {})
        },
        body: JSON.stringify({
          repoId: state.selectedRepoId,
          siteUrl,
          allowSearchBlockTraining: useSearchOnlyRobotsPreset,
          humanConfirmed: true,
          allowOverwrite
        })
      });

    let rawRes = await attemptWrite(false);
    let data = (await rawRes.json().catch(() => ({}))) as {
      ok?: boolean;
      writtenFiles?: string[];
      conflicts?: string[];
      errorCode?: string;
      error?: string;
    };

    if (rawRes.status === 409 && data.errorCode === 'OVERWRITE_CONFIRMATION_REQUIRED') {
      const okOverwrite = await safeConfirmDialog(
        `Existing file(s) found: ${(data.conflicts || []).join(', ')}. CodePulse will create a backup snapshot before replacing them. Overwrite now?`,
        { title: 'Overwrite Existing Files', confirmText: 'Overwrite', danger: true }
      );
      if (!okOverwrite) return;
      rawRes = await attemptWrite(true);
      data = (await rawRes.json().catch(() => ({}))) as typeof data;
    }

    if (!rawRes.ok || !data.ok) {
      return void showToast('err', data.error || 'Failed to write SEO/GEO assets.');
    }
    showToast('ok', `Wrote ${(data.writtenFiles || []).join(', ')} cleanly.`);
  });
}

export function exportLastSeoHtmlReport(): void {
  const runId = activeSeoSubMode === 'code' ? lastCodeSeoSnapshot?.runId || lastLiveRunId : lastLiveRunId;
  if (!runId) {
    showToast('err', 'Run an SEO/GEO audit first.');
    return;
  }
  window.open(`/api/seo-geo/runs/${encodeURIComponent(runId)}/export-html`, '_blank');
}

function renderLiveAuditResult(res: LiveSeoGeoResponse): void {
  const outEl = document.getElementById('seoLiveOutput');
  if (!outEl) return;
  lastLiveRunId = res.runId || lastLiveRunId;
  lastLiveFindingsCache = res.findings || [];
  lastGeneratedSnippets.liveLlms = res.llmsTxt?.generatedLlmsTxt || '';
  lastGeneratedSnippets.liveJsonLd = res.llmsTxt?.generatedJsonLd || '';
  const exportBtn = document.getElementById('exportSeoHtmlBtn');
  if (exportBtn) exportBtn.classList.toggle('hidden', !lastLiveRunId);

  const ssrPct = Math.max(0, 100 - (res.ssrVsHydratedDeltaPercent ?? 0));
  const headingRows = (res.headingTree || [])
    .slice(0, 14)
    .map((h) => `<div class="mono" style="padding-inline-start:${(h.level - 1) * 12}px">H${h.level}: ${escapeHtml(h.text)}</div>`)
    .join('');

  const sampledHtml = (res.sitemap?.sampledPages || []).length
    ? `<div class="card form-stack"><strong>Sampled Sitemap Pages (${res.sitemap!.sampledPages.length})</strong>${res
        .sitemap!.sampledPages.map(
          (p) => `<div class="list-item"><span class="mono">${escapeHtml(p.url)}</span> · HTTP ${p.status} · ${p.loadMs}ms · ${escapeHtml(p.title)}</div>`
        )
        .join('')}</div>`
    : '';

  const domainIntelHtml = res.domainIntel
    ? res.domainIntel.skippedReason
      ? `<div class="card muted mono">Domain Intel (${escapeHtml(res.domainIntel.domain)}): ${escapeHtml(res.domainIntel.skippedReason)}</div>`
      : `<div class="card form-stack">
          <div class="card-header">
            <strong>Domain DNS Security (Google DoH) &amp; RDAP Registration (${escapeHtml(res.domainIntel.domain)})</strong>
            ${
              res.domainIntel.rdap?.expiringSoon
                ? `<span class="pill pill-danger">EXPIRES IN ${res.domainIntel.rdap.daysUntilExpiry ?? '<30'}d!</span>`
                : `<span class="pill pill-ok">Domain Active</span>`
            }
          </div>
          <div class="row-gap">
            <span class="pill ${res.domainIntel.dns?.hasSpf ? 'pill-ok' : 'pill-warn'}">SPF: ${res.domainIntel.dns?.hasSpf ? 'Valid' : 'Missing'}</span>
            <span class="pill ${res.domainIntel.dns?.hasDmarc ? 'pill-ok' : 'pill-warn'}">DMARC: ${res.domainIntel.dns?.hasDmarc ? 'Valid' : 'Missing'}</span>
            <span class="pill ${res.domainIntel.dns?.hasCaa ? 'pill-ok' : 'pill-muted'}">CAA: ${res.domainIntel.dns?.hasCaa ? `${res.domainIntel.dns.caaCount} record(s)` : 'None'}</span>
            <span class="pill ${res.domainIntel.dns?.hasIpv6 ? 'pill-ok' : 'pill-muted'}">IPv6 AAAA: ${res.domainIntel.dns?.hasIpv6 ? 'Yes' : 'No'}</span>
            ${
              res.domainIntel.w3c?.checked
                ? `<span class="pill ${(res.domainIntel.w3c.errorCount ?? 0) === 0 ? 'pill-ok' : 'pill-warn'}">W3C HTML5: ${res.domainIntel.w3c.errorCount} err / ${res.domainIntel.w3c.warningCount} warn</span>`
                : ''
            }
          </div>
          ${
            res.domainIntel.rdap
              ? `<div class="muted mono" style="font-size:11px">Registrar: ${escapeHtml(res.domainIntel.rdap.registrar || 'unknown')} · Age: ${res.domainIntel.rdap.ageDays ?? '?'}d · Expires: ${escapeHtml(res.domainIntel.rdap.expiresAt || 'n/a')} (${res.domainIntel.rdap.daysUntilExpiry ?? '?'}d remaining)</div>`
              : ''
          }
        </div>`
    : '';

  const dastHtml = res.passiveDast
    ? res.passiveDast.skippedReason
      ? `<div class="card muted mono">Passive DAST: ${escapeHtml(res.passiveDast.skippedReason)}</div>`
      : `<div class="card form-stack">
          <div class="card-header">
            <strong>Passive DAST &amp; Client JS Library Hygiene (Read-Only GET/HEAD)</strong>
            <span class="pill ${res.passiveDast.exposedEndpoints.length || res.passiveDast.corsMisconfigured || res.passiveDast.vulnerableClientLibs.length ? 'pill-warn' : 'pill-ok'}">${res.passiveDast.securityHeadersMissing.length === 0 && !res.passiveDast.corsMisconfigured && res.passiveDast.vulnerableClientLibs.length === 0 ? 'Hardened' : 'Review Recommended'}</span>
          </div>
          <div class="row-gap">
            <span class="pill ${res.passiveDast.corsMisconfigured ? 'pill-danger' : 'pill-ok'}">CORS: ${res.passiveDast.corsMisconfigured ? 'Wildcard + Creds!' : 'Safe'}</span>
            <span class="pill ${res.passiveDast.cookieIssues.length ? 'pill-warn' : 'pill-ok'}">Cookies: ${res.passiveDast.cookieIssues.length ? `${res.passiveDast.cookieIssues.length} flag(s)` : 'Hardened'}</span>
            <span class="pill ${res.passiveDast.exposedEndpoints.length ? 'pill-danger' : 'pill-ok'}">Sensitive Files: ${res.passiveDast.exposedEndpoints.length ? escapeHtml(res.passiveDast.exposedEndpoints.join(', ')) : 'Protected'}</span>
            <span class="pill ${res.passiveDast.vulnerableClientLibs.length ? 'pill-warn' : 'pill-ok'}">Outdated JS Libs: ${res.passiveDast.vulnerableClientLibs.length}</span>
          </div>
          ${
            res.passiveDast.securityHeadersMissing.length > 0
              ? `<div class="muted mono" style="font-size:11px">Missing Headers: ${escapeHtml(res.passiveDast.securityHeadersMissing.join(', '))}</div>`
              : ''
          }
          ${
            res.passiveDast.vulnerableClientLibs.length > 0
              ? `<div class="muted mono" style="font-size:11px">${res.passiveDast.vulnerableClientLibs.map((l) => `${escapeHtml(l.library)} v${escapeHtml(l.detectedVersion)} (< ${escapeHtml(l.minSafeVersion)})`).join(' · ')}</div>`
              : ''
          }
        </div>`
    : '';

  const previewStripHtml = renderVisualPreviewStrip({
    url: res.canonicalUrl || res.url,
    title: res.hydratedTitle || '',
    description: res.metaDescription || '',
    ogTitle: res.socialCard?.ogTitle,
    ogDescription: res.socialCard?.ogDescription,
    ogImage: res.socialCard?.ogImage,
    entityClarityScore: res.eeatScore
  });

  outEl.innerHTML = `
    <div class="trends-kpis">
      <div class="card"><div class="muted">Technical SEO</div><div class="pulse-score-big">${res.liveSeoScore}/100</div><div class="muted mono">HTTP ${res.httpStatus ?? 200} · Canonical ${escapeHtml(res.canonicalStatus || 'n/a')}</div></div>
      <div class="card"><div class="muted">GEO AI Search</div><div class="pulse-score-big" style="color:var(--accent)">${res.geoScore ?? 100}/100</div><div class="muted mono">E-E-A-T ${res.eeatScore ?? '-'} · JSON-LD ${(res.jsonLdTypes || []).length || res.jsonLdCount}</div></div>
      <div class="card"><div class="muted">Page Vitals Avg</div><div class="pulse-score-big" style="color:var(--green)">${res.vitalsScore ?? 100}/100</div><div class="muted mono">Desktop + Mobile Emulated</div></div>
      <div class="card"><div class="muted">WCAG A11y</div><div class="pulse-score-big" style="color:var(--amber)">${res.a11yScore}/100</div><div class="muted mono">${res.axeUsed ? 'axe-core + DOM' : 'Built-in WCAG DOM'}</div></div>
    </div>

    ${previewStripHtml}

    <div class="graph-split">
      ${renderVitalsCard(res.desktopVitals)}
      ${renderVitalsCard(res.mobileVitals)}
    </div>

    ${domainIntelHtml}
    ${dastHtml}

    <div class="graph-split">
      <div class="card form-stack">
        <div class="card-header">
          <strong>Live AI Crawler Matrix (16-Bot · <code>/robots.txt</code>) &amp; SSR Visibility</strong>
          <span class="pill ${res.robotsTxt?.present ? 'pill-ok' : 'pill-warn'}">${res.robotsTxt?.present ? 'robots.txt Found' : 'robots.txt Missing'}</span>
        </div>
        ${renderAiBotSplitMatrix(res.robotsTxt?.aiBotMatrix || [])}
        <div style="margin-top:6px">
          <div class="muted mono">SSR HTML Text: ${res.ssrTextLength} chars vs Hydrated DOM: ${res.hydratedTextLength ?? res.ssrTextLength} chars (${ssrPct}% visible without JS · ${res.ssrVsHydratedDeltaPercent ?? 0}% CSR delta)</div>
          <div class="progress-bar" style="margin-top:4px"><div class="progress-fill" style="width:${ssrPct}%"></div></div>
        </div>
        <div class="muted mono" style="font-size:11px">
          <code>/sitemap.xml</code>: ${res.sitemap?.present ? `${res.sitemap.urlCount} URL(s) (${res.sitemap.validXml ? 'Valid XML' : 'Invalid'})` : 'Missing'} ·
          <code>/llms.txt</code>: ${res.llmsTxt?.present ? `${res.llmsTxt.length} chars` : 'Missing'}
        </div>
      </div>

      <div class="card form-stack">
        <div class="card-header">
          <strong>Security Headers &amp; Tailored GEO Snippets</strong>
          <span class="pill pill-muted">${escapeHtml(res.socialCard?.twitterCard || 'summary')}</span>
        </div>
        <div class="muted mono" style="font-size:11px">
          HSTS: ${escapeHtml(res.securityHeaders?.hsts || 'not-set')}<br/>
          X-Robots-Tag: ${escapeHtml(res.securityHeaders?.xRobotsTag || 'not-set')}<br/>
          X-Content-Type-Options: ${escapeHtml(res.securityHeaders?.xContentTypeOptions || 'not-set')}
        </div>
        <div class="row-gap" style="flex-wrap:wrap">
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('liveLlms')" data-tip="Copy a ready-to-publish llms.txt file tailored to this site">Copy Tailored llms.txt</button>
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('liveJsonLd')" data-tip="Copy generated JSON-LD structured schema snippet">Copy JSON-LD @graph</button>
        </div>
      </div>
    </div>

    ${sampledHtml}
    ${headingRows ? `<div class="card form-stack"><strong>Heading Structure Tree (H1–H4)</strong><div style="font-size:11.5px">${headingRows}</div></div>` : ''}

    <div class="card form-stack">
      <div class="card-header">
        <strong>Detected Issues &amp; Optimization Fixes (${res.findings.length})</strong>
      </div>
      ${
        res.findings.length === 0
          ? '<div class="muted" style="color:var(--green)">All inspected Live SEO, GEO AI &amp; Core Web Vitals checks passed cleanly!</div>'
          : res.findings
              .map(
                (f, idx) => `<div class="list-item"><div class="finding-top"><strong>${escapeHtml(f.title)}</strong><span class="row-gap"><span class="pill pill-muted">${escapeHtml(f.rule_id || f.category)}</span><span class="pill ${f.severity === 'critical' || f.severity === 'high' ? 'pill-danger' : 'pill-warn'}">${escapeHtml(f.severity)}</span><button type="button" class="btn btn-xs btn-ghost" onclick="copySeoFindingFixPrompt(${idx}, 'live')">Copy AI Fix Prompt</button></span></div><div class="muted">${escapeHtml(f.body)}</div><div class="mono" style="font-size:11px;margin-top:4px;color:var(--green)">Fix: ${escapeHtml(f.recommendation)}</div></div>`
              )
              .join('')
      }
    </div>`;
}

export async function runLiveSeoVitalsStudioUi(btnEl?: HTMLElement | null): Promise<void> {
  const url = (document.getElementById('seoLiveUrlInput') as HTMLInputElement | null)?.value.trim() || '';
  const crawlSitemap = Boolean((document.getElementById('seoCrawlSitemapChk') as HTMLInputElement | null)?.checked);
  const runW3cValidator = Boolean((document.getElementById('seoW3cValidatorChk') as HTMLInputElement | null)?.checked);
  const passiveDast = (document.getElementById('seoPassiveDastChk') as HTMLInputElement | null)?.checked !== false;
  if (!url) return void showToast('err', 'Enter a full http:// or https:// website URL first.');

  await withButtonLoading(btnEl, async () => {
    const res = await api<LiveSeoGeoResponse>('/api/seo-geo/live', {
      method: 'POST',
      body: JSON.stringify({
        url,
        repoId: state.selectedRepoId || undefined,
        crawlSitemap,
        runW3cValidator,
        passiveDast,
        saveRun: true
      })
    });
    if (res.error) {
      const outEl = document.getElementById('seoLiveOutput');
      if (outEl) outEl.innerHTML = `<div class="card" style="color:var(--red)">${escapeHtml(res.error)}</div>`;
      return showToast('err', res.error);
    }
    renderLiveAuditResult(res);
    logToRunnerTerminal(
      `Live Website Audit (${res.url}) · SEO ${res.liveSeoScore} · GEO ${res.geoScore ?? '-'} · Vitals ${res.vitalsScore ?? '-'}`,
      res.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}`).join('\n') || '0 violations.',
      false
    );
    showToast('ok', `Audited ${res.url}: SEO ${res.liveSeoScore}, GEO ${res.geoScore ?? '-'}, Vitals ${res.vitalsScore ?? '-'}`);
  });
}

export async function runCodeSeoGeoStudioUi(btnEl?: HTMLElement | null): Promise<void> {
  const outEl = document.getElementById('seoCodeOutput');
  if (!state.selectedRepoId) {
    if (outEl) {
      outEl.innerHTML =
        '<div class="card muted">Connect/select a repository first (or switch to Live Website URL mode — works with no repo!).</div>';
    }
    return;
  }
  const siteUrl = (document.getElementById('seoCodeSiteUrlInput') as HTMLInputElement | null)?.value.trim() || undefined;
  await withButtonLoading(btnEl, async () => {
    const res = await api<CodeSeoGeoSnapshot & { error?: string }>('/api/seo-geo/code', {
      method: 'POST',
      body: JSON.stringify({
        repoId: state.selectedRepoId,
        siteUrl,
        allowSearchBlockTraining: useSearchOnlyRobotsPreset
      })
    });
    if (res.error) {
      if (outEl) outEl.innerHTML = `<div class="card" style="color:var(--red)">${escapeHtml(res.error)}</div>`;
      return;
    }
    renderCodeSeoSnapshot(res);
  });
}

export async function loadSeoGeoHistoryUi(): Promise<void> {
  const box = document.getElementById('seoHistoryOutput');
  if (!box) return;
  const res = await api<{
    runs: Array<{
      id: string;
      url: string;
      mode: string;
      seoScore: number;
      geoScore: number;
      vitalsScore: number;
      a11yScore: number;
      desktopLcpMs: number | null;
      mobileLcpMs: number | null;
      createdAt: string;
    }>;
  }>('/api/seo-geo/history?limit=30').catch(() => ({ runs: [] }));
  const runs = res.runs || [];
  box.innerHTML =
    runs.length === 0
      ? '<div class="card muted">No saved SEO/GEO/Vitals audits yet. Run a Live Website or Source Code audit first.</div>'
      : runs
          .map(
            (r) => `<div class="list-item clickable" onclick="inspectSavedSeoRun('${escapeHtml(r.id)}')">
              <div class="finding-top">
                <strong class="mono">${escapeHtml(r.url)}</strong>
                <span class="row-gap">
                  <span class="pill pill-muted">${escapeHtml(r.mode.toUpperCase())}</span>
                  <span class="pill pill-ok">SEO ${r.seoScore}</span>
                  <span class="pill pill-accent">GEO ${r.geoScore}</span>
                  ${r.mode === 'live' ? `<span class="pill pill-muted">Vitals ${r.vitalsScore}</span>` : ''}
                </span>
              </div>
              <div class="muted mono">${escapeHtml(r.createdAt.slice(0, 19).replace('T', ' '))}${r.desktopLcpMs ? ` · Desktop LCP ${r.desktopLcpMs}ms` : ''}${r.mobileLcpMs ? ` · Mobile LCP ${r.mobileLcpMs}ms` : ''}</div>
            </div>`
          )
          .join('');
}

export async function inspectSavedSeoRun(runId: string): Promise<void> {
  const res = await api<{ run?: { mode: string; resultJson: LiveSeoGeoResponse & CodeSeoGeoSnapshot } }>(
    `/api/seo-geo/runs/${encodeURIComponent(runId)}`
  );
  if (!res.run?.resultJson) return;
  if (res.run.mode === 'code') {
    setSeoStudioSubMode('code');
    renderCodeSeoSnapshot({ ...res.run.resultJson, runId });
  } else {
    setSeoStudioSubMode('live');
    renderLiveAuditResult({ ...res.run.resultJson, runId });
  }
}

export function filterCodeSeoGeoCategory(cat: 'all' | 'seo' | 'geo' | 'cwv'): void {
  codeSeoFilterCategory = cat;
  if (lastCodeSeoSnapshot) renderCodeSeoSnapshot(lastCodeSeoSnapshot);
}

function isCwvPerfFinding(f: { rule_id?: string; category: string }): boolean {
  return f.category === 'performance' || /^CP-SEO-0(?:09|10|19|20)$/.test(f.rule_id || '');
}

function renderCodeSeoSnapshot(snap: CodeSeoGeoSnapshot): void {
  lastCodeSeoSnapshot = snap;
  if (snap.assets) {
    lastGeneratedSnippets.robotsTxt =
      useSearchOnlyRobotsPreset && snap.assets.robotsTxtSearchOnlyPreset
        ? snap.assets.robotsTxtSearchOnlyPreset
        : snap.assets.robotsTxt;
    lastGeneratedSnippets.sitemapXml = snap.assets.sitemapXml;
    lastGeneratedSnippets.nextSitemapTs = snap.assets.nextSitemapTs || '';
    lastGeneratedSnippets.codeLlms = snap.assets.llmsTxt;
    lastGeneratedSnippets.codeLlmsFull = snap.assets.llmsFullTxt || '';
    lastGeneratedSnippets.codeJsonLd = snap.assets.jsonLdSnippet;
  }

  const outEl = document.getElementById('seoCodeOutput');
  if (!outEl) return;

  const indexedFindings = snap.findings.map((f, idx) => ({ f, idx }));
  const visible = indexedFindings.filter(({ f }) => {
    if (codeSeoFilterCategory === 'all') return true;
    if (codeSeoFilterCategory === 'cwv') return isCwvPerfFinding(f);
    return f.category === codeSeoFilterCategory;
  });

  const cwvCount = snap.findings.filter(isCwvPerfFinding).length;
  const publicRoutes = (snap.routeMatrix || []).filter((r) => !r.isPrivate);

  const previewHtml = snap.previewCard
    ? renderVisualPreviewStrip({
        url: snap.previewCard.url,
        title: snap.previewCard.title,
        description: snap.previewCard.description,
        ogTitle: snap.previewCard.ogTitle,
        ogDescription: snap.previewCard.ogDescription,
        ogImage: snap.previewCard.ogImage,
        aiSummary: snap.citabilitySynthesis?.howAiDescribesBrand,
        entityClarityScore: snap.citabilitySynthesis?.entityClarityScore,
        missingFacts: snap.citabilitySynthesis?.missingEntityFacts,
        faqSuggestions: snap.citabilitySynthesis?.recommendedFaqQuestions
      })
    : '';

  const geoBreakdownHtml = snap.geoBreakdown
    ? (() => {
        const dims: Array<[string, number]> = [
          ['AI Crawler Access (16-Bot)', snap.geoBreakdown.aiCrawlerAccess],
          ['SSR / Non-JS Readability', snap.geoBreakdown.ssrReadability],
          ['Entity Graph & JSON-LD Clarity', snap.geoBreakdown.entityGraphClarity],
          ['Answer-Capsule & FAQ Structure', snap.geoBreakdown.answerCapsuleStructure],
          ['Quantitative Proof Density', snap.geoBreakdown.quantitativeProofDensity],
          ['E-E-A-T & Freshness Signals', snap.geoBreakdown.eeatAndFreshness]
        ];
        return `
          <div class="card form-stack">
            <div class="card-header">
              <strong>6-Dimension GEO &amp; AEO Visibility Breakdown</strong>
              <span class="pill pill-accent">${snap.citabilitySynthesis?.synthesizedByAi ? 'BYOK AI + AST Verified' : 'Deterministic AST Verified'}</span>
            </div>
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px">
              ${dims
                .map(
                  ([label, score]) => `
                <div style="background:var(--surface-2);padding:8px;border-radius:6px">
                  <div class="finding-top" style="font-size:11.5px"><span>${escapeHtml(label)}</span><strong>${score}/100</strong></div>
                  <div class="progress-bar" style="margin-top:4px"><div class="progress-fill" style="width:${score}%"></div></div>
                </div>`
                )
                .join('')}
            </div>
            ${
              snap.citabilitySynthesis?.recommendedFaqQuestions?.length
                ? `<div class="muted" style="font-size:11.5px"><strong>Recommended High-Intent FAQ Topics:</strong> ${snap.citabilitySynthesis.recommendedFaqQuestions.map(escapeHtml).join(' · ')}</div>`
                : ''
            }
          </div>`;
      })()
    : '';

  const botMatrixHtml =
    snap.aiBotPolicyMatrix && snap.aiBotPolicyMatrix.length > 0
      ? `<div class="card form-stack">
          <div class="card-header">
            <strong>16-Bot AI Search Citation vs Training Corpus Policy</strong>
          </div>
          ${renderAiBotSplitMatrix(snap.aiBotPolicyMatrix)}
        </div>`
      : '';

  const routeMatrixHtml =
    snap.routeMatrix && snap.routeMatrix.length > 0
      ? `<div class="card form-stack">
          <div class="card-header">
            <strong>Route Metadata &amp; Layout Inheritance Matrix (${snap.routeMatrix.length} route${snap.routeMatrix.length === 1 ? '' : 's'})</strong>
            <span class="muted" style="font-size:11px">Click any row to inspect route file</span>
          </div>
          <div style="overflow-x:auto">
            <table class="data-table" style="width:100%;font-size:11.5px">
              <thead>
                <tr>
                  <th>Route</th>
                  <th>Title</th>
                  <th>Desc</th>
                  <th>Canonical</th>
                  <th>OG / X</th>
                  <th>JSON-LD</th>
                  <th>Mode</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                ${snap.routeMatrix
                  .slice(0, 40)
                  .map((r) => {
                    const stCls =
                      r.isPrivate
                        ? 'pill-muted'
                        : r.status === 'healthy'
                          ? 'pill-ok'
                          : r.status === 'warning'
                            ? 'pill-warn'
                            : 'pill-danger';
                    const stLabel = r.isPrivate ? 'Private' : r.status;
                    return `<tr class="clickable" onclick="codepulseOpenFromDiagram('${escapeHtml(r.file)}')">
                      <td class="mono">${escapeHtml(r.route)}</td>
                      <td>${escapeHtml(r.title.slice(0, 38))}${r.titleInherited ? ' <span class="pill pill-muted">inherited</span>' : r.titleChars ? ` <span class="muted">(${r.titleChars}c)</span>` : ''}</td>
                      <td>${r.descriptionChars ? `${r.descriptionChars}c` : r.description ? escapeHtml(r.description.slice(0, 18)) : '—'}</td>
                      <td class="mono">${r.canonical ? 'Yes' : '—'}</td>
                      <td>${r.hasOg ? 'OG' : '—'} / ${r.hasTwitter ? 'X' : '—'}</td>
                      <td>${r.jsonLdTypes.length ? escapeHtml(r.jsonLdTypes.slice(0, 2).join(', ')) : '—'}</td>
                      <td><span class="pill ${r.renderMode === 'CSR' && !r.isPrivate ? 'pill-warn' : 'pill-muted'}">${escapeHtml(r.renderMode)}</span></td>
                      <td><span class="pill ${stCls}">${escapeHtml(stLabel)}</span></td>
                    </tr>`;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>`
      : '';

  const assetsCardHtml = snap.assets
    ? `<div class="card form-stack">
        <div class="card-header">
          <strong>Tailored Real-Route Asset Generators (${(snap.assets.discoveredRoutes || []).length || 1} route(s))</strong>
          <button type="button" class="btn btn-xs btn-primary" onclick="writeSeoAssetsToRepoUi(this)" data-tip="Safely write robots.txt, sitemap.xml, llms.txt &amp; llms-full.txt to your repository with overwrite confirmation">Write Assets to Repo…</button>
        </div>
        <div class="row-gap" style="flex-wrap:wrap">
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('robotsTxt')">Copy robots.txt${useSearchOnlyRobotsPreset ? ' (Search-Only)' : ''}</button>
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('sitemapXml')">Copy sitemap.xml</button>
          ${snap.assets.nextSitemapTs ? `<button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('nextSitemapTs')">Copy app/sitemap.ts</button>` : ''}
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('codeLlms')">Copy llms.txt</button>
          ${snap.assets.llmsFullTxt ? `<button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('codeLlmsFull')">Copy llms-full.txt</button>` : ''}
          <button type="button" class="btn btn-xs btn-secondary" onclick="copySeoGeneratedSnippet('codeJsonLd')">Copy JSON-LD @graph</button>
        </div>
      </div>`
    : '';

  outEl.innerHTML = `
    <div class="trends-kpis">
      <div class="card"><div class="muted">Code SEO Score</div><div class="pulse-score-big">${snap.seoScore}/100</div></div>
      <div class="card"><div class="muted">Code GEO AI Score</div><div class="pulse-score-big" style="color:var(--accent)">${snap.geoScore}/100</div></div>
      <div class="card"><div class="muted">Public Routes / Files</div><div class="pulse-score-big" style="color:var(--green)">${publicRoutes.length || snap.checkedFiles}</div><div class="muted mono">${snap.checkedFiles} template(s) scanned</div></div>
      <div class="card"><div class="muted">SEO/GEO Issues</div><div class="pulse-score-big">${snap.findings.length}</div></div>
    </div>

    ${previewHtml}
    ${geoBreakdownHtml}
    ${botMatrixHtml}
    ${routeMatrixHtml}
    ${assetsCardHtml}

    <div class="card form-stack">
      <div class="card-header">
        <strong>Source-Level SEO, GEO &amp; CWV Findings (${visible.length}/${snap.findings.length})</strong>
        <div class="row-gap" style="flex-wrap:wrap">
          <button type="button" class="btn btn-xs ${codeSeoFilterCategory === 'all' ? 'btn-primary' : 'btn-ghost'}" onclick="filterCodeSeoGeoCategory('all')">All (${snap.findings.length})</button>
          <button type="button" class="btn btn-xs ${codeSeoFilterCategory === 'seo' ? 'btn-primary' : 'btn-ghost'}" onclick="filterCodeSeoGeoCategory('seo')">SEO (${snap.findings.filter((x) => x.category === 'seo').length})</button>
          <button type="button" class="btn btn-xs ${codeSeoFilterCategory === 'geo' ? 'btn-primary' : 'btn-ghost'}" onclick="filterCodeSeoGeoCategory('geo')">GEO AI (${snap.findings.filter((x) => x.category === 'geo').length})</button>
          <button type="button" class="btn btn-xs ${codeSeoFilterCategory === 'cwv' ? 'btn-primary' : 'btn-ghost'}" onclick="filterCodeSeoGeoCategory('cwv')">CWV / Perf (${cwvCount})</button>
        </div>
      </div>
      ${
        visible.length === 0
          ? '<div class="muted" style="color:var(--green)">Zero source-level issues in this filter!</div>'
          : visible
              .map(
                ({ f, idx }) => `<div class="list-item">
                  <div class="finding-top">
                    <strong>${escapeHtml(f.title)}</strong>
                    <span class="row-gap">
                      ${f.rule_id ? `<span class="pill pill-muted">${escapeHtml(f.rule_id)}</span>` : ''}
                      <span class="pill ${f.severity === 'critical' || f.severity === 'high' ? 'pill-danger' : 'pill-warn'}">${escapeHtml(f.severity)}</span>
                      <button type="button" class="btn btn-xs btn-ghost" onclick="copySeoFindingFixPrompt(${idx}, 'code')">Copy AI Fix Prompt</button>
                    </span>
                  </div>
                  <div class="muted mono clickable" onclick="codepulseOpenFromDiagram('${escapeHtml(f.file)}')">${escapeHtml(f.file)}:${f.line_start}</div>
                  <div class="muted">${escapeHtml(f.body)}</div>
                  <div class="mono" style="font-size:11px;margin-top:4px;color:var(--green)">Fix: ${escapeHtml(f.recommendation)}</div>
                </div>`
              )
              .join('')
      }
    </div>`;
}

export function hydrateSeoGeoFromJob(
  job?: {
    resultJson?: {
      seoScore?: number;
      geoScore?: number;
      pipelineMetrics?: { totalEligibleFiles?: number };
      findings?: Array<{
        severity: string;
        category: string;
        rule_id?: string;
        file: string;
        line_start: number;
        title: string;
        body: string;
        recommendation: string;
        patch_suggestion?: string;
      }>;
    } | null;
  } | null,
  focusCategory?: 'seo' | 'geo'
): void {
  const out = job?.resultJson;
  if (!out) return;
  const seoGeoFindings = (out.findings || []).filter((f) => f.category === 'seo' || f.category === 'geo');
  if (out.seoScore === undefined && out.geoScore === undefined && seoGeoFindings.length === 0) return;
  codeSeoFilterCategory = focusCategory || 'all';
  renderCodeSeoSnapshot({
    seoScore: out.seoScore ?? 100,
    geoScore: out.geoScore ?? 100,
    checkedFiles: out.pipelineMetrics?.totalEligibleFiles ?? 0,
    findings: seoGeoFindings
  });
}

// Expose Studio helpers on window for inline onclick handlers
if (typeof window !== 'undefined') {
  const w = window as unknown as Record<string, unknown>;
  w.toggleSeoRobotsPresetUi = toggleSeoRobotsPresetUi;
  w.writeSeoAssetsToRepoUi = writeSeoAssetsToRepoUi;
  w.copySeoFindingFixPrompt = copySeoFindingFixPrompt;
}
