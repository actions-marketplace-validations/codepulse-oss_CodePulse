import { parseFragment, serialize, defaultTreeAdapter, type DefaultTreeAdapterTypes } from 'parse5';
import type { ReviewFinding } from '../types/review.js';
import { maskSecrets } from '../utils/platform.js';

function escHtml(val: unknown): string {
  return maskSecrets(String(val ?? ''))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const DISALLOWED_SVG_TAGS = new Set(['script', 'foreignobject', 'iframe', 'object', 'embed', 'base', 'link', 'meta', 'style']);

function stripUnsafeSvgAstNodes(node: DefaultTreeAdapterTypes.ChildNode): boolean {
  if (!defaultTreeAdapter.isElementNode(node)) return true;
  if (DISALLOWED_SVG_TAGS.has(node.tagName.toLowerCase())) return false;
  node.attrs = node.attrs.filter((attr) => {
    const name = attr.name.toLowerCase();
    if (name.startsWith('on')) return false;
    if ((name === 'href' || name === 'xlink:href' || name === 'src' || name === 'action' || name === 'formaction') &&
        /^\s*(?:javascript|vbscript|data)\s*:/i.test(attr.value)) {
      return false;
    }
    return true;
  });
  node.childNodes = node.childNodes.filter((child) => stripUnsafeSvgAstNodes(child));
  return true;
}

function sanitizeSvgMarkup(rawSvg: string): string {
  const fragment = parseFragment(maskSecrets(rawSvg));
  fragment.childNodes = fragment.childNodes.filter((child) => stripUnsafeSvgAstNodes(child));
  return serialize(fragment);
}

function safeJsonScript(obj: unknown): string {
  return JSON.stringify(obj).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

export interface ReviewHtmlReportInput {
  kind: 'review';
  title: string;
  repoName: string;
  verdict: string;
  summary: string;
  pulseScore?: number;
  findings: ReviewFinding[];
  mermaidSvg?: string;
}

export interface SeoLiveHtmlReportInput {
  kind: 'seo-live';
  title: string;
  result: {
    url: string;
    a11yScore: number;
    liveSeoScore: number;
    geoScore?: number;
    vitalsScore?: number;
    hydratedTitle: string;
    metaDescription: string;
    ssrTextLength: number;
    hydratedTextLength?: number;
    desktopVitals?: Record<string, unknown>;
    mobileVitals?: Record<string, unknown>;
    aiBotMatrix?: Array<{ bot: string; status: string }>;
    domainIntel?: Record<string, unknown>;
    findings: ReviewFinding[];
  };
}

/**
 * Generates a 100% self-contained offline interactive HTML report (zero external CDN scripts/fonts).
 */
export function buildStandaloneHtmlReport(input: ReviewHtmlReportInput | SeoLiveHtmlReportInput): string {
  const isSeo = input.kind === 'seo-live';
  const findings = isSeo ? input.result.findings : input.findings;
  const title = input.title || (isSeo ? `CodePulse SEO, GEO & Page Vitals — ${input.result.url}` : `CodePulse Audit — ${input.repoName}`);

  const payloadJson = safeJsonScript({
    kind: input.kind,
    findings: findings.map((f) => ({
      id: f.id,
      severity: f.severity,
      category: f.category,
      rule_id: maskSecrets(f.rule_id || ''),
      title: maskSecrets(f.title),
      body: maskSecrets(f.body),
      file: maskSecrets(f.file),
      line: f.line_start,
      cveId: f.cveId || '',
      epssScore: typeof f.epssScore === 'number' ? f.epssScore : null,
      cisaKev: Boolean(f.cisaKev),
      recommendation: maskSecrets(f.recommendation),
      patch: maskSecrets(f.patch_suggestion || ''),
      verified: f.evidence?.includes('Verified by Agent-2')
        ? 'Verified by Agent-2'
        : f.status === 'verified_fixed'
          ? 'Fixed'
          : ''
    }))
  });

  const kpiBlock = isSeo
    ? `
      <div class="kpis">
        <div class="kpi"><span>Technical SEO</span><strong>${input.result.liveSeoScore}/100</strong></div>
        <div class="kpi"><span>GEO AI Visibility</span><strong>${input.result.geoScore ?? input.result.liveSeoScore}/100</strong></div>
        <div class="kpi"><span>Page Vitals</span><strong>${input.result.vitalsScore ?? 100}/100</strong></div>
        <div class="kpi"><span>WCAG Accessibility</span><strong>${input.result.a11yScore}/100</strong></div>
      </div>
      ${
        input.result.desktopVitals || input.result.mobileVitals
          ? `<div class="grid2">
               <div class="card"><h3>Desktop Core Web Vitals (1440×900)</h3><pre>${escHtml(JSON.stringify(input.result.desktopVitals || {}, null, 2))}</pre></div>
               <div class="card"><h3>Mobile Core Web Vitals (390×844)</h3><pre>${escHtml(JSON.stringify(input.result.mobileVitals || {}, null, 2))}</pre></div>
             </div>`
          : ''
      }
      ${
        input.result.domainIntel
          ? `<div class="card"><h3>Domain DNS (DoH) &amp; RDAP / W3C Intel</h3><pre>${escHtml(JSON.stringify(input.result.domainIntel, null, 2))}</pre></div>`
          : ''
      }`
    : `
      <div class="kpis">
        <div class="kpi"><span>Verdict</span><strong>${escHtml(input.verdict.toUpperCase())}</strong></div>
        <div class="kpi"><span>Pulse Score</span><strong>${input.pulseScore ?? '-'}</strong></div>
        <div class="kpi"><span>Total Findings</span><strong>${findings.length}</strong></div>
        <div class="kpi"><span>Critical / High</span><strong>${findings.filter((f) => f.status !== 'dismissed' && f.status !== 'verified_fixed' && f.status !== 'ignored' && f.status !== 'suppressed' && (f.severity === 'critical' || f.severity === 'high')).length}</strong></div>
      </div>
      <div class="card">${escHtml(input.summary)}</div>
      ${input.mermaidSvg ? `<div class="card"><h3>Architecture Diagram</h3><div class="mmd-wrap">${sanitizeSvgMarkup(input.mermaidSvg)}</div></div>` : ''}`;

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${escHtml(title)}</title>
<style>
  :root[data-theme="dark"]{--bg:#0b0d11;--surface:#11141a;--surface2:#171b23;--border:#252c38;--text:#eceff4;--muted:#8b95a5;--accent:#5e6ad2;--red:#f85149;--amber:#d29922;--green:#2ea043;}
  :root[data-theme="light"]{--bg:#f8f9fb;--surface:#ffffff;--surface2:#f1f3f7;--border:#dce2ec;--text:#161922;--muted:#5b6475;--accent:#4f46e5;--red:#cf222e;--amber:#9a6700;--green:#1a7f37;}
  *{box-sizing:border-box} body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);line-height:1.55;font-size:13.5px}
  .wrap{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:16px}
  header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding-bottom:12px;border-bottom:1px solid var(--border)}
  h1{margin:0;font-size:20px} .muted{color:var(--muted);font-size:12px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
  .kpi,.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px}
  .kpi span{display:block;color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.04em}
  .kpi strong{font-size:24px;display:block;margin-top:4px}
  .grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
  .toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  input,select,button{font:inherit;color:var(--text);background:var(--surface2);border:1px solid var(--border);border-radius:7px;padding:7px 11px}
  button{cursor:pointer} button.active{border-color:var(--accent);background:var(--accent);color:#fff}
  details.finding{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:12px}
  summary{cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:10px;font-weight:600}
  .badge{font-size:11px;padding:2px 8px;border-radius:999px;font-weight:700;text-transform:uppercase}
  .sev-critical,.sev-high{background:rgba(248,81,73,.16);color:var(--red)}
  .sev-medium{background:rgba(210,153,34,.18);color:var(--amber)}
  .sev-low{background:rgba(46,160,67,.16);color:var(--green)}
  pre{background:var(--surface2);border:1px solid var(--border);padding:10px;border-radius:7px;overflow:auto;font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>${escHtml(title)}</h1>
      <div class="muted">Offline Standalone Report generated by CodePulse v3.2.0 · ${new Date().toISOString()}</div>
    </div>
    <button type="button" id="themeBtn">Toggle Dark / Light</button>
  </header>
  ${kpiBlock}
  <div class="toolbar">
    <input type="text" id="q" placeholder="Search findings by file, rule, or message..." style="flex:1;min-width:220px" />
    <select id="sev">
      <option value="all">All Severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <span id="cnt" class="muted"></span>
  </div>
  <div id="list" style="display:flex;flex-direction:column;gap:10px"></div>
</div>
<script id="cp-data" type="application/json">${payloadJson}</script>
<script>
(function(){
  const raw = JSON.parse(document.getElementById('cp-data').textContent || '{}');
  const items = raw.findings || [];
  const qEl = document.getElementById('q');
  const sevEl = document.getElementById('sev');
  const listEl = document.getElementById('list');
  const cntEl = document.getElementById('cnt');
  document.getElementById('themeBtn').onclick = () => {
    const r = document.documentElement;
    r.setAttribute('data-theme', r.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  };
  function esc(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
  function render(){
    const q = (qEl.value || '').toLowerCase();
    const s = sevEl.value;
    const filtered = items.filter(f => (s==='all' || f.severity===s) && (!q || (f.title+' '+f.file+' '+f.rule_id+' '+f.body).toLowerCase().includes(q)));
    cntEl.textContent = filtered.length + ' / ' + items.length + ' shown';
    listEl.innerHTML = filtered.length === 0 ? '<div class="card muted">No matching findings.</div>' : filtered.map((f, idx) =>
      '<details class="finding"' + (idx < 5 ? ' open' : '') + '>' +
      '<summary><span>' + esc(f.title) + '</span><span>' +
      (f.cisaKev ? '<span class="badge sev-critical" style="margin-right:6px">CISA KEV</span>' : '') +
      (f.epssScore !== null ? '<span class="badge sev-medium" style="margin-right:6px">EPSS ' + (f.epssScore * 100).toFixed(1) + '%</span>' : '') +
      '<span class="badge sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span></span></summary>' +
      '<div class="muted" style="margin-top:6px">' + esc(f.file) + ':' + esc(f.line) + (f.rule_id ? ' · ' + esc(f.rule_id) : '') + (f.cveId ? ' · ' + esc(f.cveId) : '') + (f.verified ? ' · ' + esc(f.verified) : '') + '</div>' +
      '<p>' + esc(f.body) + '</p>' +
      '<p><strong>Fix:</strong> ' + esc(f.recommendation) + '</p>' +
      (f.patch ? '<pre>' + esc(f.patch) + '</pre>' : '') +
      '</details>'
    ).join('');
  }
  qEl.oninput = render; sevEl.onchange = render; render();
})();
</script>
</body>
</html>`;
}
