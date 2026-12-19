import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import postcss from 'postcss';
import { mapSeverityToTier, type FindingSeverity, type ReviewFinding } from '../types/review.js';
import { isLikelyMinifiedContent, maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface CssAuditDiagnostic {
  ruleId: string;
  severity: FindingSeverity;
  file: string;
  line: number;
  title: string;
  body: string;
  recommendation: string;
  cwe?: string;
}

/**
 * Audit raw CSS text via PostCSS AST for unsafe `url()`, extreme z-index layering traps,
 * token drift away from custom properties, and animation hygiene issues.
 */
export function auditCssContentAst(cssText: string, relFile: string): CssAuditDiagnostic[] {
  const hits: CssAuditDiagnostic[] = [];
  if (isLikelyMinifiedContent(cssText, relFile)) {
    return hits;
  }
  let root: postcss.Root;
  try {
    root = postcss.parse(cssText, { from: relFile });
  } catch {
    return hits;
  }

  let hasCustomVars = false;
  let rawHexColors = 0;
  let firstHexLine = 1;
  let hasHeavyBlur = false;
  let heavyBlurLine = 1;
  let heavyBlurPx = 0;
  let hasRtlSelector = /\[dir\s*=\s*["']?rtl["']?\]|:dir\(\s*rtl\s*\)/i.test(cssText);
  let physicalDirPropCount = 0;
  let firstPhysicalDirLine = 1;
  const keyframesSeen = new Set<string>();

  root.walkAtRules('keyframes', (atRule) => {
    const name = atRule.params.trim();
    if (!name) return;
    if (keyframesSeen.has(name)) {
      hits.push({
        ruleId: 'CP-CSS-KEYFRAMES-DUP',
        severity: 'low',
        file: relFile,
        line: atRule.source?.start?.line ?? 1,
        title: `Duplicate @keyframes "${name}" definition`,
        body: `Multiple \`@keyframes ${name}\` declarations in ${relFile} cause unpredictable cascade overrides.`,
        recommendation: 'Consolidate keyframes under a single canonical animation name.'
      });
    }
    keyframesSeen.add(name);
  });

  root.walkDecls((decl) => {
    const line = decl.source?.start?.line ?? 1;
    const prop = decl.prop.toLowerCase();
    const val = decl.value;

    if (prop.startsWith('--')) {
      hasCustomVars = true;
    }

    if (/url\(\s*['"]?\s*(?:javascript:|vbscript:|data:text\/html)/i.test(val) || /\bexpression\s*\(/i.test(val)) {
      hits.push({
        ruleId: 'CP-CSS-UNSAFE-URL',
        severity: 'high',
        file: relFile,
        line,
        cwe: 'CWE-79',
        title: `Unsafe scriptable CSS ${prop} value`,
        body: `CSS declaration \`${prop}: ${maskSecrets(val.slice(0, 120))}\` uses a scriptable URI or legacy \`expression()\`.`,
        recommendation: 'Use strictly static HTTPS/relative asset paths or clean SVG/data images.'
      });
    }

    if (prop === 'z-index') {
      const z = Number(val.trim());
      if (Number.isFinite(z) && z >= 99999) {
        hits.push({
          ruleId: 'CP-CSS-ZINDEX-TRAP',
          severity: 'low',
          file: relFile,
          line,
          title: `Extreme CSS z-index (${z}) causes stacking-context wars`,
          body: `Hardcoding \`z-index: ${z}\` creates modal/popover layering conflicts across UI drawers.`,
          recommendation: 'Use semantic layer scale tokens (or HTML Top Layer `popover` / `<dialog>`) cleanly.'
        });
      }
    }

    if (prop === 'backdrop-filter' || prop === '-webkit-backdrop-filter') {
      const bm = /blur\(\s*(\d+(?:\.\d+)?)px\s*\)/i.exec(val);
      const px = bm?.[1] ? Number(bm[1]) : 0;
      if (px >= 24 && !hasHeavyBlur) {
        hasHeavyBlur = true;
        heavyBlurLine = line;
        heavyBlurPx = px;
      }
    }

    if (hasRtlSelector && /^(?:margin|padding)-(?:left|right)$|^(?:border)-(?:left|right)(?:-|$)/i.test(prop)) {
      physicalDirPropCount++;
      if (physicalDirPropCount === 1) firstPhysicalDirLine = line;
    }

    if (!prop.startsWith('--') && /^#[0-9a-f]{3,8}$/i.test(val.trim()) && val.trim().toLowerCase() !== '#fff' && val.trim().toLowerCase() !== '#ffffff' && val.trim().toLowerCase() !== '#000' && val.trim().toLowerCase() !== '#000000') {
      rawHexColors++;
      if (rawHexColors === 1) firstHexLine = line;
    }
  });

  if (hasHeavyBlur) {
    hits.push({
      ruleId: 'CP-CSS-BLUR-PERF',
      severity: 'low',
      file: relFile,
      line: heavyBlurLine,
      title: `Heavy \`backdrop-filter: blur(${heavyBlurPx}px)\` can degrade GPU/scroll FPS`,
      body: `Large backdrop blur radii (>= 24px) force expensive compositor readbacks, especially over animated canvases or video layers.`,
      recommendation: 'Reduce blur radius (e.g., 8–16px), apply only on small static surfaces, or guard behind `@media (prefers-reduced-transparency: reduce)`.'
    });
  }

  if (hasRtlSelector && physicalDirPropCount >= 4) {
    hits.push({
      ruleId: 'CP-CSS-RTL-LOGICAL',
      severity: 'low',
      file: relFile,
      line: firstPhysicalDirLine,
      title: `RTL stylesheet uses ${physicalDirPropCount} physical left/right spacing properties`,
      body: `Stylesheet defines RTL rules but uses physical \`margin/padding/border-left|right\` properties instead of logical equivalents.`,
      recommendation: 'Use CSS logical properties (`margin-inline-start`, `padding-inline-end`, `border-inline-start`) so LTR and Arabic/Hebrew RTL mirror automatically.'
    });
  }

  if (hasCustomVars && rawHexColors >= 8) {
    hits.push({
      ruleId: 'CP-CSS-TOKEN-DRIFT',
      severity: 'low',
      file: relFile,
      line: firstHexLine,
      title: `Design token drift: ${rawHexColors} raw hex colors alongside CSS custom properties`,
      body: `Stylesheet mixes \`--*\` theme variables with ${rawHexColors} hardcoded hex values, breaking dark/light/custom themes.`,
      recommendation: 'Reference semantic `var(--...)` design tokens consistently.'
    });
  }

  return hits;
}

/**
 * Audit repository stylesheets via PostCSS AST (`CP-CSS-*`).
 */
export async function runCssAuditor(options: { repoPath: string; files: string[] }): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (!/\.(?:css|scss)$/i.test(posix) || /\.min\.css$/i.test(posix)) continue;
    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 400_000) continue;
      content = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }
    for (const hit of auditCssContentAst(content, posix)) {
      findings.push({
        id: `css-${crypto.createHash('sha1').update(`${hit.ruleId}:${hit.file}:${hit.line}`).digest('hex').slice(0, 10)}`,
        severity: hit.severity,
        tier: mapSeverityToTier(hit.severity),
        confidence: 0.9,
        category: hit.cwe ? 'security' : 'style',
        title: `[CSS AST] ${hit.title}`,
        body: hit.body,
        file: hit.file,
        line_start: hit.line,
        line_end: hit.line,
        source: 'sast',
        rule_id: hit.ruleId,
        ...(hit.cwe ? { cwe: hit.cwe } : {}),
        blast_radius: { risk_score: hit.severity === 'high' ? 72 : 28, direct_callers: [], affected_tests: [], impacted_files: [hit.file] },
        recommendation: hit.recommendation,
        status: 'open'
      });
    }
  }
  return findings;
}
