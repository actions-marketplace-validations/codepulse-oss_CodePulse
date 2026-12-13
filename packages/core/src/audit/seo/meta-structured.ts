import path from 'node:path';
import { toPosixPath } from '../../utils/platform.js';
import { extractHtmlAstSignals } from './html-ast-parse5.js';

export const VALID_HREFLANG_RE = /^(?:x-default|[a-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Z]{2}|[0-9]{3}))?)$/i;
export const COMMON_BAD_HREFLANGS: Record<string, string> = {
  'en-uk': 'en-GB',
  jp: 'ja',
  kr: 'ko',
  cn: 'zh-CN',
  tw: 'zh-TW',
  ua: 'uk',
  gr: 'el',
  cz: 'cs'
};

export function inferRouteFromRelPath(rel: string): string {
  const posix = toPosixPath(rel);
  const stripped = posix
    .replace(/^(?:apps\/[^/]+\/|packages\/[^/]+\/|sites\/[^/]+\/)?(?:src\/)?/, '')
    .replace(/^public\//, '');
  if (/^app\//i.test(stripped)) {
    const sub = stripped
      .replace(/^app\//i, '')
      .replace(/(?:^|\/)(?:page|layout|route)\.[A-Za-z0-9]+$/i, '')
      .replace(/(?:^|\/)\([^/]+\)/g, '');
    const clean = `/${sub}`.replace(/\/+/g, '/');
    return clean === '' ? '/' : clean;
  }
  if (/^pages\//i.test(stripped)) {
    const sub = stripped
      .replace(/^pages\//i, '')
      .replace(/\.[A-Za-z0-9]+$/i, '')
      .replace(/(?:^|\/)index$/i, '');
    const clean = `/${sub}`.replace(/\/+/g, '/');
    return clean === '' ? '/' : clean;
  }
  if (/index\.html?$/i.test(stripped)) {
    const dir = path.posix.dirname(stripped);
    return dir === '.' ? '/' : `/${dir}`;
  }
  return `/${stripped.replace(/\.html?$/i, '')}`;
}

export function extractTitleSample(text: string): string {
  if (/<html|<head|<title/i.test(text)) {
    const ast = extractHtmlAstSignals(text);
    if (ast.title && !ast.title.includes('{')) return ast.title;
  }
  const templateDefault = /default\s*:\s*["'`]([^"'`]+)["'`]/i.exec(text);
  if (templateDefault?.[1]) return templateDefault[1].trim();
  const metaTitle = /\btitle\s*:\s*["'`]([^"'`]+)["'`]/i.exec(text);
  if (metaTitle?.[1]) return metaTitle[1].trim();
  return '';
}

export function extractDescSample(text: string): string {
  if (/<html|<head|<meta/i.test(text)) {
    const ast = extractHtmlAstSignals(text);
    if (ast.metaDesc) return ast.metaDesc;
  }
  const objMatch = /\bdescription\s*:\s*["'`]([^"'`]+)["'`]/i.exec(text);
  return objMatch?.[1]?.trim() ?? '';
}

export function extractPrimaryH1(text: string): string {
  if (/<h1\b/i.test(text) && !text.includes('export default function')) {
    const ast = extractHtmlAstSignals(text);
    const h1 = ast.headingTree.find((h) => h.level === 1)?.text;
    if (h1 && !h1.includes('{')) return h1;
  }
  const m = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(text);
  if (!m?.[1]) return '';
  return m[1].replace(/<[^>]+>/g, ' ').replace(/\{[^}]*\}/g, '').replace(/\s+/g, ' ').trim();
}

export function extractJsonLdObjects(text: string): Array<{ line: number; raw: string; parsed?: Record<string, unknown> }> {
  if (!text.includes('JSON.stringify') && !text.includes('${') && /<script/i.test(text)) {
    const ast = extractHtmlAstSignals(text);
    if (ast.jsonLdObjects.length > 0) return ast.jsonLdObjects;
  }
  const out: Array<{ line: number; raw: string; parsed?: Record<string, unknown> }> = [];
  const matches = [...text.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  for (const m of matches) {
    const raw = (m[1] ?? '').trim();
    const line = text.slice(0, m.index ?? 0).split(/\r?\n/).length;
    if (!raw) continue;
    if (!raw.includes('${') && !raw.includes('JSON.stringify')) {
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        out.push({ line, raw, parsed });
      } catch {
        out.push({ line, raw });
      }
    } else {
      const typeMatches = [...raw.matchAll(/['"]?@type['"]?\s*:\s*['"]([A-Za-z0-9_]+)['"]/g)].map((x) => x[1]!);
      out.push({
        line,
        raw,
        parsed: typeMatches.length > 0 ? { '@context': 'https://schema.org', _jsxTypes: typeMatches, _rawJsx: raw } : undefined
      });
    }
  }
  return out;
}

export function validateSchemaOrgEntity(node: Record<string, unknown>): string[] {
  const rawType = node['@type'];
  const types = Array.isArray(rawType) ? rawType.map(String) : rawType ? [String(rawType)] : [];
  const missing: string[] = [];
  const hasField = (k: string) => node[k] !== undefined && node[k] !== null && node[k] !== '';

  for (const t of types) {
    if (t === 'Organization') {
      for (const req of ['name', 'url']) if (!hasField(req)) missing.push(`Organization.${req}`);
      if (!hasField('sameAs')) missing.push('Organization.sameAs (entity disambiguation links)');
    } else if (t === 'SoftwareApplication' || t === 'WebApplication') {
      for (const req of ['name', 'applicationCategory']) if (!hasField(req)) missing.push(`${t}.${req}`);
      if (!hasField('offers') && !hasField('operatingSystem')) missing.push(`${t}.offers|operatingSystem`);
    } else if (t === 'Product') {
      for (const req of ['name', 'description', 'offers']) if (!hasField(req)) missing.push(`Product.${req}`);
    } else if (t === 'Article' || t === 'BlogPosting' || t === 'TechArticle') {
      for (const req of ['headline', 'author', 'datePublished']) if (!hasField(req)) missing.push(`${t}.${req}`);
    } else if (t === 'FAQPage') {
      if (!Array.isArray(node.mainEntity) || node.mainEntity.length === 0) {
        missing.push('FAQPage.mainEntity (non-empty Question array)');
      }
    } else if (t === 'BreadcrumbList') {
      if (!Array.isArray(node.itemListElement) || node.itemListElement.length === 0) {
        missing.push('BreadcrumbList.itemListElement');
      }
    }
  }
  return missing;
}
