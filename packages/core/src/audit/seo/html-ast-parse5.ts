import { parse, defaultTreeAdapter } from 'parse5';
import { isUnsafeHrefScheme, stripHtmlTagsLinear } from '../../utils/platform.js';

interface P5Node {
  nodeName: string;
  tagName?: string;
  value?: string;
  attrs?: Array<{ name: string; value: string }>;
  childNodes?: P5Node[];
  sourceCodeLocation?: { startLine?: number; endLine?: number };
}
type P5Element = P5Node & { tagName: string };

export interface HtmlAstSignals {
  title: string;
  lang: string;
  hasViewportMeta: boolean;
  metaDesc: string;
  ogTitle: string;
  ogDescription: string;
  ogImage: string;
  twitterCard: string;
  canonical: string;
  hreflangs: Array<{ lang: string; href: string }>;
  h1Count: number;
  headingTree: Array<{ level: number; text: string }>;
  jsonLdCount: number;
  jsonLdTypes: string[];
  jsonLdObjects: Array<{ line: number; raw: string; parsed?: Record<string, unknown> }>;
  domNodeCount: number;
  imgsWithoutAlt: number;
  unnamedButtons: number;
  unlabeledInputs: number;
  hasMainLandmark: boolean;
  internalLinks: string[];
  unsafeLinks: Array<{ href: string; line: number }>;
  inlineScripts: Array<{ content: string; line: number }>;
  inlineStyleBlocks: Array<{ content: string; line: number }>;
  bodyTextLen: number;
  bodyTextSample: string;
}

function isElement(node: P5Node): node is P5Element {
  return defaultTreeAdapter.isElementNode(node as never);
}

function getAttr(el: P5Element, attrName: string): string {
  const lower = attrName.toLowerCase();
  return el.attrs?.find((a) => a.name.toLowerCase() === lower)?.value ?? '';
}

function hasAttr(el: P5Element, attrName: string): boolean {
  const lower = attrName.toLowerCase();
  return Boolean(el.attrs?.some((a) => a.name.toLowerCase() === lower));
}

function collectText(el: P5Node): string {
  if ('value' in el && typeof (el as { value?: unknown }).value === 'string') {
    return (el as { value: string }).value;
  }
  const children = (el as { childNodes?: P5Node[] }).childNodes;
  if (!children) return '';
  let out = '';
  for (const ch of children) {
    if (isElement(ch) && (ch.tagName === 'script' || ch.tagName === 'style' || ch.tagName === 'noscript')) {
      continue;
    }
    out += collectText(ch) + ' ';
  }
  return out.replace(/\s+/g, ' ').trim();
}

function collectRawChildText(el: P5Element): string {
  return (el.childNodes ?? [])
    .map((c) => ('value' in c && typeof (c as { value?: unknown }).value === 'string' ? (c as { value: string }).value : ''))
    .join('');
}

/**
 * Parse raw HTML into a standards-compliant HTML5 AST via `parse5`
 * and extract deterministic SEO, Accessibility, and DOM security signals cleanly.
 */
export function extractHtmlAstSignals(rawHtml: string, _pageUrl = ''): HtmlAstSignals {
  const doc = parse(rawHtml, { sourceCodeLocationInfo: true });

  let title = '';
  let lang = '';
  let hasViewportMeta = false;
  let metaDesc = '';
  let ogTitle = '';
  let ogDescription = '';
  let ogImage = '';
  let twitterCard = '';
  let canonical = '';
  const hreflangs: Array<{ lang: string; href: string }> = [];
  let h1Count = 0;
  const headingTree: Array<{ level: number; text: string }> = [];
  let jsonLdCount = 0;
  const jsonLdTypes: string[] = [];
  const jsonLdObjects: Array<{ line: number; raw: string; parsed?: Record<string, unknown> }> = [];
  let domNodeCount = 0;
  let imgsWithoutAlt = 0;
  let unnamedButtons = 0;
  let unlabeledInputs = 0;
  let hasMainLandmark = false;
  const internalLinks: string[] = [];
  const unsafeLinks: Array<{ href: string; line: number }> = [];
  const inlineScripts: Array<{ content: string; line: number }> = [];
  const inlineStyleBlocks: Array<{ content: string; line: number }> = [];
  const labelForIds = new Set<string>();
  const rawInputControls: P5Element[] = [];
  let bodyTextSample = '';

  const walk = (node: P5Node, insideLabel: boolean) => {
    if (isElement(node)) {
      domNodeCount++;
      const tag = node.tagName.toLowerCase();
      const line = node.sourceCodeLocation?.startLine ?? 1;

      if (tag === 'html') {
        const l = getAttr(node, 'lang');
        if (l) lang = l.trim();
      } else if (tag === 'title' && !title) {
        title = collectRawChildText(node).replace(/\s+/g, ' ').trim();
      } else if (tag === 'meta') {
        const name = getAttr(node, 'name').toLowerCase();
        const prop = getAttr(node, 'property').toLowerCase();
        const content = getAttr(node, 'content').trim();
        if (name === 'viewport') hasViewportMeta = true;
        if (name === 'description' && !metaDesc) metaDesc = content;
        if (name === 'twitter:card' && !twitterCard) twitterCard = content;
        if (prop === 'og:title' && !ogTitle) ogTitle = content;
        if (prop === 'og:description' && !ogDescription) ogDescription = content;
        if (prop === 'og:image' && !ogImage) ogImage = content;
      } else if (tag === 'link') {
        const rel = getAttr(node, 'rel').toLowerCase();
        const href = getAttr(node, 'href').trim();
        if (rel.split(/\s+/).includes('canonical') && !canonical) canonical = href;
        if (rel.split(/\s+/).includes('alternate')) {
          const hl = getAttr(node, 'hreflang').trim();
          if (hl && href) hreflangs.push({ lang: hl, href });
        }
      } else if (tag === 'main' || getAttr(node, 'role').toLowerCase() === 'main') {
        hasMainLandmark = true;
      } else if (/^h([1-6])$/.test(tag)) {
        const level = Number(tag.slice(1));
        if (level === 1) h1Count++;
        if (headingTree.length < 24) {
          headingTree.push({ level, text: collectText(node).slice(0, 80) });
        }
      } else if (tag === 'img') {
        const ariaHidden = getAttr(node, 'aria-hidden').toLowerCase() === 'true';
        if (!ariaHidden && !hasAttr(node, 'alt')) {
          imgsWithoutAlt++;
        }
      } else if (tag === 'button') {
        const txt = collectText(node);
        const aria = getAttr(node, 'aria-label') || getAttr(node, 'title') || getAttr(node, 'aria-labelledby');
        if (!txt && !aria.trim()) unnamedButtons++;
      } else if (tag === 'label') {
        const target = getAttr(node, 'for').trim();
        if (target) labelForIds.add(target);
      } else if ((tag === 'input' || tag === 'select' || tag === 'textarea') && getAttr(node, 'type').toLowerCase() !== 'hidden') {
        if (!insideLabel && !getAttr(node, 'aria-label').trim() && !getAttr(node, 'aria-labelledby').trim()) {
          rawInputControls.push(node);
        }
      } else if (tag === 'a') {
        const href = getAttr(node, 'href').trim();
        if (href && isUnsafeHrefScheme(href)) {
          unsafeLinks.push({ href, line });
        } else if (href && !href.startsWith('#') && !href.startsWith('mailto:') && internalLinks.length < 40) {
          internalLinks.push(href);
        }
      } else if (tag === 'script') {
        const scriptType = getAttr(node, 'type').toLowerCase();
        const raw = collectRawChildText(node).trim();
        if (scriptType === 'application/ld+json' && raw) {
          jsonLdCount++;
          try {
            const parsed = JSON.parse(raw) as Record<string, unknown>;
            if (typeof parsed['@type'] === 'string') jsonLdTypes.push(parsed['@type']);
            if (Array.isArray(parsed['@graph'])) {
              for (const item of parsed['@graph'] as Array<Record<string, unknown>>) {
                if (typeof item?.['@type'] === 'string') jsonLdTypes.push(item['@type']);
              }
            }
            jsonLdObjects.push({ line, raw, parsed });
          } catch {
            jsonLdObjects.push({ line, raw });
          }
        } else if (raw) {
          inlineScripts.push({ content: raw, line });
        }
      } else if (tag === 'style') {
        const css = collectRawChildText(node).trim();
        if (css) inlineStyleBlocks.push({ content: css, line });
      } else if (tag === 'body' && !bodyTextSample) {
        bodyTextSample = collectText(node);
      }

      const nextInsideLabel = insideLabel || tag === 'label';
      for (const ch of node.childNodes ?? []) {
        walk(ch, nextInsideLabel);
      }
      return;
    }

    const childList = (node as { childNodes?: P5Node[] }).childNodes;
    if (childList) {
      for (const ch of childList) walk(ch, insideLabel);
    }
  };

  walk(doc as unknown as P5Node, false);

  for (const ctrl of rawInputControls) {
    const id = getAttr(ctrl, 'id').trim();
    const titleAttr = getAttr(ctrl, 'title').trim();
    if ((!id || !labelForIds.has(id)) && !titleAttr) {
      unlabeledInputs++;
    }
  }

  const fallbackPlain = bodyTextSample || stripHtmlTagsLinear(rawHtml);

  return {
    title,
    lang,
    hasViewportMeta,
    metaDesc,
    ogTitle,
    ogDescription,
    ogImage,
    twitterCard,
    canonical,
    hreflangs,
    h1Count,
    headingTree,
    jsonLdCount,
    jsonLdTypes,
    jsonLdObjects,
    domNodeCount,
    imgsWithoutAlt,
    unnamedButtons,
    unlabeledInputs,
    hasMainLandmark,
    internalLinks,
    unsafeLinks,
    inlineScripts,
    inlineStyleBlocks,
    bodyTextLen: fallbackPlain.length,
    bodyTextSample: fallbackPlain.slice(0, 4000)
  };
}
