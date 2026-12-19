import fs from 'node:fs/promises';
import path from 'node:path';
import { toPosixPath } from '../utils/platform.js';

export type ProjectFrameworkId =
  | 'astro-source'
  | 'astro-static-output'
  | 'nextjs-app'
  | 'nextjs-pages'
  | 'sveltekit'
  | 'nuxt'
  | 'vite-spa'
  | 'vercel-serverless'
  | 'express-node'
  | 'python'
  | 'static-html'
  | 'unknown';

export interface DetectedProjectFramework {
  id: ProjectFrameworkId;
  label: string;
  isStaticRoot: boolean;
  hasVercelConfig: boolean;
  vercelOutputDirectory?: string;
  publicDir: string; // '.' for static-root output, 'public' for framework source repos
  llmsPath: string;
  llmsFullPath: string;
  robotsPath: string;
  sitemapPath: string;
  redirectHint: string;
  brandName: string;
}

function cleanBrandCandidate(raw: string): string {
  const cleaned = raw
    .replace(/^@[^/]+\//, '')
    .replace(/[-_]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return '';
  // Title-case kebab names nicely (e.g., "starshift-tech" -> "Starshift Tech")
  return cleaned.replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
}

/**
 * Auto-detect repository framework/deployment layout so recommendations, asset paths,
 * and redirect hints always match the actual project stack (never hardcoded to Next.js).
 */
export async function detectProjectFramework(
  repoPath: string,
  files: string[]
): Promise<DetectedProjectFramework> {
  const posixFiles = files.map(toPosixPath);
  const fileSet = new Set(posixFiles.map((f) => f.toLowerCase()));

  let pkgName = '';
  let deps: Record<string, string> = {};
  try {
    const pkgRaw = await fs.readFile(path.join(repoPath, 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as {
      name?: string;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    pkgName = typeof pkg.name === 'string' ? pkg.name : '';
    deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
  } catch {
    // non-Node or static repo
  }

  let hasVercelConfig = fileSet.has('vercel.json');
  let vercelOutputDirectory: string | undefined;
  if (hasVercelConfig) {
    try {
      const vRaw = await fs.readFile(path.join(repoPath, 'vercel.json'), 'utf8');
      const vj = JSON.parse(vRaw) as { outputDirectory?: string };
      if (typeof vj.outputDirectory === 'string') {
        vercelOutputDirectory = vj.outputDirectory.trim();
      }
    } catch {
      // malformed vercel.json
    }
  }

  const hasAstroConfig = posixFiles.some((f) => /(?:^|\/)astro\.config\.[a-z]+$/i.test(f));
  const hasAstroSourceFiles = posixFiles.some((f) => /\.astro$/i.test(f));
  const hasAstroOutputDir = await fs
    .access(path.join(repoPath, '_astro'))
    .then(() => true)
    .catch(() => false);
  const hasNextConfig = posixFiles.some((f) => /(?:^|\/)next\.config\.[a-z]+$/i.test(f));
  const hasNextAppDir = posixFiles.some((f) => /(?:^|\/)(?:src\/)?app\/(?:layout|page)\.(?:tsx|jsx|ts|js)$/i.test(f));
  const hasNextPagesDir = posixFiles.some((f) => /(?:^|\/)(?:src\/)?pages\/.+\.(?:tsx|jsx|ts|js)$/i.test(f));
  const hasSvelteConfig = posixFiles.some((f) => /(?:^|\/)svelte\.config\.[a-z]+$/i.test(f));
  const hasNuxtConfig = posixFiles.some((f) => /(?:^|\/)nuxt\.config\.[a-z]+$/i.test(f));
  const hasViteConfig = posixFiles.some((f) => /(?:^|\/)vite\.config\.[a-z]+$/i.test(f));
  const hasRootIndexHtml = fileSet.has('index.html');
  const hasPublicDir = posixFiles.some((f) => f.startsWith('public/'));
  const hasApiDir = posixFiles.some((f) => /(?:^|\/)api\/.+\.(?:ts|js|mjs|py)$/i.test(f));
  const hasPython =
    fileSet.has('pyproject.toml') ||
    fileSet.has('requirements.txt') ||
    posixFiles.some((f) => /\.py$/i.test(f));

  const isStaticRoot =
    vercelOutputDirectory === '.' ||
    (hasRootIndexHtml && !hasPublicDir && !hasNextConfig && !hasAstroSourceFiles);

  let id: ProjectFrameworkId = 'unknown';
  let label = 'Generic Repository';
  if (hasAstroConfig || hasAstroSourceFiles || deps.astro) {
    id = 'astro-source';
    label = 'Astro';
  } else if (hasAstroOutputDir && hasRootIndexHtml) {
    id = 'astro-static-output';
    label = hasVercelConfig ? 'Astro Static Output (Vercel)' : 'Astro Static Output';
  } else if (hasNextConfig || deps.next) {
    if (hasNextAppDir) {
      id = 'nextjs-app';
      label = 'Next.js (App Router)';
    } else if (hasNextPagesDir) {
      id = 'nextjs-pages';
      label = 'Next.js (Pages Router)';
    } else {
      id = 'nextjs-app';
      label = 'Next.js';
    }
  } else if (hasSvelteConfig || deps['@sveltejs/kit']) {
    id = 'sveltekit';
    label = 'SvelteKit';
  } else if (hasNuxtConfig || deps.nuxt) {
    id = 'nuxt';
    label = 'Nuxt';
  } else if (hasViteConfig || deps.vite) {
    id = 'vite-spa';
    label = 'Vite SPA';
  } else if (hasVercelConfig && hasApiDir && hasRootIndexHtml) {
    id = 'vercel-serverless';
    label = 'Static Site + Vercel Serverless Functions';
  } else if (deps.express || deps.fastify || deps.hono || deps.koa) {
    id = 'express-node';
    label = 'Node.js / Express API';
  } else if (hasRootIndexHtml || posixFiles.some((f) => /\.html?$/i.test(f))) {
    id = 'static-html';
    label = hasVercelConfig ? 'Static HTML (Vercel)' : 'Static HTML';
  } else if (hasPython) {
    id = 'python';
    label = 'Python';
  }

  const publicDir = isStaticRoot || id === 'astro-static-output' ? '.' : 'public';
  const prefix = publicDir === '.' ? '' : `${publicDir}/`;

  let redirectHint = 'Use HTTP 301/308 server redirects configured at your hosting provider or reverse proxy.';
  if (hasVercelConfig || id === 'astro-static-output' || id === 'vercel-serverless') {
    redirectHint =
      'Configure permanent HTTP 301/308 redirects in `vercel.json` (`"redirects": [{ "source": "/old", "destination": "/new", "permanent": true }]`).';
  } else if (id === 'nextjs-app' || id === 'nextjs-pages') {
    redirectHint =
      'Use framework server redirects (`redirect()` in Next.js RSC or `redirects()` in `next.config.*` with `permanent: true`).';
  } else if (id === 'astro-source') {
    redirectHint = 'Configure permanent redirects in `astro.config.*` (`redirects: { "/old": "/new" }`) or your host config.';
  } else if (id === 'nuxt') {
    redirectHint = 'Configure server redirects via `routeRules` in `nuxt.config.*`.';
  } else if (id === 'sveltekit') {
    redirectHint = 'Throw `redirect(308, "/new")` inside `+page.server.ts` / `+layout.server.ts`.';
  }

  const brandName =
    cleanBrandCandidate(pkgName) || cleanBrandCandidate(path.basename(repoPath)) || 'Your Site';

  return {
    id,
    label,
    isStaticRoot,
    hasVercelConfig,
    ...(vercelOutputDirectory ? { vercelOutputDirectory } : {}),
    publicDir,
    llmsPath: `${prefix}llms.txt`,
    llmsFullPath: `${prefix}llms-full.txt`,
    robotsPath: `${prefix}robots.txt`,
    sitemapPath: `${prefix}sitemap.xml`,
    redirectHint,
    brandName
  };
}
