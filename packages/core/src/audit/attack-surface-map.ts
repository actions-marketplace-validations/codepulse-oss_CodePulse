import fs from 'node:fs/promises';
import path from 'node:path';
import { isIgnoredAssetFile, isLikelyMinifiedContent, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export type EntrypointKind = 'rest' | 'graphql' | 'websocket' | 'rpc' | 'webhook' | 'cron' | 'server_action';

export interface AttackSurfaceEntrypoint {
  id: string;
  file: string;
  line: number;
  method: string;
  route: string;
  framework: string;
  kind: EntrypointKind;
  hasAuthMiddleware: boolean;
  hasOwnershipCheck: boolean;
  hasRateLimit: boolean;
  sensitiveSinks: string[];
  bolaRisk: 'high' | 'medium' | 'low';
  riskScore: number;
}

export interface AttackSurfaceMapResult {
  entrypoints: AttackSurfaceEntrypoint[];
  summary: {
    total: number;
    unauthenticated: number;
    highBolaRisk: number;
    missingRateLimit: number;
    byFramework: Record<string, number>;
    byKind: Record<string, number>;
  };
}

const AUTH_MIDDLEWARE_RE =
  /\b(?:requireAuth|authenticate|isAuthenticated|verifyJwt|verifyToken|jwtAuth|authMiddleware|withAuth|getServerSession|getSession|currentUser|auth\(\)|Depends\s*\(\s*get_current_user|login_required|permission_classes|@PreAuthorize|@Secured|before_action\s+:authenticate|UseGuards|authGuard|requireAdmin|checkPermission|verifyGitHubWebhookSignature|verifyWebhookSignature|constructEvent|timingSafeEqual)\b/i;

const OWNERSHIP_CHECK_RE =
  /\b(?:owner_?id|user_?id|account_?id|org_?id|tenant_?id)\s*(?:===|==|!==|!=)\s*(?:session|req\.user|user|currentUser|auth)|where\s*\([^)]*(?:userId|user_id|ownerId|tenantId)\b|RLS|ENABLE\s+ROW\s+LEVEL\s+SECURITY/i;

const RATE_LIMIT_RE =
  /\b(?:rateLimit|rate_limit|fastifyRateLimit|limiter|throttle|SlowAPI|@Throttle|Ratelimit|checkRateLimit|upstash\/ratelimit)\b/i;

const SENSITIVE_SINKS: Array<{ name: string; re: RegExp }> = [
  { name: 'sql', re: /\.(?:query|execute|raw|\$queryRawUnsafe)\s*\(/i },
  { name: 'shell', re: /\b(?:execSync|execFile|spawnSync|subprocess\.(?:run|Popen)|os\.system|child_process)\b/i },
  { name: 'ssrf_fetch', re: /\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post)|http\.Get)\s*\(/i },
  { name: 'fs_io', re: /\b(?:fs\.(?:readFile|writeFile|rm|unlink)|open\s*\()/i },
  { name: 'payment_db', re: /\b(?:stripe\.|charges\.create|refund|balance|wallet|transfer|prisma\.|db\.(?:insert|update|delete))\b/i },
  { name: 'deser_eval', re: /\b(?:eval\s*\(|new\s+Function|pickle\.loads|yaml\.load\s*\()/i }
];

function inferKind(route: string, file: string, snippet: string): EntrypointKind {
  if (/webhook/i.test(route) || /webhook/i.test(file)) return 'webhook';
  if (/graphql/i.test(route) || /\b(?:type\s+Query|type\s+Mutation|@Query|@Mutation)\b/.test(snippet)) return 'graphql';
  if (/\b(?:websocket|ws\b|socket\.on|@SubscribeMessage)\b/i.test(snippet) || /\/ws\b/i.test(route)) return 'websocket';
  if (/\bcron\b|schedule|@Scheduled/i.test(file + ' ' + snippet)) return 'cron';
  if (/['"]use server['"]/.test(snippet)) return 'server_action';
  if (/\btrpc\b|publicProcedure|protectedProcedure/i.test(snippet)) return 'rpc';
  return 'rest';
}

function lineNumberAt(content: string, idx: number): number {
  let ln = 1;
  for (let i = 0; i < idx && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) ln++;
  }
  return ln;
}

/**
 * White-Box Attack Surface Mapper (Layer 3):
 * Extracts HTTP/REST/GraphQL/WS/RPC/Webhook/Cron/Server-Action entrypoints across
 * Node/TS, Python, Go, Java, and Ruby, mapping Auth -> Ownership (BOLA) -> Rate Limit -> Sinks.
 */
export async function buildAttackSurfaceMap(options: {
  repoPath: string;
  files: string[];
}): Promise<AttackSurfaceMapResult> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const entrypoints: AttackSurfaceEntrypoint[] = [];
  const seen = new Set<string>();

  for (const rawRel of options.files) {
    const file = toPosixPath(rawRel);
    if (isIgnoredAssetFile(file)) continue;
    if (/(?:^|\/)(?:__tests__|tests?|spec|benchmarks?|fixtures?|e2e)\/|\.(?:test|spec|min|d)\./i.test(file)) continue;
    const ext = path.posix.extname(file).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts', '.py', '.go', '.java', '.kt', '.rb'].includes(ext)) continue;

    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, file);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size === 0 || st.size > 400_000) continue;
      content = await fs.readFile(abs, 'utf8');
      if (isLikelyMinifiedContent(content, file)) continue;
    } catch {
      continue;
    }

    const hasGlobalAuthUse = /\b(?:app|router|server|fastify)\.use\s*\([^)]*(?:requireAuth|authenticate|isAuthenticated|verifyJwt|authMiddleware|withAuth)\b/i.test(
      content.slice(0, 1800)
    );
    const pushEntry = (line: number, method: string, route: string, framework: string, rawLocalWin: string) => {
      const key = `${file}:${line}:${method.toUpperCase()}:${route}`;
      if (seen.has(key)) return;
      seen.add(key);

      // Slice strictly up to the next route handler declaration so sibling routes never bleed auth/sinks
      const nextRouteIdx = rawLocalWin.slice(10).search(/\n\s*(?:(?:app|router|server|fastify|api)\.(?:get|post|put|patch|delete|all)\s*\(|@(?:app|router|bp)\.(?:get|post|put|patch|delete|route)\s*\(|@(?:Get|Post|Put|Patch|Delete))/i);
      const localWin = nextRouteIdx >= 0 ? rawLocalWin.slice(0, nextRouteIdx + 10) : rawLocalWin;

      const hasAuthMiddleware = AUTH_MIDDLEWARE_RE.test(localWin) || hasGlobalAuthUse;
      const hasOwnershipCheck = OWNERSHIP_CHECK_RE.test(localWin);
      const hasRateLimit = RATE_LIMIT_RE.test(localWin) || /\b(?:app|router|server|fastify)\.use\s*\([^)]*rateLimit/i.test(content);
      const sensitiveSinks = SENSITIVE_SINKS.filter((s) => s.re.test(localWin)).map((s) => s.name);
      const hasIdParam = /[:{<]\s*(?:id|userId|user_id|orderId|accountId|orgId|docId|slug)\b/i.test(route);
      const isMutating = /^(?:POST|PUT|PATCH|DELETE)$/i.test(method);

      const bolaRisk: 'high' | 'medium' | 'low' =
        hasIdParam && !hasOwnershipCheck && !hasAuthMiddleware
          ? 'high'
          : hasIdParam && !hasOwnershipCheck
            ? 'medium'
            : 'low';

      let riskScore = 20;
      if (!hasAuthMiddleware) riskScore += 30;
      if (isMutating) riskScore += 15;
      if (bolaRisk === 'high') riskScore += 25;
      else if (bolaRisk === 'medium') riskScore += 12;
      if (!hasRateLimit && isMutating) riskScore += 8;
      riskScore += Math.min(20, sensitiveSinks.length * 7);
      riskScore = Math.min(100, riskScore);

      entrypoints.push({
        id: `as-${entrypoints.length + 1}`,
        file,
        line,
        method: method.toUpperCase(),
        route,
        framework,
        kind: inferKind(route, file, localWin),
        hasAuthMiddleware,
        hasOwnershipCheck,
        hasRateLimit,
        sensitiveSinks,
        bolaRisk,
        riskScore
      });
    };

    // Node/TS: Express / Fastify / Hono
    if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts'].includes(ext)) {
      const nodeRouteRe = /\b(?:app|router|server|fastify|api)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]/gi;
      for (const m of content.matchAll(nodeRouteRe)) {
        const idx = m.index ?? 0;
        const win = content.slice(idx, Math.min(content.length, idx + 1400));
        pushEntry(lineNumberAt(content, idx), m[1]!, m[2]!, 'node-http', win);
      }

      // Next.js App Router / Pages API handlers
      if (/(?:^|\/)(?:src\/)?app\/.*\/route\.(?:ts|tsx|js|jsx)$/i.test(file)) {
        const routePath = '/' + file.replace(/^(?:.*\/)?app\//i, '').replace(/\/route\.[^.]+$/i, '');
        for (const m of content.matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b/g)) {
          const idx = m.index ?? 0;
          pushEntry(lineNumberAt(content, idx), m[1]!, routePath, 'nextjs-app', content.slice(idx, Math.min(content.length, idx + 1600)));
        }
      }

      // NestJS decorators
      for (const m of content.matchAll(/@(Get|Post|Put|Patch|Delete)\s*\(\s*['"`]?([^'"`)]*)['"`]?\s*\)/g)) {
        const idx = m.index ?? 0;
        pushEntry(lineNumberAt(content, idx), m[1]!, `/${(m[2] || '').replace(/^\/+/, '')}`, 'nestjs', content.slice(idx, Math.min(content.length, idx + 1200)));
      }
    }

    // Python: FastAPI / Flask
    if (ext === '.py') {
      for (const m of content.matchAll(/@(?:app|router|bp)\.(get|post|put|patch|delete|route)\s*\(\s*['"]([^'"]+)['"]/gi)) {
        const idx = m.index ?? 0;
        pushEntry(lineNumberAt(content, idx), m[1] === 'route' ? 'ANY' : m[1]!, m[2]!, 'python-web', content.slice(idx, Math.min(content.length, idx + 1200)));
      }
    }

    // Go: Gin / Fiber / net/http
    if (ext === '.go') {
      for (const m of content.matchAll(/\b(?:r|router|app|group|v1)\.(GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*"([^"]+)"/g)) {
        const idx = m.index ?? 0;
        pushEntry(lineNumberAt(content, idx), m[1] === 'HandleFunc' ? 'ANY' : m[1]!, m[2]!, 'go-http', content.slice(idx, Math.min(content.length, idx + 1200)));
      }
    }

    // Java/Kotlin: Spring Boot
    if (ext === '.java' || ext === '.kt') {
      for (const m of content.matchAll(/@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/g)) {
        const idx = m.index ?? 0;
        pushEntry(lineNumberAt(content, idx), m[1] === 'Request' ? 'ANY' : m[1]!, m[2]!, 'spring', content.slice(idx, Math.min(content.length, idx + 1200)));
      }
    }

    // Ruby: Rails routes
    if (ext === '.rb' && /routes\.rb$/i.test(file)) {
      for (const m of content.matchAll(/^\s*(get|post|put|patch|delete)\s+['"]([^'"]+)['"]/gim)) {
        const idx = m.index ?? 0;
        pushEntry(lineNumberAt(content, idx), m[1]!, m[2]!, 'rails', content.slice(idx, Math.min(content.length, idx + 400)));
      }
    }
  }

  entrypoints.sort((a, b) => b.riskScore - a.riskScore || a.route.localeCompare(b.route));
  const byFramework: Record<string, number> = {};
  const byKind: Record<string, number> = {};
  for (const e of entrypoints) {
    byFramework[e.framework] = (byFramework[e.framework] ?? 0) + 1;
    byKind[e.kind] = (byKind[e.kind] ?? 0) + 1;
  }

  return {
    entrypoints,
    summary: {
      total: entrypoints.length,
      unauthenticated: entrypoints.filter((e) => !e.hasAuthMiddleware).length,
      highBolaRisk: entrypoints.filter((e) => e.bolaRisk === 'high').length,
      missingRateLimit: entrypoints.filter((e) => !e.hasRateLimit && /^(?:POST|PUT|PATCH|DELETE)$/.test(e.method)).length,
      byFramework,
      byKind
    }
  };
}
