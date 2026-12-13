import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { mapSeverityToTier, type AstNodeRecord, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';
import { runPolicyVsCodeOracle } from './policy-code-oracle.js';

interface SqlColumnInfo {
  table: string;
  columns: string[];
  file: string;
  line: number;
}

interface RouteInfo {
  method: string;
  routePath: string;
  file: string;
  line: number;
  handlerWindow: string;
}

interface FetchCallInfo {
  method: string;
  urlPath: string;
  file: string;
  line: number;
  snippet: string;
}

function makeFindingId(seed: string): string {
  return `radar-${crypto.createHash('sha1').update(seed).digest('hex').slice(0, 10)}`;
}

export interface RadarRepoScope {
  repoId?: string;
  repoPath: string;
  astNodes: AstNodeRecord[];
}

interface ScopedNode extends AstNodeRecord {
  __ownerRoot: string;
  __ownerRepoId?: string;
}

interface ScopedSchemaInfo extends SqlColumnInfo {
  ownerRoot: string;
}

interface ScopedRouteInfo extends RouteInfo {
  ownerRoot: string;
}

interface ScopedFetchInfo extends FetchCallInfo {
  ownerRoot: string;
}

/**
 * Cross-Layer Contract & Drift Radar:
 * Connects DB Schemas/Migrations (*.sql, schema.prisma) <-> Backend API Routes <-> Frontend Fetch Calls
 * across either a single repository or multiple linked microservice/monorepo roots in one unified pass.
 */
export async function runCrossLayerDriftRadar(
  repoPathOrRepos: string | RadarRepoScope[],
  astNodes: AstNodeRecord[] = []
): Promise<ReviewFinding[]> {
  const scopes: Array<{ repoId?: string; safeRoot: string; nodes: AstNodeRecord[] }> = Array.isArray(repoPathOrRepos)
    ? repoPathOrRepos.map((r) => ({
        repoId: r.repoId,
        safeRoot: resolveSafeDirectory(r.repoPath),
        nodes: r.astNodes
      }))
    : [{ safeRoot: resolveSafeDirectory(repoPathOrRepos), nodes: astNodes }];

  if (scopes.length === 0) return [];
  const findings: ReviewFinding[] = [];
  const scopedNodes: ScopedNode[] = [];
  const sqlSchemas: ScopedSchemaInfo[] = [];
  const backendRoutes: ScopedRouteInfo[] = [];
  const frontendFetches: ScopedFetchInfo[] = [];

  for (const scope of scopes) {
    const scopeFiles = Array.from(new Set(scope.nodes.map((n) => n.file)));
    for (const n of scope.nodes) {
      scopedNodes.push({ ...n, __ownerRoot: scope.safeRoot, __ownerRepoId: scope.repoId });
    }
    const [schemas, routes, fetches] = await Promise.all([
      extractSchemas(scope.safeRoot, scopeFiles),
      extractBackendRoutes(scope.safeRoot, scope.nodes),
      extractFrontendFetches(scope.safeRoot, scopeFiles)
    ]);
    sqlSchemas.push(...schemas.map((s) => ({ ...s, ownerRoot: scope.safeRoot })));
    backendRoutes.push(...routes.map((r) => ({ ...r, ownerRoot: scope.safeRoot })));
    frontendFetches.push(...fetches.map((fc) => ({ ...fc, ownerRoot: scope.safeRoot })));
  }

  const STANDARD_AUDIT_COLUMNS = new Set(['id', 'created_at', 'updated_at', 'deleted_at']);

  // 1. DB Schema <-> Backend Interfaces & Query Payload Drift
  const tsInterfaces = scopedNodes.filter((n) => n.kind === 'interface');
  for (const schema of sqlSchemas) {
    const singular = schema.table.replace(/s$/i, '').toLowerCase();
    const iface = tsInterfaces.find(
      (n) => n.name.toLowerCase() === schema.table.toLowerCase() || n.name.toLowerCase() === singular
    );
    if (iface) {
      let text = '';
      try {
        text = await fs.readFile(safeResolveInside(iface.__ownerRoot, iface.file), 'utf8');
      } catch {
        text = '';
      }
      const block = text.split(/\r?\n/).slice(iface.lineStart - 1, iface.lineEnd).join('\n');

      // Detect snake_case vs naming drift (e.g. DB `phone` vs TS `phone_number`)
      for (const col of schema.columns) {
        if (STANDARD_AUDIT_COLUMNS.has(col.toLowerCase())) continue;
        const camel = col.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase());
        const hasExact = new RegExp(`\\b(?:${col}|${camel})\\b`).test(block);
        if (!hasExact && col.length >= 3) {
          const head = col.split('_')[0] ?? '';
          const similar = head.length >= 3
            ? new RegExp(`\\b${col}_[a-z0-9_]+\\b|\\b${head}_[A-Za-z0-9_]+\\b|\\b${head}[A-Z][A-Za-z0-9_]*\\b`).exec(block)
            : null;
          if (similar) {
            findings.push({
              id: makeFindingId(`col-drift:${schema.table}:${iface.file}:${col}:${similar[0]}`),
              severity: 'high',
              tier: mapSeverityToTier('high'),
              confidence: 0.86,
              category: 'migration-drift',
              title: `Cross-layer field drift: DB "${schema.table}.${col}" vs TS "${iface.name}.${similar[0]}"`,
              body: `Schema \`${schema.file}:${schema.line}\` defines column \`${col}\`, whereas TypeScript model \`${iface.name}\` in \`${iface.file}:${iface.lineStart}\` declares \`${similar[0]}\`.`,
              file: iface.file,
              line_start: iface.lineStart,
              line_end: iface.lineEnd,
              symbol: iface.name,
              source: 'ast',
              blast_radius: {
                risk_score: 68,
                direct_callers: [],
                affected_tests: [],
                impacted_files: [schema.file]
              },
              recommendation: `Align \`${iface.name}\` field \`${similar[0]}\` with database column \`${col}\` (or add an explicit mapper).`,
              status: 'open'
            });
          }
        }

        // Currency unit mismatch check (cents vs float/decimal)
        if (/_cents$/i.test(col)) {
          const base = col.replace(/_cents$/i, '');
          if (new RegExp(`\\b${base}\\s*:\\s*number\\b`).test(block) && !block.includes(col) && !block.includes(`${base}Cents`)) {
            findings.push({
              id: makeFindingId(`unit-drift:${schema.table}:${iface.file}:${col}`),
              severity: 'high',
              tier: mapSeverityToTier('high'),
              confidence: 0.84,
              category: 'finance',
              title: `Currency unit mismatch: DB "${col}" (cents) vs TS "${base}: number"`,
              body: `Database stores integer minor units (\`${col}\`) in \`${schema.file}\`, while \`${iface.name}\` exposes \`${base}\` without \`_cents\`/\`Cents\` suffix, risking 100x scaling bugs.`,
              file: iface.file,
              line_start: iface.lineStart,
              line_end: iface.lineEnd,
              symbol: iface.name,
              source: 'ast',
              blast_radius: {
                risk_score: 82,
                direct_callers: [],
                affected_tests: [],
                impacted_files: [schema.file]
              },
              recommendation: `Rename/map \`${base}\` explicitly to \`${base}Cents\` or convert deterministically at the boundary.`,
              status: 'open'
            });
          }
        }
      }
    }
  }

  // 2. Backend Mutating Routes <-> Admin RBAC & CSRF Checks
  for (const route of backendRoutes) {
    const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(route.method);
    if (!isMutating) continue;
    const isPublicAllowlist = /\/(health|login|signin|signup|register|webhook|device\/start|device\/poll)/i.test(
      route.routePath
    );

    if (/\/admin\b|\/billing\b|\/refund\b/i.test(route.routePath)) {
      const hasRoleCheck = /(?:super_admin|isAdmin|requireAdmin|requireRole|roles?\.includes\(['"]admin|checkPermission|authorize|preHandler|authMiddleware|verifyAuthToken)/i.test(
        route.handlerWindow
      );
      if (!hasRoleCheck) {
        findings.push({
          id: makeFindingId(`admin-rbac:${route.file}:${route.line}:${route.routePath}`),
          severity: 'critical',
          tier: mapSeverityToTier('critical'),
          confidence: 0.85,
          category: 'auth',
          title: `Privileged route "${route.method} ${route.routePath}" lacks explicit role/RBAC guard`,
          body: `Admin/billing route \`${route.method} ${route.routePath}\` in \`${route.file}:${route.line}\` has no visible role check (\`requireAdmin\`, \`super_admin\`, \`roles.includes\`) in its handler scope.`,
          file: route.file,
          line_start: route.line,
          line_end: route.line,
          symbol: `${route.method} ${route.routePath}`,
          source: 'ast',
          blast_radius: { risk_score: 90, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: 'Enforce strict RBAC role verification before executing privileged operations.',
          status: 'open'
        });
      }
    }

    // Next.js Server Actions (/action/*) enforce built-in Origin === Host CSRF validation at the framework boundary
    if (!isPublicAllowlist && !route.routePath.startsWith('/action/') && /(?:cookies?|session)/i.test(route.handlerWindow)) {
      const hasCsrf = /(?:csrf|xsrf|x-csrf-token|sameSite|origin)/i.test(route.handlerWindow);
      if (!hasCsrf) {
        findings.push({
          id: makeFindingId(`csrf:${route.file}:${route.line}:${route.routePath}`),
          severity: 'high',
          tier: mapSeverityToTier('high'),
          confidence: 0.78,
          category: 'security',
          title: `Cookie/session mutating route "${route.method} ${route.routePath}" missing CSRF/Origin check`,
          body: `Route \`${route.method} ${route.routePath}\` uses session/cookies without a visible CSRF token or Origin check.`,
          file: route.file,
          line_start: route.line,
          line_end: route.line,
          source: 'ast',
          blast_radius: { risk_score: 74, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: 'Validate CSRF token or strict Origin header on cookie-authenticated mutations.',
          status: 'open'
        });
      }
    }
  }

  // 3. Frontend Fetch Calls <-> Backend Routes Contract Verification
  if (backendRoutes.length > 0 && frontendFetches.length > 0) {
    const routeSignatures = backendRoutes.map((r) => ({
      method: r.method,
      regex: new RegExp('^' + r.routePath.replace(/:[A-Za-z0-9_]+/g, '[^/]+').replace(/\$\{[^}]+\}/g, '[^/]+') + '$')
    }));

    for (const fc of frontendFetches) {
      if (!fc.urlPath.startsWith('/api/')) continue;
      const cleanPath = fc.urlPath.split('?')[0] ?? fc.urlPath;
      const normalizedFetch = cleanPath.replace(/\$\{[^}]+\}/g, 'PARAM');
      const matched = routeSignatures.some(
        (rs) => (rs.method === fc.method || rs.method === 'USE') && rs.regex.test(normalizedFetch)
      );
      if (!matched) {
        findings.push({
          id: makeFindingId(`fetch-drift:${fc.file}:${fc.line}:${fc.method}:${cleanPath}`),
          severity: 'medium',
          tier: mapSeverityToTier('medium'),
          confidence: 0.76,
          category: 'migration-drift',
          title: `Frontend fetch "${fc.method} ${cleanPath}" has no matching backend route`,
          body: `Client call \`${fc.method} ${cleanPath}\` at \`${fc.file}:${fc.line}\` does not match any registered backend route in the AST graph.`,
          file: fc.file,
          line_start: fc.line,
          line_end: fc.line,
          source: 'ast',
          blast_radius: { risk_score: 52, direct_callers: [], affected_tests: [], impacted_files: [] },
          recommendation: 'Verify the endpoint path and HTTP method match the backend route definition.',
          evidence: fc.snippet,
          status: 'open'
        });
      }
    }
  }

  // 4. Policy-vs-Code & Numerical Pricing/Tier Contradiction Oracle (`B4`)
  for (const scope of scopes) {
    const scopeFiles = Array.from(new Set(scope.nodes.map((n) => n.file)));
    if (scopeFiles.length > 0) {
      const oracleHits = await runPolicyVsCodeOracle({
        repoPath: scope.safeRoot,
        files: scopeFiles
      }).catch(() => []);
      findings.push(...oracleHits);
    }
  }

  return findings;
}

async function extractSchemas(repoPath: string, files: string[]): Promise<SqlColumnInfo[]> {
  const results: SqlColumnInfo[] = [];
  for (const f of files) {
    if (!/\.(sql|prisma)$/i.test(f)) continue;
    const text = await fs.readFile(path.join(repoPath, f), 'utf8').catch(() => '');
    if (!text) continue;

    if (f.endsWith('.sql')) {
      const re = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`\[]?([A-Za-z0-9_.]+)["`\]]?\s*\(([\s\S]*?)\);/gi;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const line = text.slice(0, m.index).split(/\r?\n/).length;
        const cols = (m[2] ?? '')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !/^(PRIMARY|FOREIGN|CONSTRAINT|UNIQUE|CHECK|--)/i.test(l))
          .map((l) => l.split(/\s+/)[0]?.replace(/["`,]/g, ''))
          .filter((c): c is string => Boolean(c && /^[A-Za-z_][A-Za-z0-9_]*$/.test(c)));
        results.push({ table: m[1]!, columns: cols, file: toPosixPath(f), line });
      }
    } else if (f.endsWith('.prisma')) {
      const re = /model\s+([A-Za-z0-9_]+)\s*\{([\s\S]*?)\}/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const line = text.slice(0, m.index).split(/\r?\n/).length;
        const cols = (m[2] ?? '')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('//') && !l.startsWith('@@'))
          .map((l) => l.split(/\s+/)[0])
          .filter((c): c is string => Boolean(c && /^[A-Za-z_][A-Za-z0-9_]*$/.test(c)));
        results.push({ table: m[1]!, columns: cols, file: toPosixPath(f), line });
      }
    }
  }
  return results;
}

async function extractBackendRoutes(repoPath: string, astNodes: AstNodeRecord[]): Promise<RouteInfo[]> {
  const routes: RouteInfo[] = [];
  for (const node of astNodes) {
    if (node.kind !== 'route') continue;
    const parts = node.name.split(/\s+/);
    const method = (parts[0] ?? 'GET').toUpperCase();
    const routePath = parts[1] ?? '/';
    const text = await fs.readFile(path.join(repoPath, node.file), 'utf8').catch(() => '');
    const lines = text.split(/\r?\n/);
    const handlerWindow = lines.slice(Math.max(0, node.lineStart - 2), Math.min(lines.length, node.lineEnd + 12)).join('\n');
    routes.push({ method, routePath, file: node.file, line: node.lineStart, handlerWindow });
  }
  return routes;
}

async function extractFrontendFetches(repoPath: string, files: string[]): Promise<FetchCallInfo[]> {
  const fetches: FetchCallInfo[] = [];
  for (const f of files) {
    if (!/\.(ts|tsx|js|jsx)$/i.test(f) || /(?:^|\/)(?:__tests__|tests?)\//i.test(f)) continue;
    const text = await fs.readFile(path.join(repoPath, f), 'utf8').catch(() => '');
    if (!text.includes('fetch(') && !text.includes('api(')) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const m = /(?:fetch|api)\s*\(\s*['"`](\/api\/[^'"`]+)['"`](?:,\s*\{[^}]*method\s*:\s*['"]([A-Za-z]+)['"])?/i.exec(line);
      if (m?.[1]) {
        const windowBlock = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
        const methodMatch = /method\s*:\s*['"]([A-Za-z]+)['"]/i.exec(windowBlock);
        fetches.push({
          method: (methodMatch?.[1] ?? m[2] ?? 'GET').toUpperCase(),
          urlPath: m[1],
          file: toPosixPath(f),
          line: i + 1,
          snippet: line.trim()
        });
      }
    }
  }
  return fetches;
}
