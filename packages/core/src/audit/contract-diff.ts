import crypto from 'node:crypto';
import YAML from 'yaml';
import { mapSeverityToTier, type FindingSeverity, type ReviewFinding } from '../types/review.js';

function makeDiffId(seed: string): string {
  return `cdiff-${crypto.createHash('sha1').update(seed).digest('hex').slice(0, 10)}`;
}

interface ParsedOpenApiLike {
  paths?: Record<string, Record<string, {
    parameters?: Array<{ name?: string; in?: string; required?: boolean }>;
    requestBody?: { required?: boolean };
  }>>;
}

function parseDocSafe(raw: string): Record<string, unknown> | null {
  try {
    if (raw.trim().startsWith('{')) return JSON.parse(raw) as Record<string, unknown>;
    return YAML.parse(raw) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Detect breaking OpenAPI/Swagger contract changes using `@apidevtools/swagger-parser`
 * dereferencing (`base` vs `head` schema comparison) (`B4` + `A25`).
 */
export async function diffOpenApiContracts(options: {
  file: string;
  baseContent: string;
  headContent: string;
}): Promise<ReviewFinding[]> {
  const findings: ReviewFinding[] = [];
  const baseRaw = parseDocSafe(options.baseContent);
  const headRaw = parseDocSafe(options.headContent);
  if (!baseRaw || !headRaw) return findings;

  let baseApi: ParsedOpenApiLike;
  let headApi: ParsedOpenApiLike;
  try {
    const swaggerMod = await import('@apidevtools/swagger-parser');
    const SwaggerParser = (swaggerMod as unknown as { default?: { dereference: (x: unknown) => Promise<unknown> }; dereference?: (x: unknown) => Promise<unknown> }).default
      ?? (swaggerMod as unknown as { dereference: (x: unknown) => Promise<unknown> });
    baseApi = (await SwaggerParser.dereference(structuredClone(baseRaw) as never)) as ParsedOpenApiLike;
    headApi = (await SwaggerParser.dereference(structuredClone(headRaw) as never)) as ParsedOpenApiLike;
  } catch {
    baseApi = baseRaw as ParsedOpenApiLike;
    headApi = headRaw as ParsedOpenApiLike;
  }

  const basePaths = baseApi.paths ?? {};
  const headPaths = headApi.paths ?? {};
  const methods = ['get', 'post', 'put', 'patch', 'delete'] as const;

  for (const [routePath, pathItem] of Object.entries(basePaths)) {
    const headItem = headPaths[routePath];
    if (!headItem) {
      findings.push({
        id: makeDiffId(`oas-rm-path:${options.file}:${routePath}`),
        severity: 'high',
        tier: mapSeverityToTier('high'),
        confidence: 0.95,
        category: 'migration-drift',
        title: `[OpenAPI Breaking Change] Endpoint path removed: "${routePath}"`,
        body: `OpenAPI specification \`${options.file}\` removed public endpoint \`${routePath}\` relative to base schema, breaking existing SDK and frontend callers.`,
        file: options.file,
        line_start: 1,
        line_end: 1,
        source: 'ast',
        rule_id: 'CP-CONTRACT-OAS-BREAKING',
        blast_radius: { risk_score: 84, direct_callers: [], affected_tests: [], impacted_files: [options.file] },
        recommendation: `Deprecate \`${routePath}\` with \`deprecated: true\` or introduce a versioned route before removal.`,
        status: 'open'
      });
      continue;
    }

    for (const m of methods) {
      const baseOp = pathItem?.[m];
      if (!baseOp) continue;
      const headOp = headItem[m];
      if (!headOp) {
        findings.push({
          id: makeDiffId(`oas-rm-method:${options.file}:${m}:${routePath}`),
          severity: 'high',
          tier: mapSeverityToTier('high'),
          confidence: 0.95,
          category: 'migration-drift',
          title: `[OpenAPI Breaking Change] Operation removed: ${m.toUpperCase()} ${routePath}`,
          body: `HTTP operation \`${m.toUpperCase()} ${routePath}\` existed in base contract and was removed in \`${options.file}\`.`,
          file: options.file,
          line_start: 1,
          line_end: 1,
          source: 'ast',
          rule_id: 'CP-CONTRACT-OAS-BREAKING',
          blast_radius: { risk_score: 82, direct_callers: [], affected_tests: [], impacted_files: [options.file] },
          recommendation: `Maintain backwards-compatible \`${m.toUpperCase()} ${routePath}\` handler across a deprecation window.`,
          status: 'open'
        });
        continue;
      }

      // Check new required parameters absent in base operation
      const baseReqParams = new Set(
        (baseOp.parameters ?? []).filter((p) => p.required && p.name).map((p) => `${p.in ?? 'query'}:${p.name}`)
      );
      for (const hp of headOp.parameters ?? []) {
        if (!hp.required || !hp.name) continue;
        const pKey = `${hp.in ?? 'query'}:${hp.name}`;
        if (!baseReqParams.has(pKey)) {
          findings.push({
            id: makeDiffId(`oas-req-param:${options.file}:${m}:${routePath}:${pKey}`),
            severity: 'high',
            tier: mapSeverityToTier('high'),
            confidence: 0.92,
            category: 'migration-drift',
            title: `[OpenAPI Breaking Change] New required parameter "${hp.name}" on ${m.toUpperCase()} ${routePath}`,
            body: `Operation \`${m.toUpperCase()} ${routePath}\` added mandatory \`${hp.in ?? 'query'}\` parameter \`${hp.name}\`, rejecting older clients.`,
            file: options.file,
            line_start: 1,
            line_end: 1,
            source: 'ast',
            rule_id: 'CP-CONTRACT-OAS-BREAKING',
            blast_radius: { risk_score: 78, direct_callers: [], affected_tests: [], impacted_files: [options.file] },
            recommendation: `Make \`${hp.name}\` optional with a safe server-side default.`,
            status: 'open'
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Detect breaking GraphQL SDL schema changes using `@graphql-inspector/core` (`diff`) (`B4` + `A25`).
 */
export async function diffGraphqlSchemas(options: {
  file: string;
  baseSdl: string;
  headSdl: string;
}): Promise<ReviewFinding[]> {
  const findings: ReviewFinding[] = [];
  try {
    const [{ buildSchema }, { CriticalityLevel, diff: graphqlDiff }] = await Promise.all([
      import('graphql'),
      import('@graphql-inspector/core')
    ]);
    const oldSchema = buildSchema(options.baseSdl);
    const newSchema = buildSchema(options.headSdl);
    const changes = await graphqlDiff(oldSchema, newSchema);
    for (const chg of changes) {
      if (chg.criticality?.level !== CriticalityLevel.Breaking) continue;
      const severity: FindingSeverity = 'high';
      findings.push({
        id: makeDiffId(`gql-break:${options.file}:${chg.type}:${chg.message}`),
        severity,
        tier: mapSeverityToTier(severity),
        confidence: 0.96,
        category: 'migration-drift',
        title: `[GraphQL Breaking Change] ${chg.message}`,
        body: `GraphQL schema evolution in \`${options.file}\` introduced breaking change \`${chg.type}\`: ${chg.message} (${chg.criticality.reason ?? 'breaks existing operations'}).`,
        file: options.file,
        line_start: 1,
        line_end: 1,
        source: 'ast',
        rule_id: 'CP-CONTRACT-GQL-BREAKING',
        blast_radius: { risk_score: 84, direct_callers: [], affected_tests: [], impacted_files: [options.file] },
        recommendation: 'Keep legacy field/argument annotated with `@deprecated` while rolling out replacement schema types.',
        status: 'open'
      });
    }
  } catch {
    // Non-SDL or fragment-only files are handled gracefully by graphql AST auditor
  }
  return findings;
}
