import crypto from 'node:crypto';
import nlp from 'compromise';
import type { ConstitutionRule } from './constitution-compiler.js';

function makeProseRuleId(seed: string): string {
  return `CP-CONST-${crypto.createHash('sha256').update(seed).digest('hex').slice(0, 6).toUpperCase()}`;
}

function escapeRx(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Extract deterministic, code-evaluable Constitution rules from free-form English (`compromise` NLP)
 * and Arabic engineering instructions in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `PRIVACY.md`, etc.
 * Supports optional inline path scope modifiers like `(paths: src/api/..., exclude: test files)`.
 */
export function extractProseRules(sourceFile: string, content: string): ConstitutionRule[] {
  const rules: ConstitutionRule[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let inFence = false;
  let activePathsGlob: string | undefined;

  const pushRule = (rule: ConstitutionRule) => {
    if (seen.has(rule.id)) return;
    seen.add(rule.id);
    rules.push(rule);
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || !trimmed || trimmed.startsWith('<!--')) continue;

    const sectionPaths = /^(?:#+\s+.*|paths\s*:)\s*`?([A-Za-z0-9_.*\/,-]+)`?/i.exec(trimmed);
    if (/^paths\s*:/i.test(trimmed) && sectionPaths?.[1]) {
      activePathsGlob = sectionPaths[1].split(',')[0]?.trim();
      continue;
    }

    const inlineScope = /\([ \t]{0,8}paths?[ \t]{0,8}:[ \t]{0,8}([^)\r\n]{1,120})\)/i.exec(trimmed);
    const pathGlob = inlineScope?.[1]?.split(/[,;]/)[0]?.trim() || activePathsGlob;

    const lineNum = i + 1;
    const plain = trimmed.replace(/\*\*/g, '').replace(/`+/g, '');

    // 1. Arabic deterministic imperative rules (PII logging, raw SQL, transactions, auth)
    if (/(?:لا\s*تسجل|ممنوع\s*تسجيل|يمنع\s*طباعة)[\s\S]{0,60}(?:PII|بيانات\s*شخصية|كلمة\s*المرور|أسرار|token|email|password)/i.test(plain)) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:ar-pii-log:${lineNum}`),
        title: 'Do not log PII or sensitive credentials (Arabic policy)',
        kind: 'forbidden_pattern',
        severity: 'high',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:console\\.(?:log|info|warn|error|debug)|logger\\.(?:info|warn|error|debug))\\s*\\([^)]*(?:email|password|token|secret|ssn|nationalId|phone|cardNumber|apiKey)`,
        message: `Logging PII/credentials violates directive at ${sourceFile}:${lineNum}.`,
        suggestion: 'Redact or omit sensitive PII/credential identifiers before writing logs.'
      });
      continue;
    }
    if (/(?:ممنوع|لا\s*تستخدم|يمنع)\s+(?:SQL\s*الخام|raw\s*SQL|استعلامات\s*نصية)/i.test(plain)) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:ar-raw-sql:${lineNum}`),
        title: 'Disallow raw SQL string queries (Arabic policy)',
        kind: 'forbidden_pattern',
        severity: 'critical',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:\\$queryRawUnsafe|\\$executeRawUnsafe|\\.(?:query|execute)\\s*\\(\\s*\`[^\`]*\\$\\{)`,
        message: `Raw interpolated SQL violates directive at ${sourceFile}:${lineNum}.`,
        suggestion: 'Use parameterized queries or safe ORM query builders.'
      });
      continue;
    }
    if (/(?:يجب|احرص\s*على)\s+(?:استخدام\s*معاملات|تغليف\s*العمليات|transactions)/i.test(plain)) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:ar-tx:${lineNum}`),
        title: 'Wrap multi-step database writes inside transactions (Arabic policy)',
        kind: 'require_guard',
        severity: 'high',
        category: 'reliability',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:\\.insert\\(|\\.update\\(|\\.delete\\(|INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET)[\\s\\S]{0,240}(?:\\.insert\\(|\\.update\\(|\\.delete\\(|INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET)`,
        requiredPattern: `(?:\\$transaction|BEGIN\\b|transaction\\s*\\(|withTransaction)`,
        message: `Multiple DB write statements without explicit transaction (${sourceFile}:${lineNum}).`,
        suggestion: 'Wrap multi-table writes inside an atomic database transaction.'
      });
      continue;
    }

    // 2. English NLP extraction via `compromise`
    const doc = nlp(plain);
    const hasProhibition = doc.match('(never|do not|dont|must not|avoid|forbid|disallow|prohibit|no)').found;
    const hasObligation = doc.match('(always|must|require|ensure)').found;

    // 2a. "Never log PII / secrets / tokens / passwords"
    if (
      hasProhibition &&
      doc.match('(log|print|console|trace)').found &&
      /(?:pii|personally identifiable|password|secret|token|credential|email|phone|ssn|card)/i.test(plain)
    ) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:en-pii-log:${lineNum}`),
        title: 'Never log PII or sensitive credentials',
        kind: 'forbidden_pattern',
        severity: 'high',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:console\\.(?:log|info|warn|error|debug)|logger\\.(?:info|warn|error|debug))\\s*\\([^)]*(?:email|password|token|secret|ssn|nationalId|phone|cardNumber|apiKey|pii)`,
        message: `Logging PII/credentials violates ${sourceFile}:${lineNum}.`,
        suggestion: 'Mask or exclude sensitive PII/secret fields from log statements.'
      });
      continue;
    }

    // 2b. "Always wrap mutations in transactions" / "All mutations must use transactions"
    if (
      (hasObligation || hasProhibition) &&
      /(?:mutation|write|insert|update|payment|billing|transfer)/i.test(plain) &&
      /(?:transaction|atomic|begin|commit)/i.test(plain)
    ) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:en-tx:${lineNum}`),
        title: 'Wrap multi-step writes/mutations in transactions',
        kind: 'require_guard',
        severity: 'high',
        category: 'reliability',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:\\.insert\\(|\\.update\\(|\\.delete\\(|prisma\\.[a-z]+\\.(?:create|update|delete))[\\s\\S]{0,240}(?:\\.insert\\(|\\.update\\(|\\.delete\\(|prisma\\.[a-z]+\\.(?:create|update|delete))`,
        requiredPattern: `(?:\\$transaction|BEGIN\\b|transaction\\s*\\(|withTransaction)`,
        message: `Multi-step write lacks transaction boundary per ${sourceFile}:${lineNum}.`,
        suggestion: 'Execute sequential writes inside `db.$transaction(...)` or explicit `BEGIN ... COMMIT`.'
      });
      continue;
    }

    // 2c. "No raw SQL" / "Never use raw SQL"
    if (hasProhibition && /\braw\s+sql\b|\bstring\s+concat(?:enation)?\s+in\s+sql\b/i.test(plain)) {
      pushRule({
        id: makeProseRuleId(`${sourceFile}:en-raw-sql:${lineNum}`),
        title: 'Prohibit raw interpolated SQL queries',
        kind: 'forbidden_pattern',
        severity: 'critical',
        category: 'security',
        enabled: true,
        locked: false,
        sourceFile,
        sourceLine: lineNum,
        ...(pathGlob ? { pathGlob } : {}),
        pattern: `(?:\\$queryRawUnsafe|\\$executeRawUnsafe|\\.(?:query|execute)\\s*\\(\\s*\`[^\`]*\\$\\{)`,
        message: `Raw/interpolated SQL violates ${sourceFile}:${lineNum}.`,
        suggestion: 'Use parameterized bindings (`$1`, `?`) or safe ORM query builders.'
      });
      continue;
    }

    // 2d. Backtick identifier prohibition detected alongside compromise prohibition verbs
    if (hasProhibition) {
      const codeTick = /`([A-Za-z_$.][A-Za-z0-9_$.()]{2,60})`/.exec(trimmed);
      if (codeTick?.[1] && !/^(?:npm|pnpm|yarn|git|node|tsc)/i.test(codeTick[1])) {
        const cleanId = codeTick[1].trim();
        pushRule({
          id: makeProseRuleId(`${sourceFile}:nlp-forbid:${cleanId}`),
          title: `Prohibit "${cleanId}"`,
          kind: 'forbidden_pattern',
          severity: 'high',
          category: 'security',
          enabled: true,
          locked: false,
          sourceFile,
          sourceLine: lineNum,
          ...(pathGlob ? { pathGlob } : {}),
          pattern: escapeRx(cleanId),
          message: `Forbidden construct \`${cleanId}\` prohibited by ${sourceFile}:${lineNum}.`,
          suggestion: `Remove or refactor away from \`${cleanId}\` per ${sourceFile}:${lineNum}.`
        });
      }
    }
  }

  return rules;
}
