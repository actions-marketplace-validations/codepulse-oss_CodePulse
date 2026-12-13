import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  mapSeverityToTier,
  type BlastRadiusQueryResult,
  type FindingSeverity,
  type ReviewFinding
} from '../types/review.js';
import { maskSecrets, resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface LlmSecurityScanOptions {
  repoPath: string;
  files: string[];
  blastLookup?: (file: string) => BlastRadiusQueryResult | undefined;
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

interface LlmRuleSpec {
  id: string;
  owaspTag: string;
  severity: FindingSeverity;
  cwe: string;
  regex: RegExp;
  title: string;
  body: string;
  recommendation: string;
}

const LLM_RULES: LlmRuleSpec[] = [
  {
    id: 'CP-LLM-01',
    owaspTag: 'OWASP-LLM01-2025',
    severity: 'high',
    cwe: 'CWE-74',
    regex: /(?:systemPrompt|system_prompt|role:\s*['"]system['"][\s\S]{0,120}?content)\s*[:=]\s*(?:`[^`]*\$\{[^}]*(?:req\.|body\.|query\.|user|input|prompt|message)[^}]*\}[^`]*`|['"][^'"\n]+['"]\s*\+\s*(?:req\.|body\.|query\.|user|input|prompt|message))/gi,
    title: 'Prompt Injection: Unsanitized user input interpolated into system prompt',
    body: 'User-controlled data is template-interpolated directly inside the privileged LLM `system` prompt boundary without role separation or delimiter escaping.',
    recommendation: 'Keep system instructions static; pass untrusted user inputs strictly in isolated `user` messages or wrapped structured delimiters.'
  },
  {
    id: 'CP-LLM-02',
    owaspTag: 'OWASP-LLM02-2025',
    severity: 'high',
    cwe: 'CWE-200',
    regex: /(?:openai|anthropic|gemini|messages\.create|chat\.completions\.create|aiClient\.complete)[\s\S]{0,240}?(?:process\.env\.[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)|\.password\b|\.ssn\b|\.creditCard\b)/gi,
    title: 'Sensitive Information Disclosure in outbound LLM payload',
    body: 'Code references credential/PII fields or raw secret env vars inside an LLM SDK invocation without a Privacy Firewall or redaction step.',
    recommendation: 'Redact secrets and PII (`PrivacyFirewall` / `maskSecrets`) prior to serializing context to external model APIs.'
  },
  {
    id: 'CP-LLM-05',
    owaspTag: 'OWASP-LLM05-2025',
    severity: 'critical',
    cwe: 'CWE-94',
    regex: /(?:eval|new\s+Function|dangerouslySetInnerHTML|innerHTML\s*=|execSync|exec)\s*[\(=]\s*[^\n;]*(?:llm|aiRes|completion|choices\[0\]|generatedCode|modelOutput)/gi,
    title: 'Improper Output Handling: LLM output passed to code/DOM/shell execution sink',
    body: 'Raw LLM completion text flows directly into `eval`, `innerHTML`/`dangerouslySetInnerHTML`, or `exec`/`execSync` without schema validation, escaping, or human approval.',
    recommendation: 'Validate structured JSON outputs with Zod, sanitize HTML with DOMPurify, and never `eval` or execute raw LLM strings.'
  },
  {
    id: 'CP-LLM-06',
    owaspTag: 'OWASP-LLM06-2025',
    severity: 'high',
    cwe: 'CWE-269',
    regex: /(?:tools|functionDeclarations|toolConfig)[\s\S]{0,360}?(?:shell|exec|rm\s+-rf|DROP\s+TABLE|deleteFile|writeFile)[\s\S]{0,180}?(?:autoApprove|confirm\s*:\s*false|bypass|unrestricted)/gi,
    title: 'Excessive Agency: Auto-approved destructive tool bound to LLM agent',
    body: 'Destructive filesystem/shell/DB tool actions are bound to an autonomous LLM agent with confirmation disabled (`confirm: false` / `autoApprove`).',
    recommendation: 'Require explicit user confirmation, strict path/command allowlists, and least-privilege read-only defaults for AI tools.'
  },
  {
    id: 'CP-LLM-07',
    owaspTag: 'OWASP-LLM07-2025',
    severity: 'medium',
    cwe: 'CWE-200',
    regex: /res\.(?:json|send)\s*\([^)]*(?:systemPrompt|SYSTEM_PROMPT|agentInstructions|internalPrompt)/g,
    title: 'System Prompt Leakage: Internal agent instructions serialized in API response',
    body: 'Server HTTP response directly serializes internal `systemPrompt` / `agentInstructions` variables back to callers.',
    recommendation: 'Strip privileged prompt templates and internal chain-of-thought directives from API payloads.'
  },
  {
    id: 'CP-LLM-08',
    owaspTag: 'OWASP-LLM08-2025',
    severity: 'high',
    cwe: 'CWE-94',
    regex: /(?:vectorStore|pinecone|qdrant|chroma|weaviate|similaritySearch|ragDocs)[\s\S]{0,220}?(?:systemPrompt|instructions|role\s*:\s*['"]system['"])/gi,
    title: 'Vector / RAG Indirect Prompt Injection: Untrusted retrieval context enters system instructions',
    body: 'Retrieved RAG/vector chunks flow directly into privileged system-role directives without delimiter quarantine.',
    recommendation: 'Wrap retrieved RAG chunks as untrusted data blocks in the `user` message and prohibit privilege escalation.'
  }
];

function detectDenialOfWalletLoops(content: string): Array<{ line: number; evidence: string }> {
  const hits: Array<{ line: number; evidence: string }> = [];
  const loopRe = /\b(?:while\s*\(\s*true\s*\)|while\s*\([^)]+\)|for\s*\([^)]*;\s*[^)]*\))\s*\{/g;
  for (const m of content.matchAll(loopRe)) {
    const startIdx = m.index ?? 0;
    const window = content.slice(startIdx, Math.min(content.length, startIdx + 950));
    const invokesLlm = /\b(?:chat\.completions\.create|messages\.create|generateContent|generateText|streamText|aiClient\.complete)\s*\(/i.test(window);
    if (!invokesLlm) continue;
    const hasBudgetCap = /\b(?:maxSteps|maxIterations|maxTurns|max_steps|maxTokens|maxOutputTokens|TokenBudgeter|budgeter|MAX_TURNS|MAX_STEPS|attempt\s*<\s*\d+|turn\s*<\s*\d+|i\s*<\s*\d+)\b/i.test(window);
    if (!hasBudgetCap) {
      hits.push({
        line: lineNumberAt(content, startIdx),
        evidence: window.split('\n').slice(0, 4).join(' ').slice(0, 200)
      });
    }
  }
  return hits;
}

function detectExcessiveMcpAgency(content: string): Array<{ line: number; evidence: string }> {
  const hits: Array<{ line: number; evidence: string }> = [];
  const mcpToolRe = /(?:server\.tool|addTool|registerTool)\s*\(/g;
  for (const m of content.matchAll(mcpToolRe)) {
    const startIdx = m.index ?? 0;
    const window = content.slice(startIdx, Math.min(content.length, startIdx + 1100));
    const sinkMatch = /\b(?:execSync|execFile|exec|spawn|eval|new\s+Function|fs\.(?:rm|unlink|writeFile)Sync?)\s*\(([^)\n]+)/i.exec(window);
    if (!sinkMatch) continue;
    const argExpr = sinkMatch[1] ?? '';
    const hasDirectArgFlow = /\b(?:args\.|params\.|input\.|\$\{|cmd|command|path|query)\b/i.test(argExpr);
    const hasGuard = /\b(?:safeResolveInside|ALLOWED_|allowlist|whitelist|z\.enum)\b/i.test(window);
    if (hasDirectArgFlow && !hasGuard) {
      hits.push({
        line: lineNumberAt(content, startIdx + (sinkMatch.index ?? 0)),
        evidence: sinkMatch[0].slice(0, 200)
      });
    }
  }
  return hits;
}

function detectMultiHopPromptTaint(content: string): Array<{ line: number; varName: string; evidence: string }> {
  const hits: Array<{ line: number; varName: string; evidence: string }> = [];
  const tainted = new Map<string, number>();
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const assign = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)/.exec(line);
    if (assign) {
      const lhs = assign[1]!;
      const rhs = assign[2]!;
      if (/\b(?:req\.(?:body|query|params)|userInput|rawPrompt|commentBody)\b/.test(rhs)) {
        tainted.set(lhs, 1);
      } else {
        for (const [v, hops] of tainted.entries()) {
          if (hops < 4 && new RegExp(`\\b${v}\\b`).test(rhs)) {
            tainted.set(lhs, hops + 1);
            break;
          }
        }
      }
    }
    if (/\b(?:systemPrompt|system_prompt|eval|execSync|exec)\b/.test(line)) {
      for (const [v, hops] of tainted.entries()) {
        if (hops >= 2 && new RegExp(`\\b${v}\\b`).test(line) && !/maskSecrets|escapeHtml|sanitize|DOMPurify/i.test(line)) {
          hits.push({ line: i + 1, varName: v, evidence: line.trim().slice(0, 200) });
          break;
        }
      }
    }
  }
  return hits;
}

/**
 * Deterministic OWASP LLM Top 10 (2025) Static Security Auditor (`CP-LLM-01/02/05/06/07`).
 */
export async function runLlmSecurityScanner(options: LlmSecurityScanOptions): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    if (/(?:^|\/)(?:node_modules|dist|build|__tests__|tests?|e2e|benchmarks?|fixtures?)\/|(?:\.test\.|\.spec\.)/i.test(posix)) continue;
    const ext = path.posix.extname(posix).toLowerCase();
    if (!['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts', '.py'].includes(ext)) continue;

    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 350_000) continue;
      content = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }

    const blast = options.blastLookup?.(posix);

    for (const rule of LLM_RULES) {
      rule.regex.lastIndex = 0;
      for (const m of content.matchAll(rule.regex)) {
        const line = lineNumberAt(content, m.index ?? 0);
        const key = `${rule.id}:${posix}:${line}`;
        if (seen.has(key)) continue;
        seen.add(key);

        findings.push({
          id: `llm-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
          severity: rule.severity,
          tier: mapSeverityToTier(rule.severity),
          confidence: 0.88,
          category: 'llm-security',
          title: `[${rule.id}] ${rule.title}`,
          body: rule.body,
          file: posix,
          line_start: line,
          line_end: line,
          source: 'sast',
          rule_id: rule.id,
          cwe: rule.cwe,
          compliance_tags: [rule.owaspTag, 'OWASP-LLM-TOP10'],
          blast_radius: {
            risk_score: blast?.riskScore ?? (rule.severity === 'critical' ? 88 : 70),
            direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
            affected_tests: blast?.affectedTests ?? [],
            impacted_files: blast?.dependents ?? []
          },
          recommendation: rule.recommendation,
          evidence: maskSecrets((m[0] ?? '').trim().slice(0, 220)),
          status: 'open'
        });
      }
    }

    // OWASP LLM10-2025: Denial-of-Wallet unbounded agent loops
    for (const dow of detectDenialOfWalletLoops(content)) {
      const key = `CP-LLM-DOW:${posix}:${dow.line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: `llm-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
        severity: 'high',
        tier: mapSeverityToTier('high'),
        confidence: 0.86,
        category: 'llm-security',
        title: '[CP-LLM-DOW] Denial-of-Wallet: Unbounded loop calls LLM SDK without maxSteps/budget guard',
        body: 'Loop invokes an LLM completion API without explicit `maxSteps`, `maxTurns`, `maxTokens`, or `TokenBudgeter` circuit breaker, enabling runaway token spend.',
        file: posix,
        line_start: dow.line,
        line_end: dow.line,
        source: 'sast',
        rule_id: 'CP-LLM-DOW',
        cwe: 'CWE-770',
        compliance_tags: ['OWASP-LLM10-2025', 'OWASP-LLM-TOP10'],
        blast_radius: {
          risk_score: blast?.riskScore ?? 76,
          direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
          affected_tests: blast?.affectedTests ?? [],
          impacted_files: blast?.dependents ?? []
        },
        recommendation: 'Enforce strict `maxSteps` / iteration counter and `TokenBudgeter` ceiling per agent loop.',
        evidence: maskSecrets(dow.evidence),
        status: 'open'
      });
    }

    // OWASP LLM06-2025: MCP Excessive Agency (unvalidated schema arg -> shell/fs sink)
    for (const mcpHit of detectExcessiveMcpAgency(content)) {
      const key = `CP-LLM-MCP-AGENCY:${posix}:${mcpHit.line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: `llm-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
        severity: 'critical',
        tier: mapSeverityToTier('critical'),
        confidence: 0.9,
        category: 'llm-security',
        title: '[CP-LLM-MCP-AGENCY] Excessive Agency: MCP tool forwards unguarded input directly to shell/FS sink',
        body: 'MCP tool handler passes schema parameters into `exec`/`spawn`/`eval`/`fs` without explicit allowlist or path containment checks.',
        file: posix,
        line_start: mcpHit.line,
        line_end: mcpHit.line,
        source: 'sast',
        rule_id: 'CP-LLM-MCP-AGENCY',
        cwe: 'CWE-78',
        compliance_tags: ['OWASP-LLM06-2025', 'MCP-SECURITY'],
        blast_radius: {
          risk_score: blast?.riskScore ?? 92,
          direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
          affected_tests: blast?.affectedTests ?? [],
          impacted_files: blast?.dependents ?? []
        },
        recommendation: 'Enforce `safeResolveInside`, strict `z.enum` command allowlists, and `shell: false` inside MCP tools.',
        evidence: maskSecrets(mcpHit.evidence),
        status: 'open'
      });
    }

    // Multi-hop tainted user prompt flow into privileged system/exec sink
    for (const taintHit of detectMultiHopPromptTaint(content)) {
      const key = `CP-LLM-TAINT:${posix}:${taintHit.line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: `llm-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
        severity: 'high',
        tier: mapSeverityToTier('high'),
        confidence: 0.85,
        category: 'llm-security',
        title: `[CP-LLM-01] Multi-hop tainted prompt variable \`${taintHit.varName}\` flows into privileged sink`,
        body: `User-controlled input propagates across variable assignments into \`${taintHit.varName}\` and reaches system prompt or execution sink.`,
        file: posix,
        line_start: taintHit.line,
        line_end: taintHit.line,
        source: 'sast',
        rule_id: 'CP-LLM-01-TAINT',
        cwe: 'CWE-74',
        compliance_tags: ['OWASP-LLM01-2025', 'OWASP-LLM-TOP10'],
        blast_radius: {
          risk_score: blast?.riskScore ?? 80,
          direct_callers: blast?.directCallers.map((c) => `${c.file}:${c.line} (${c.name})`) ?? [],
          affected_tests: blast?.affectedTests ?? [],
          impacted_files: blast?.dependents ?? []
        },
        recommendation: 'Separate untrusted user data strictly from system instructions and validate structured outputs.',
        evidence: maskSecrets(taintHit.evidence),
        status: 'open'
      });
    }
  }

  return findings;
}
