import { maskSecrets, type AstNodeRecord, type ByokAiClient } from '@codepulse-oss/core';

export type SlashCommandName =
  | 'review'
  | 'comprehensive'
  | 'ultrareview'
  | 'deep-review'
  | 'debate'
  | 'adversarial'
  | 'security'
  | 'scan-main'
  | 'docs'
  | 'describe'
  | 'add_docs'
  | 'test'
  | 'improve'
  | 'autofix'
  | 'commit-fix'
  | 'revalidate'
  | 'explain'
  | 'checks'
  | 'ask'
  | 'similar_issue'
  | 'update_changelog'
  | 'question';

export interface ParsedPrCommand {
  command: SlashCommandName;
  args: string;
  rawText: string;
  isMentioned: boolean;
}

const SLASH_ALIASES: Record<string, SlashCommandName> = {
  '/codepulse review': 'review',
  '/review': 'review',
  '/comprehensive': 'comprehensive',
  '/codepulse comprehensive': 'comprehensive',
  '/full-audit': 'comprehensive',
  '/codepulse full-audit': 'comprehensive',
  '/ultrareview': 'ultrareview',
  '/codepulse ultrareview': 'ultrareview',
  '/deep-review': 'deep-review',
  '/codepulse deep-review': 'deep-review',
  '/debate': 'debate',
  '/codepulse debate': 'debate',
  '/adversarial': 'adversarial',
  '/codepulse adversarial': 'adversarial',
  '/security': 'security',
  '/codepulse security': 'security',
  '/scan-main': 'scan-main',
  '/codepulse scan-main': 'scan-main',
  '/docs': 'docs',
  '/codepulse docs': 'docs',
  '/describe': 'describe',
  '/codepulse describe': 'describe',
  '/add_docs': 'add_docs',
  '/codepulse add_docs': 'add_docs',
  '/add-docs': 'add_docs',
  '/codepulse add-docs': 'add_docs',
  '/test': 'test',
  '/codepulse test': 'test',
  '/add_tests': 'test',
  '/codepulse add_tests': 'test',
  '/add-tests': 'test',
  '/improve': 'improve',
  '/codepulse improve': 'improve',
  '/autofix': 'autofix',
  '/codepulse autofix': 'autofix',
  '/commit-fix': 'commit-fix',
  '/codepulse commit-fix': 'commit-fix',
  '/revalidate': 'revalidate',
  '/codepulse revalidate': 'revalidate',
  '/explain': 'explain',
  '/codepulse explain': 'explain',
  '/checks': 'checks',
  '/codepulse checks': 'checks',
  '/ask': 'ask',
  '/codepulse ask': 'ask',
  '/similar_issue': 'similar_issue',
  '/similar-issue': 'similar_issue',
  '/codepulse similar_issue': 'similar_issue',
  '/codepulse similar-issue': 'similar_issue',
  '/update_changelog': 'update_changelog',
  '/update-changelog': 'update_changelog',
  '/codepulse update_changelog': 'update_changelog',
  '/codepulse update-changelog': 'update_changelog'
};

/**
 * Parse a GitHub PR comment (slash command or Arabic/English natural language question
 * mentioning `@codepulse` or `/codepulse`).
 */
export function parsePrCommentCommand(body: string): ParsedPrCommand | null {
  const trimmed = body.trim();
  if (!trimmed) return null;

  // Ignore comments authored by CodePulse itself
  if (trimmed.includes('<!-- codepulse-summary -->') || trimmed.includes('CodePulse Finding ID:')) {
    return null;
  }

  const lower = trimmed.toLowerCase();
  for (const [prefix, cmd] of Object.entries(SLASH_ALIASES)) {
    if (lower === prefix || lower.startsWith(`${prefix} `) || lower.startsWith(`${prefix}\n`)) {
      return {
        command: cmd,
        args: trimmed.slice(prefix.length).trim(),
        rawText: trimmed,
        isMentioned: true
      };
    }
  }

  if (lower.startsWith('/codepulse')) {
    const rest = trimmed.slice('/codepulse'.length).trim();
    return {
      command: rest ? 'question' : 'review',
      args: rest,
      rawText: trimmed,
      isMentioned: true
    };
  }

  if (/@codepulse\b/i.test(trimmed)) {
    const questionText = trimmed.replace(/@codepulse/gi, '').trim();
    return {
      command: 'question',
      args: questionText,
      rawText: trimmed,
      isMentioned: true
    };
  }

  return null;
}

/**
 * Answer a free-form developer question in a PR thread (in Arabic or English)
 * grounded strictly in the local AST graph and file context.
 */
export async function answerNaturalLanguagePrQuestion(options: {
  question: string;
  fileContext?: { file: string; snippet: string };
  astNodes: AstNodeRecord[];
  aiClient?: ByokAiClient;
}): Promise<string> {
  const { question, fileContext, astNodes, aiClient } = options;
  const isArabic = /[\u0600-\u06FF]/.test(question);

  const relevantSymbols = fileContext
    ? astNodes.filter((n) => n.file === fileContext.file).slice(0, 15)
    : astNodes.slice(0, 20);

  if (!aiClient?.isConfigured()) {
    const symList = relevantSymbols.map((s) => `- \`${s.file}:${s.lineStart}\` (\`${s.kind} ${s.name}\`)`).join('\n');
    return isArabic
      ? `تم استلام سؤالك عبر CodePulse. الرموز المرتبطة في الرسم البياني للكود (AST):\n${symList || '- لا توجد رموز مفهرسة بعد.'}\n\n*(فعّل مفتاح AI API للحصول على شرح تفصيلي مباشر).*`
      : `CodePulse received your question. Relevant AST symbols:\n${symList || '- No indexed symbols yet.'}\n\n*(Configure an AI API key for full conversational answers).*`;
  }

  const systemPrompt = `You are CodePulse, a senior security & architecture assistant replying inside a GitHub Pull Request thread.
Answer in the EXACT same language as the user's question (${isArabic ? 'Arabic' : 'English'}).
Cite only verified file paths, line numbers, and symbols provided in the AST/snippet context. Never invent paths or secrets.`;

  const userPrompt = maskSecrets(
    JSON.stringify({
      question,
      file: fileContext?.file,
      code_snippet: fileContext?.snippet?.slice(0, 6000),
      ast_symbols: relevantSymbols.map((s) => ({
        file: s.file,
        kind: s.kind,
        name: s.name,
        lines: `${s.lineStart}-${s.lineEnd}`
      }))
    })
  );

  const res = await aiClient.complete({
    systemPrompt,
    userPrompt,
    temperature: 0.2
  });
  return maskSecrets(res.text);
}
