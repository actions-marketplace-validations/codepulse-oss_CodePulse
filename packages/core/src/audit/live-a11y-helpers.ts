import { auditCssContentAst, type CssAuditDiagnostic } from './css-auditor.js';

export function auditInlineCssSafely(
  inlineStyleBlocks: Array<{ content: string; line: number }>,
  pageUrl: string
): CssAuditDiagnostic[] {
  const results: CssAuditDiagnostic[] = [];
  for (const blk of inlineStyleBlocks.slice(0, 10)) {
    results.push(...auditCssContentAst(blk.content, pageUrl || 'inline-style.css'));
  }
  return results;
}
