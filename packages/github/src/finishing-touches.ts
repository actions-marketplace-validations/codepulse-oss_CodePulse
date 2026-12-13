export type FinishingTouchAction = 'add_docs' | 'generate_tests';

const DOCSTRING_MARKER = '<!-- codepulse:ft:docstrings -->';
const TESTS_MARKER = '<!-- codepulse:ft:tests -->';

function isCheckedMarkerLine(body: string, marker: string): boolean {
  for (const line of body.split(/\r?\n/)) {
    if (!line.includes(marker)) continue;
    if (/^\s*[-*]\s*\[[xX]\]\s+/.test(line)) return true;
  }
  return false;
}

/**
 * Parse Finishing Touches checkbox selections (`Add docstrings` / `Generate unit tests`)
 * from an edited CodePulse PR summary comment, returning only newly checked actions
 * when `previousBody` is provided.
 */
export function parseFinishingTouchesSelections(
  currentBody: string,
  previousBody?: string
): FinishingTouchAction[] {
  const actions: FinishingTouchAction[] = [];
  const docNow = isCheckedMarkerLine(currentBody, DOCSTRING_MARKER);
  const docPrev = previousBody ? isCheckedMarkerLine(previousBody, DOCSTRING_MARKER) : false;
  if (docNow && !docPrev) {
    actions.push('add_docs');
  }

  const testNow = isCheckedMarkerLine(currentBody, TESTS_MARKER);
  const testPrev = previousBody ? isCheckedMarkerLine(previousBody, TESTS_MARKER) : false;
  if (testNow && !testPrev) {
    actions.push('generate_tests');
  }

  return actions;
}

export function buildFinishingTouchesMarkdown(): string[] {
  return [
    '### Finishing Touches',
    `- [ ] ${DOCSTRING_MARKER} Add docstrings for modified public functions & exports`,
    `- [ ] ${TESTS_MARKER} Generate unit tests for uncovered PR changes`,
    ''
  ];
}
