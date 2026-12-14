import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import type { ReviewFinding } from '../types/review.js';
import { toPosixPath, writeJsonAtomic } from '../utils/platform.js';

export interface FeedbackMemoryRule {
  id: string;
  fingerprint: string;
  ruleId?: string;
  filePattern?: string;
  titlePattern?: string;
  reason?: string;
  createdAt: string;
}

export interface FeedbackMemoryStore {
  version: number;
  rules: FeedbackMemoryRule[];
}

function getMemoryFilePath(repoPath: string): string {
  return path.join(repoPath, '.codepulse', 'memory.json');
}

export function buildFindingFingerprint(finding: Pick<ReviewFinding, 'file' | 'rule_id' | 'category' | 'title'>): string {
  const key = `${toPosixPath(finding.file)}|${finding.rule_id ?? finding.category}|${finding.title.toLowerCase().trim()}`;
  return crypto.createHash('sha1').update(key).digest('hex').slice(0, 16);
}

export async function loadFeedbackMemory(repoPath: string): Promise<FeedbackMemoryStore> {
  try {
    const raw = await fs.readFile(getMemoryFilePath(repoPath), 'utf8');
    const parsed = JSON.parse(raw) as FeedbackMemoryStore;
    if (Array.isArray(parsed.rules)) return parsed;
  } catch {
    // No memory file yet
  }
  return { version: 1, rules: [] };
}

export async function addIgnoredPattern(
  repoPath: string,
  input: {
    finding?: Pick<ReviewFinding, 'file' | 'rule_id' | 'category' | 'title'>;
    ruleId?: string;
    filePattern?: string;
    titlePattern?: string;
    reason?: string;
  }
): Promise<FeedbackMemoryRule> {
  const store = await loadFeedbackMemory(repoPath);
  const fingerprint = input.finding
    ? buildFindingFingerprint(input.finding)
    : crypto
        .createHash('sha1')
        .update(`${input.ruleId ?? ''}|${input.filePattern ?? ''}|${input.titlePattern ?? ''}`)
        .digest('hex')
        .slice(0, 16);

  const existing = store.rules.find((r) => r.fingerprint === fingerprint);
  if (existing) return existing;

  const entry: FeedbackMemoryRule = {
    id: `mem-${crypto.randomBytes(4).toString('hex')}`,
    fingerprint,
    ruleId: input.ruleId ?? input.finding?.rule_id,
    filePattern: input.filePattern ?? (input.finding ? toPosixPath(input.finding.file) : undefined),
    titlePattern: input.titlePattern ?? input.finding?.title,
    reason: input.reason ?? 'Marked as false positive / ignored by team',
    createdAt: new Date().toISOString()
  };

  store.rules.push(entry);
  await writeJsonAtomic(getMemoryFilePath(repoPath), store, repoPath);
  return entry;
}

export async function removeIgnoredPattern(repoPath: string, ruleId: string): Promise<boolean> {
  const store = await loadFeedbackMemory(repoPath);
  const before = store.rules.length;
  store.rules = store.rules.filter((r) => r.id !== ruleId);
  if (store.rules.length === before) return false;
  await writeJsonAtomic(getMemoryFilePath(repoPath), store, repoPath);
  return true;
}

export async function filterFindingsByMemory(
  repoPath: string,
  findings: ReviewFinding[]
): Promise<{ findings: ReviewFinding[]; suppressedCount: number }> {
  const store = await loadFeedbackMemory(repoPath);
  if (store.rules.length === 0) {
    return { findings, suppressedCount: 0 };
  }

  let suppressedCount = 0;
  const kept = findings.filter((f) => {
    const fp = buildFindingFingerprint(f);
    const file = toPosixPath(f.file);
    const matched = store.rules.some((rule) => {
      if (rule.fingerprint === fp) return true;
      const ruleMatches = !rule.ruleId || rule.ruleId === f.rule_id;
      const fileMatches = !rule.filePattern || file.includes(rule.filePattern);
      const titleMatches =
        !rule.titlePattern || f.title.toLowerCase().includes(rule.titlePattern.toLowerCase());
      return Boolean(rule.ruleId || rule.filePattern || rule.titlePattern) && ruleMatches && fileMatches && titleMatches;
    });
    if (matched) suppressedCount++;
    return !matched;
  });

  return { findings: kept, suppressedCount };
}
