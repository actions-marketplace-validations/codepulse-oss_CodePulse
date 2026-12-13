#!/usr/bin/env node
/**
 * check-copy-hygiene.mjs — User-facing documentation, UI copy & locale hygiene verifier.
 * Fails non-zero on leaked internal codenames, competitor tables, or AI hype phrasing.
 */
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();

const TARGET_FILES = [];
function collectDir(relDir, extensions) {
  const absDir = path.join(ROOT, relDir);
  if (!fs.existsSync(absDir)) return;
  for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === 'vendor' || entry.name === '__tests__') continue;
    const rel = path.posix.join(relDir.replace(/\\/g, '/'), entry.name);
    if (entry.isDirectory()) {
      collectDir(rel, extensions);
    } else if (extensions.some((ext) => entry.name.endsWith(ext))) {
      TARGET_FILES.push(rel);
    }
  }
}

for (const name of fs.readdirSync(ROOT)) {
  if (/^README(\.[a-z]{2})?\.md$/i.test(name) || name === 'CHANGELOG.md') {
    TARGET_FILES.push(name);
  }
}

collectDir('apps/web/public', ['.html', '.js']);
collectDir('packages/cli/src', ['.ts']);
collectDir('packages/github/src', ['.ts']);
collectDir('extensions/vscode-codepulse/src', ['.ts']);
collectDir('docs', ['.html', '.md']);

const BANNED_RULES = [
  { name: 'internal-depth-name', regex: /\bExhaustive\s+Fortress\b|\bالحصن\s+الشامل\b/i },
  {
    name: 'visible-legacy-depth-id',
    regex: /\bexhaustive_fortress\b/i,
    allowLine: (line, file) =>
      file.endsWith('.ts') ||
      line.includes('value="exhaustive_fortress"')
  },
  { name: 'internal-wave-ref', regex: /\bWave\s+[4567]\b/i },
  { name: 'internal-agent-id', regex: /\bAgent-?[123]\b/ },
  { name: 'internal-codename', regex: /\bGolden\s+Stack\b|\bPre-Crime\b|\bGod-mode\b|\bGod-module\b|\bVoidex\b/i },
  { name: 'competitor-comparison', regex: /\b(CodeRabbit|SonarQube|SonarCloud|GitHub Copilot Code Review)\b/ },
  { name: 'hype-copy', regex: /\b(10x|game-changing|revolutionary|unrivaled|magical)\b|Truly\s+Unlimited\s+∞-Scale/i }
];

const violations = [];
for (const rel of TARGET_FILES) {
  // Ignore prompt docs directory itself if any
  if (rel.startsWith('docs/AGENT3_')) continue;
  const abs = path.join(ROOT, rel);
  const raw = fs.readFileSync(abs, 'utf8');
  const lines = raw.split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const rule of BANNED_RULES) {
      if (!rule.regex.test(line)) continue;
      if (rule.allowLine && rule.allowLine(line, rel)) continue;
      violations.push({
        file: rel,
        line: idx + 1,
        rule: rule.name,
        excerpt: line.trim().slice(0, 140)
      });
    }
  });
}

if (violations.length > 0) {
  console.error(`Copy hygiene check failed (${violations.length} violation(s)):`);
  for (const v of violations) {
    console.error(` - ${v.file}:${v.line} [${v.rule}] ${v.excerpt}`);
  }
  process.exit(1);
}

console.log(`Copy hygiene check passed cleanly across ${TARGET_FILES.length} user-facing files (0 violations).`);
