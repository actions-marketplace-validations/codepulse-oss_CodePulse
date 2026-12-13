#!/usr/bin/env node
/**
 * sync-marketplaces.mjs — CodePulse Multi-Marketplace Manifest & Version Synchronizer
 *
 * Usage:
 *   node scripts/sync-marketplaces.mjs --verify
 *   node scripts/sync-marketplaces.mjs --bump 3.2.1
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const WORKSPACE_PACKAGE_FILES = [
  'package.json',
  'packages/core/package.json',
  'packages/github/package.json',
  'packages/mcp/package.json',
  'packages/mcp-client-sdk/package.json',
  'packages/cli/package.json',
  'apps/web/package.json',
  'apps/desktop/package.json',
  'extensions/vscode-codepulse/package.json',
  'infra/telemetry-worker/package.json',
  'infra/github-bot-broker/package.json',
];

const MANIFEST_FILES = [
  { path: 'server.json', kind: 'json' },
  { path: 'glama.json', kind: 'json' },
  { path: 'smithery.yaml', kind: 'text' },
  { path: 'packaging/winget/CodePulse.CodePulse.yaml', kind: 'text' },
  { path: 'packaging/winget/CodePulse.CodePulse.locale.en-US.yaml', kind: 'text' },
  { path: 'packaging/winget/CodePulse.CodePulse.installer.yaml', kind: 'text' },
  { path: 'packaging/scoop/codepulse.json', kind: 'json' },
  { path: 'packaging/homebrew/Casks/codepulse.rb', kind: 'text' },
  { path: 'packaging/homebrew/Formula/codepulse-cli.rb', kind: 'text' },
  { path: 'packaging/linux/io.github.ymorningstar.CodePulse.metainfo.xml', kind: 'text' },
  { path: 'packaging/linux/PKGBUILD', kind: 'text' },
  { path: 'packaging/linux/snapcraft.yaml', kind: 'text' },
  { path: 'extensions/jetbrains-codepulse/gradle.properties', kind: 'text' },
  { path: 'extensions/jetbrains-codepulse/src/main/resources/META-INF/plugin.xml', kind: 'text' },
  { path: 'extensions/azure-devops-codepulse/vss-extension.json', kind: 'json' },
  { path: 'templates/codepulse.yml', kind: 'text' },
  { path: 'templates/gitlab-component-README.md', kind: 'text' },
  { path: 'templates/bitbucket-pipe/Dockerfile', kind: 'text' },
  { path: 'templates/bitbucket-pipe/README.md', kind: 'text' },
];

function readJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function writeJson(rel, obj) {
  fs.writeFileSync(path.join(ROOT, rel), `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function bumpAll(targetVer) {
  const pkgZero = readJson('package.json');
  const prevVer = pkgZero.version;

  for (const rel of WORKSPACE_PACKAGE_FILES) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const pkg = readJson(rel);
    pkg.version = targetVer;
    for (const sec of ['dependencies', 'devDependencies', 'peerDependencies']) {
      if (!pkg[sec]) continue;
      for (const name of Object.keys(pkg[sec])) {
        if (name.startsWith('@codepulse-oss/')) {
          pkg[sec][name] = `^${targetVer}`;
        }
      }
    }
    writeJson(rel, pkg);
  }

  for (const entry of MANIFEST_FILES) {
    const abs = path.join(ROOT, entry.path);
    if (!fs.existsSync(abs)) continue;
    if (entry.kind === 'json') {
      const json = readJson(entry.path);
      if (typeof json.version === 'string') json.version = targetVer;
      if (Array.isArray(json.packages)) {
        for (const p of json.packages) {
          if (typeof p.version === 'string') p.version = targetVer;
        }
      }
      if (typeof json.url === 'string' && prevVer && prevVer !== targetVer) {
        json.url = json.url.split(prevVer).join(targetVer);
      }
      writeJson(entry.path, json);
    } else if (prevVer && prevVer !== targetVer) {
      let content = fs.readFileSync(abs, 'utf8');
      content = content.replace(new RegExp(escapeRegex(prevVer), 'g'), targetVer);
      fs.writeFileSync(abs, content, 'utf8');
    }
  }

  console.log(`Synchronized all workspaces & marketplace manifests from ${prevVer} -> ${targetVer}`);
}

function verifyAll() {
  const rootPkg = readJson('package.json');
  const ver = rootPkg.version;
  const errors = [];

  for (const rel of WORKSPACE_PACKAGE_FILES) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) {
      errors.push(`Missing package.json: ${rel}`);
      continue;
    }
    const pkg = readJson(rel);
    if (pkg.version !== ver) {
      errors.push(`Version mismatch in ${rel}: expected ${ver}, got ${pkg.version}`);
    }
  }

  for (const entry of MANIFEST_FILES) {
    const abs = path.join(ROOT, entry.path);
    if (!fs.existsSync(abs)) {
      errors.push(`Missing manifest: ${entry.path}`);
      continue;
    }
    const raw = fs.readFileSync(abs, 'utf8');
    if (entry.kind === 'json') {
      try {
        const parsed = JSON.parse(raw);
        if (parsed.version && parsed.version !== ver) {
          errors.push(`JSON manifest version mismatch in ${entry.path}: expected ${ver}, got ${parsed.version}`);
        }
      } catch (e) {
        errors.push(`Invalid JSON in ${entry.path}: ${e.message}`);
      }
    } else if (!raw.includes(ver)) {
      errors.push(`Text manifest ${entry.path} does not contain expected version ${ver}`);
    }
  }

  if (errors.length > 0) {
    console.error('Marketplace manifest verification failed:\n - ' + errors.join('\n - '));
    process.exit(1);
  }
  console.log(`Verified ${WORKSPACE_PACKAGE_FILES.length} packages + ${MANIFEST_FILES.length} marketplace manifests at v${ver}.`);
}

const args = process.argv.slice(2);
const bumpIdx = args.indexOf('--bump');
if (bumpIdx !== -1) {
  const nextVer = args[bumpIdx + 1];
  if (!nextVer || !/^\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$/.test(nextVer)) {
    console.error('Usage: node scripts/sync-marketplaces.mjs --bump <semver>');
    process.exit(1);
  }
  bumpAll(nextVer);
}

verifyAll();
