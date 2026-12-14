#!/usr/bin/env node
/**
 * build-airgap-bundle.mjs — Assemble self-contained CodePulse-AirGap-Bundle-<ver>.zip
 * compatible with `importAirGapBundle()` SHA-256 verification and CLI offline use.
 */
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ROOT = process.cwd();

async function loadFflate() {
  try {
    return await import('fflate');
  } catch {
    return await import(path.join(ROOT, 'packages/core/node_modules/fflate/esm/index.mjs'));
  }
}

async function addFile(files, hashes, archivePath, absPath) {
  const buf = new Uint8Array(await fs.readFile(absPath));
  const norm = archivePath.replace(/\\/g, '/').replace(/^\/+/, '');
  files[norm] = buf;
  hashes[norm] = crypto.createHash('sha256').update(buf).digest('hex');
}

async function addDir(files, hashes, archivePrefix, absDir, options = {}) {
  const entries = await fs.readdir(absDir, { withFileTypes: true }).catch(() => []);
  for (const e of entries) {
    const abs = path.join(absDir, e.name);
    const rel = `${archivePrefix}/${e.name}`;
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '__tests__') continue;
      await addDir(files, hashes, rel, abs, options);
    } else if (e.isFile()) {
      if (options.skipMaps && e.name.endsWith('.map')) continue;
      await addFile(files, hashes, rel, abs);
    }
  }
}

async function main() {
  const rootPkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const ver = String(rootPkg.version || '3.4.1').trim();
  const outIdx = process.argv.indexOf('--out');
  const outPath =
    outIdx !== -1 && process.argv[outIdx + 1]
      ? path.resolve(process.argv[outIdx + 1])
      : path.join(ROOT, 'apps', 'desktop', 'release', `CodePulse-AirGap-Bundle-${ver}.zip`);

  const { zipSync, strToU8 } = await loadFflate();
  const files = {};
  const hashes = {};

  // 1. Offline rule packs & core data (RetireJS, Nuclei passive, IaC rules, Tree-sitter WASMs if present)
  await addDir(files, hashes, 'rule-packs', path.join(ROOT, 'rule-packs'), { skipMaps: true });
  await addDir(files, hashes, 'data', path.join(ROOT, 'packages', 'core', 'data'), { skipMaps: true });

  // 2. Config schema, License & Offline guide
  for (const [archName, srcRel] of [
    ['.codepulse.schema.json', '.codepulse.schema.json'],
    ['AIRGAP_GUIDE.md', 'docs/AIRGAP_GUIDE.md'],
    ['LICENSE', 'LICENSE'],
    ['CHANGELOG.md', 'CHANGELOG.md']
  ]) {
    const abs = path.join(ROOT, srcRel);
    const exists = await fs.stat(abs).then((s) => s.isFile()).catch(() => false);
    if (exists) await addFile(files, hashes, archName, abs);
  }

  // 3. Built CLI distribution for offline inspection/execution
  const cliDistDir = path.join(ROOT, 'packages', 'cli', 'dist');
  const hasCliDist = await fs.stat(cliDistDir).then((s) => s.isDirectory()).catch(() => false);
  if (hasCliDist) {
    await addDir(files, hashes, 'cli/dist', cliDistDir, { skipMaps: true });
    await addFile(files, hashes, 'cli/package.json', path.join(ROOT, 'packages', 'cli', 'package.json'));
  }

  // 4. Write manifest matching importAirGapBundle schema (version + Record<rel, sha256>)
  files['manifest.json'] = strToU8(
    JSON.stringify(
      {
        version: ver,
        generatedAt: new Date().toISOString(),
        filesCount: Object.keys(hashes).length,
        files: hashes
      },
      null,
      2
    ) + '\n'
  );

  const zipped = zipSync(files, { level: 6 });
  await fs.mkdir(path.dirname(outPath), { recursive: true });
  await fs.writeFile(outPath, zipped);

  console.log(
    JSON.stringify(
      {
        ok: true,
        version: ver,
        outPath,
        filesCount: Object.keys(hashes).length,
        bytes: zipped.byteLength,
        mb: Number((zipped.byteLength / (1024 * 1024)).toFixed(2))
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
