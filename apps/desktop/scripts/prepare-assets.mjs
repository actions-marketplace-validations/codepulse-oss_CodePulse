import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(desktopRoot, '../..');

const SHARED_ALIAS = {
  'jsonc-parser': path.join(repoRoot, 'node_modules', 'jsonc-parser', 'lib', 'esm', 'main.js')
};

const SHARED_EXTERNAL = [
  'electron',
  'node:sqlite',
  'playwright',
  '@playwright/test',
  '@ast-grep/napi',
  '@ast-grep/napi-*',
  'oxlint',
  '@oxlint/*',
  'oxc-resolver',
  '@oxc-resolver/*',
  '@libpg-query/parser',
  '@libpg-query/*',
  'sqlite-vec',
  'sqlite-vec-*',
  'tinypool',
  'z3-solver',
  '@electric-sql/pglite',
  'prettier',
  '@parcel/watcher',
  '@parcel/watcher-*',
  '@resvg/resvg-js',
  '@resvg/resvg-js-*',
  '@huggingface/transformers',
  'onnxruntime-web',
  'onnxruntime-node',
  '@axe-core/playwright',
  'axe-core',
  'sharp',
  'promptfoo',
  'xmlbuilder2',
  'libxmljs2',
  'ajv-formats-draft2019',
  '@commitlint/core',
  '@commitlint/*',
  'conventional-commits-filter',
  'shiki',
  '@shikijs/*'
];

const STAGE_RUNTIME_PACKAGES = [
  'oxc-resolver',
  '@libpg-query/parser',
  'tinypool',
  'sqlite-vec',
  'z3-solver',
  '@electric-sql/pglite',
  'prettier',
  '@parcel/watcher',
  '@resvg/resvg-js',
  '@ast-grep/napi',
  'oxlint',
  '@huggingface/transformers',
  '@commitlint/core'
];

function isMatchingNativeOptionalDep(dep) {
  const osKey = process.platform === 'win32' ? 'windows' : process.platform;
  const expectedPlatArch = `${process.platform}-${process.arch}`;
  if (dep.startsWith('@oxc-resolver/binding-')) {
    return dep.includes(process.platform) && dep.includes(process.arch === 'x64' ? 'x64' : process.arch);
  }
  if (dep.startsWith('sqlite-vec-')) {
    return dep === `sqlite-vec-${osKey}-${process.arch}`;
  }
  if (dep.startsWith('@oxlint/binding-')) {
    return dep.startsWith(`@oxlint/binding-${expectedPlatArch}`);
  }
  if (dep.startsWith('@ast-grep/napi-')) {
    return dep.includes(expectedPlatArch);
  }
  if (dep.startsWith('@parcel/watcher-')) {
    return dep.includes(expectedPlatArch);
  }
  if (dep.startsWith('@resvg/resvg-js-')) {
    return dep.includes(expectedPlatArch);
  }
  return true;
}

async function resolveInstalledPackageDir(pkgName) {
  const parts = pkgName.split('/');
  const candidates = [
    path.join(repoRoot, 'node_modules', ...parts),
    path.join(repoRoot, 'packages', 'core', 'node_modules', ...parts),
    path.join(repoRoot, 'apps', 'web', 'node_modules', ...parts),
    path.join(desktopRoot, 'node_modules', ...parts)
  ];
  for (const candidate of candidates) {
    const stat = await fs.stat(candidate).catch(() => null);
    if (stat && stat.isDirectory()) return candidate;
  }
  return null;
}

async function stageRuntimePackage(pkgName, stageNodeModules) {
  const visited = new Set();
  const EXCLUDED_STAGE_DEPS = new Set(['onnxruntime-node', 'sharp', 'promptfoo']);
  async function copyPkg(name) {
    if (visited.has(name) || EXCLUDED_STAGE_DEPS.has(name)) {
      return;
    }
    visited.add(name);
    const src = await resolveInstalledPackageDir(name);
    if (!src) return;
    const dest = path.join(stageNodeModules, ...name.split('/'));
    await copyDir(src, dest);
    const pkgJsonPath = path.join(src, 'package.json');
    const pkgJson = JSON.parse(await fs.readFile(pkgJsonPath, 'utf8').catch(() => '{}'));
    const allDeps = {
      ...(pkgJson.dependencies || {}),
      ...(pkgJson.optionalDependencies || {})
    };
    for (const dep of Object.keys(allDeps)) {
      if (dep.startsWith('@types/')) continue;
      if (!isMatchingNativeOptionalDep(dep)) continue;
      await copyPkg(dep);
    }
  }
  await copyPkg(pkgName);
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a, b, t) {
  return a + (b - a) * clamp01(t);
}

function mixRgb(c1, c2, t) {
  const k = clamp01(t);
  return [c1[0] + (c2[0] - c1[0]) * k, c1[1] + (c2[1] - c1[1]) * k, c1[2] + (c2[2] - c1[2]) * k];
}

function sdRoundedBox(px, py, cx, cy, hw, hh, r) {
  const qx = Math.abs(px - cx) - hw + r;
  const qy = Math.abs(py - cy) - hh + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

function distSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const l2 = dx * dx + dy * dy;
  if (l2 === 0) return Math.hypot(px - x1, py - y1);
  const t = clamp01(((px - x1) * dx + (py - y1) * dy) / l2);
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function distPolyline(px, py, pts) {
  let d = Infinity;
  for (let i = 0; i < pts.length - 1; i++) {
    const s = distSegment(px, py, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1]);
    if (s < d) d = s;
  }
  return d;
}

/**
 * Render an antialiased 120-space geometric CodePulse emblem (squircle + faceted gradient shield + emerald pulse wave).
 */
function buildPngBuffer(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const scale = size / 120;
  const shieldPts = [
    [60, 19],
    [93, 34],
    [93, 61],
    [87, 79],
    [75, 93],
    [60, 102.5],
    [45, 93],
    [33, 79],
    [27, 61],
    [27, 34],
    [60, 19]
  ];
  const pulsePts = [
    [35, 62],
    [46.5, 62],
    [53.5, 43],
    [62.5, 77.5],
    [70.5, 53.5],
    [75.5, 62],
    [85, 62]
  ];
  const aa = 1.15 / scale;

  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0;
    const sy = (y + 0.5) / scale;
    for (let x = 0; x < size; x++) {
      const sx = (x + 0.5) / scale;
      const px = rowStart + 1 + x * 4;

      const dBox = sdRoundedBox(sx, sy, 60, 60, 56, 56, 28);
      if (dBox > aa) {
        raw[px] = 0; raw[px + 1] = 0; raw[px + 2] = 0; raw[px + 3] = 0;
        continue;
      }

      const diag = (sx + sy) / 240;
      let rgb = mixRgb([17, 24, 39], [7, 10, 16], diag);

      const dGlow = Math.hypot(sx - 60, sy - 56) / 46;
      if (dGlow < 1) {
        const gStrength = Math.pow(1 - dGlow, 1.8) * 0.24;
        rgb = mixRgb(rgb, [16, 185, 129], gStrength);
      }

      // Subtle rim highlight along squircle edge
      const rimAlpha = clamp01(1 - Math.abs(dBox + 1) / (1.3 + aa)) * 0.42;
      if (rimAlpha > 0) {
        const rimCol = mixRgb([56, 189, 248], [16, 185, 129], diag);
        rgb = mixRgb(rgb, rimCol, rimAlpha);
      }

      // Shield outer stroke
      const dShield = distPolyline(sx, sy, shieldPts);
      const shieldAlpha = clamp01((2.25 - dShield) / aa);
      if (shieldAlpha > 0) {
        const sGrad = diag < 0.5 ? mixRgb([56, 189, 248], [99, 102, 241], diag * 2) : mixRgb([99, 102, 241], [16, 185, 129], (diag - 0.5) * 2);
        rgb = mixRgb(rgb, sGrad, shieldAlpha);
      }

      // Pulse waveform + peak beacon
      const dPulse = distPolyline(sx, sy, pulsePts);
      const pulseAlpha = clamp01((2.4 - dPulse) / aa);
      if (pulseAlpha > 0) {
        const pGrad = mixRgb([56, 189, 248], [16, 185, 129], (sx - 35) / 50);
        rgb = mixRgb(rgb, pGrad, pulseAlpha);
      }
      const dPeak = Math.hypot(sx - 53.5, sy - 43);
      const peakAlpha = clamp01((3.5 - dPeak) / aa);
      if (peakAlpha > 0) {
        rgb = mixRgb(rgb, [110, 231, 183], peakAlpha);
      }

      const outerAlpha = clamp01((-dBox + aa * 0.5) / aa);
      raw[px] = Math.round(rgb[0]);
      raw[px + 1] = Math.round(rgb[1]);
      raw[px + 2] = Math.round(rgb[2]);
      raw[px + 3] = Math.round(outerAlpha * 255);
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

function generateIcons() {
  const png512 = buildPngBuffer(512);
  const png256 = buildPngBuffer(256);

  // Wrap 256x256 PNG inside standard ICO container
  const icoHeader = Buffer.alloc(6);
  icoHeader.writeUInt16LE(0, 0);
  icoHeader.writeUInt16LE(1, 2);
  icoHeader.writeUInt16LE(1, 4);

  const dirEntry = Buffer.alloc(16);
  dirEntry[0] = 0; // 256px
  dirEntry[1] = 0;
  dirEntry[2] = 0;
  dirEntry[3] = 0;
  dirEntry.writeUInt16LE(1, 4);
  dirEntry.writeUInt16LE(32, 6);
  dirEntry.writeUInt32LE(png256.length, 8);
  dirEntry.writeUInt32LE(22, 12);

  return { png: png512, ico: Buffer.concat([icoHeader, dirEntry, png256]) };
}

async function copyDir(src, dest) {
  await fs.mkdir(dest, { recursive: true });
  const entries = await fs.readdir(src, { withFileTypes: true });
  for (const e of entries) {
    const s = path.join(src, e.name);
    const d = path.join(dest, e.name);
    if (e.isDirectory()) {
      await copyDir(s, d);
    } else if (e.isFile() && !e.name.endsWith('.map')) {
      await fs.copyFile(s, d);
    }
  }
}

async function main() {
  const buildDir = path.join(desktopRoot, 'build');
  const resourcesDir = path.join(desktopRoot, 'resources');
  const distDir = path.join(desktopRoot, 'dist');
  await fs.mkdir(buildDir, { recursive: true });
  await fs.mkdir(resourcesDir, { recursive: true });
  await fs.mkdir(distDir, { recursive: true });

  // 1. Icons
  const { png, ico } = generateIcons();
  await fs.writeFile(path.join(buildDir, 'icon.png'), png);
  await fs.writeFile(path.join(buildDir, 'icon.ico'), ico);
  await fs.writeFile(path.join(resourcesDir, 'icon.png'), png);

  // 2. Copy Cockpit UI static files & full offline legal documents
  await copyDir(path.join(repoRoot, 'apps', 'web', 'public'), path.join(resourcesDir, 'public'));
  if (await fs.stat(path.join(repoRoot, 'rule-packs')).then((s) => s.isDirectory()).catch(() => false)) {
    await copyDir(path.join(repoRoot, 'rule-packs'), path.join(resourcesDir, 'rule-packs'));
  }
  if (await fs.stat(path.join(repoRoot, 'packages', 'core', 'data')).then((s) => s.isDirectory()).catch(() => false)) {
    await copyDir(path.join(repoRoot, 'packages', 'core', 'data'), path.join(resourcesDir, 'data'));
  }
  for (const legalName of ['PRIVACY.md', 'TERMS.md', 'LICENSE', 'CHANGELOG.md']) {
    await fs.copyFile(path.join(repoRoot, legalName), path.join(resourcesDir, legalName)).catch(() => undefined);
  }

  // 3. Copy Tree-sitter WASM grammars & runtime
  const wasmOut = path.join(resourcesDir, 'wasm');
  await fs.mkdir(wasmOut, { recursive: true });
  const wasmsDir = path.join(repoRoot, 'node_modules', 'tree-sitter-wasms', 'out');
  const wtsWasm = path.join(repoRoot, 'node_modules', 'web-tree-sitter', 'tree-sitter.wasm');
  await fs.copyFile(wtsWasm, path.join(wasmOut, 'tree-sitter.wasm'));
  await copyDir(wasmsDir, wasmOut);

  // 4. Bundle main.ts & preload.ts into clean CommonJS files for Electron
  await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'main.ts')],
    outfile: path.join(distDir, 'main.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: SHARED_EXTERNAL,
    alias: SHARED_ALIAS,
    define: {
      'import.meta.url': 'importMetaUrl',
      '__CODEPULSE_TELEMETRY_ENDPOINT__': JSON.stringify(process.env.CODEPULSE_TELEMETRY_ENDPOINT || ''),
      '__CODEPULSE_BOT_BROKER_URL__': JSON.stringify(process.env.CODEPULSE_BOT_BROKER_URL || '')
    },
    banner: {
      js: 'const importMetaUrl = require("url").pathToFileURL(__filename).href;'
    }
  });

  await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'preload.ts')],
    outfile: path.join(distDir, 'preload.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: ['electron']
  });

  await esbuild.build({
    entryPoints: [path.join(desktopRoot, 'src', 'worker.ts')],
    outfile: path.join(distDir, 'worker.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: SHARED_EXTERNAL,
    alias: SHARED_ALIAS,
    define: {
      'import.meta.url': 'importMetaUrl',
      '__CODEPULSE_TELEMETRY_ENDPOINT__': JSON.stringify(process.env.CODEPULSE_TELEMETRY_ENDPOINT || ''),
      '__CODEPULSE_BOT_BROKER_URL__': JSON.stringify(process.env.CODEPULSE_BOT_BROKER_URL || '')
    },
    banner: {
      js: 'const importMetaUrl = require("url").pathToFileURL(__filename).href;'
    }
  });

  await esbuild.build({
    entryPoints: [path.join(repoRoot, 'packages', 'mcp', 'src', 'scan-worker.ts')],
    outfile: path.join(distDir, 'scan-worker.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: SHARED_EXTERNAL,
    alias: SHARED_ALIAS,
    define: {
      'import.meta.url': 'importMetaUrl',
      '__CODEPULSE_TELEMETRY_ENDPOINT__': JSON.stringify(process.env.CODEPULSE_TELEMETRY_ENDPOINT || ''),
      '__CODEPULSE_BOT_BROKER_URL__': JSON.stringify(process.env.CODEPULSE_BOT_BROKER_URL || '')
    },
    banner: {
      js: 'const importMetaUrl = require("url").pathToFileURL(__filename).href;'
    }
  });

  await esbuild.build({
    entryPoints: [path.join(repoRoot, 'packages', 'core', 'src', 'audit', 'scan-pool-worker.ts')],
    outfile: path.join(distDir, 'scan-pool-worker.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: SHARED_EXTERNAL,
    alias: SHARED_ALIAS,
    define: {
      'import.meta.url': 'importMetaUrl'
    },
    banner: {
      js: 'const importMetaUrl = require("url").pathToFileURL(__filename).href;'
    }
  });

  await esbuild.build({
    stdin: {
      contents: `
        import path from 'node:path';
        import os from 'node:os';
        import { CodePulseDatabase } from '@codepulse-oss/core';
        import { JobQueueManager, startStdioMcpServer } from '@codepulse-oss/mcp';
        const repoPath = process.cwd();
        const dbPath = process.env.CODEPULSE_DB_PATH || path.join(os.homedir(), '.codepulse', 'desktop.db');
        const db = new CodePulseDatabase(dbPath);
        const queue = new JobQueueManager(db);
        startStdioMcpServer({ db, queue, defaultRepoPath: repoPath }).catch((err) => {
          console.error(err);
          process.exit(1);
        });
      `,
      resolveDir: desktopRoot,
      loader: 'ts'
    },
    outfile: path.join(resourcesDir, 'mcp-stdio.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    external: SHARED_EXTERNAL,
    alias: SHARED_ALIAS,
    define: {
      'import.meta.url': 'importMetaUrl',
      '__CODEPULSE_TELEMETRY_ENDPOINT__': JSON.stringify(process.env.CODEPULSE_TELEMETRY_ENDPOINT || ''),
      '__CODEPULSE_BOT_BROKER_URL__': JSON.stringify(process.env.CODEPULSE_BOT_BROKER_URL || '')
    },
    banner: {
      js: 'const importMetaUrl = require("url").pathToFileURL(__filename).href;'
    }
  });

  // 5. Stage clean dependency-free app directory for electron-builder
  const stageDir = path.join(desktopRoot, 'app-stage');
  await fs.mkdir(path.join(stageDir, 'dist'), { recursive: true });
  await fs.copyFile(path.join(distDir, 'main.cjs'), path.join(stageDir, 'dist', 'main.cjs'));
  await fs.copyFile(path.join(distDir, 'preload.cjs'), path.join(stageDir, 'dist', 'preload.cjs'));
  await fs.copyFile(path.join(distDir, 'worker.cjs'), path.join(stageDir, 'dist', 'worker.cjs'));
  await fs.copyFile(path.join(distDir, 'scan-worker.cjs'), path.join(stageDir, 'dist', 'scan-worker.cjs'));
  await fs.copyFile(path.join(distDir, 'scan-pool-worker.cjs'), path.join(stageDir, 'dist', 'scan-pool-worker.cjs'));
  const stageNodeModules = path.join(stageDir, 'node_modules');
  await fs.rm(stageNodeModules, { recursive: true, force: true }).catch(() => undefined);
  await fs.mkdir(stageNodeModules, { recursive: true });
  for (const runtimePkg of STAGE_RUNTIME_PACKAGES) {
    await stageRuntimePackage(runtimePkg, stageNodeModules);
  }
  // Prune C++ build sources from prebuilt @parcel/watcher (native .node lives in @parcel/watcher-<plat>-<arch>)
  for (const pruneRel of ['src', 'binding.gyp']) {
    await fs.rm(path.join(stageNodeModules, '@parcel', 'watcher', pruneRel), { recursive: true, force: true }).catch(() => undefined);
  }
  // Prune source/type/map bloat inside staged transformers + onnxruntime-web (keep Node JS + asyncify/standard WASM runtime)
  const transformersStageDir = path.join(stageNodeModules, '@huggingface', 'transformers');
  for (const pruneRel of ['src', 'types', 'README.md']) {
    await fs.rm(path.join(transformersStageDir, pruneRel), { recursive: true, force: true }).catch(() => undefined);
  }
  const ortWebDistDir = path.join(stageNodeModules, 'onnxruntime-web', 'dist');
  const ortEntries = await fs.readdir(ortWebDistDir, { withFileTypes: true }).catch(() => []);
  const keepOrtFiles = new Set([
    'ort-wasm-simd-threaded.asyncify.mjs',
    'ort-wasm-simd-threaded.asyncify.wasm',
    'ort-wasm-simd-threaded.mjs',
    'ort-wasm-simd-threaded.wasm',
    'ort.min.js',
    'ort.min.mjs',
    'ort.node.min.js',
    'ort.node.min.mjs',
    'ort.wasm.min.js',
    'ort.wasm.min.mjs',
    'ort.bundle.min.mjs',
    'ort.wasm.bundle.min.mjs'
  ]);
  for (const entry of ortEntries) {
    if (!keepOrtFiles.has(entry.name)) {
      await fs.rm(path.join(ortWebDistDir, entry.name), { recursive: true, force: true }).catch(() => undefined);
    }
  }

  // Prune unused prettier CLI/parser plugins (keep standalone + statically imported plugins in both CJS .js and ESM .mjs)
  const prettierStageDir = path.join(stageNodeModules, 'prettier');
  for (const pruneRel of [
    'internal',
    'bin',
    'doc.js',
    'doc.mjs',
    'doc.d.ts',
    'index.cjs',
    'index.mjs',
    'index.d.ts',
    'plugins/flow.js',
    'plugins/flow.mjs',
    'plugins/flow.d.ts',
    'plugins/angular.js',
    'plugins/angular.mjs',
    'plugins/angular.d.ts',
    'plugins/glimmer.js',
    'plugins/glimmer.mjs',
    'plugins/glimmer.d.ts',
    'plugins/graphql.js',
    'plugins/graphql.mjs',
    'plugins/graphql.d.ts',
    'plugins/meriyah.js',
    'plugins/meriyah.mjs',
    'plugins/meriyah.d.ts',
    'plugins/acorn.js',
    'plugins/acorn.mjs',
    'plugins/acorn.d.ts'
  ]) {
    await fs.rm(path.join(prettierStageDir, ...pruneRel.split('/')), { recursive: true, force: true }).catch(() => undefined);
  }
  const pkg = JSON.parse(await fs.readFile(path.join(desktopRoot, 'package.json'), 'utf8'));
  await fs.writeFile(
    path.join(stageDir, 'package.json'),
    JSON.stringify(
      {
        name: 'codepulse',
        productName: 'CodePulse',
        version: pkg.version,
        author: pkg.author || 'CodePulse OSS <opensource@codepulse-oss.dev>',
        homepage: pkg.homepage || 'https://github.com/codepulse-oss/CodePulse',
        license: pkg.license || 'AGPL-3.0-only',
        description: 'CodePulse',
        main: './dist/main.cjs'
      },
      null,
      2
    ) + '\n',
    'utf8'
  );

  console.log('Desktop assets and Electron main.cjs bundle prepared successfully.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
