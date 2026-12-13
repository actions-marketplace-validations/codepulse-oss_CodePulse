import fs from 'node:fs/promises';
import path from 'node:path';
import {
  importAirGapBundle,
  prewarmDefaultEmbeddingsModel
} from '@codepulse-oss/core';

export async function runAirgapBundleCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const action = rest[0] || 'status';
  if (action === 'import') {
    const bundlePath = typeof flags.file === 'string' ? flags.file : rest[1];
    if (!bundlePath) {
      throw new Error('Specify bundle path: codepulse airgap-bundle import <bundle.zip>');
    }
    const targetDir = typeof flags.dir === 'string' ? path.resolve(flags.dir) : undefined;
    const zipBytes = new Uint8Array(await fs.readFile(path.resolve(bundlePath)));
    const res = await importAirGapBundle(zipBytes, targetDir);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (action === 'prewarm') {
    const res = await prewarmDefaultEmbeddingsModel({
      cacheDir: typeof flags.dir === 'string' ? path.resolve(flags.dir) : undefined
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (action === 'export') {
    const outPath = path.resolve(typeof flags.out === 'string' ? flags.out : rest[1] || `CodePulse-AirGap-Bundle.zip`);
    const rootDir = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
    const { zipSync, strToU8 } = await import('fflate');
    const files: Record<string, Uint8Array> = {};
    const manifestEntries: Array<{ path: string; sha256: string; bytes: number }> = [];
    const { createHash } = await import('node:crypto');

    const collectDir = async (relPrefix: string, absDir: string) => {
      const entries = await fs.readdir(absDir, { withFileTypes: true }).catch(() => []);
      for (const e of entries) {
        const abs = path.join(absDir, e.name);
        const rel = `${relPrefix}/${e.name}`;
        if (e.isDirectory()) {
          await collectDir(rel, abs);
        } else if (e.isFile() && !e.name.endsWith('.map')) {
          const buf = new Uint8Array(await fs.readFile(abs));
          files[rel] = buf;
          manifestEntries.push({
            path: rel,
            sha256: createHash('sha256').update(buf).digest('hex'),
            bytes: buf.byteLength
          });
        }
      }
    };

    const rulePacksDir = path.join(rootDir, 'rule-packs');
    const coreDataDir = path.join(rootDir, 'packages', 'core', 'data');
    if (await fs.stat(rulePacksDir).then((s) => s.isDirectory()).catch(() => false)) {
      await collectDir('rule-packs', rulePacksDir);
    }
    if (await fs.stat(coreDataDir).then((s) => s.isDirectory()).catch(() => false)) {
      await collectDir('data', coreDataDir);
    }

    const schemaFile = path.join(rootDir, '.codepulse.schema.json');
    if (await fs.stat(schemaFile).then((s) => s.isFile()).catch(() => false)) {
      const schemaBuf = new Uint8Array(await fs.readFile(schemaFile));
      files['.codepulse.schema.json'] = schemaBuf;
      manifestEntries.push({
        path: '.codepulse.schema.json',
        sha256: createHash('sha256').update(schemaBuf).digest('hex'),
        bytes: schemaBuf.byteLength
      });
    }

    const fileHashes: Record<string, string> = {};
    for (const item of manifestEntries) {
      fileHashes[item.path] = item.sha256;
    }

    files['manifest.json'] = strToU8(
      JSON.stringify(
        {
          version: await (await import('../args.js')).readPackageVersion(),
          generatedAt: new Date().toISOString(),
          filesCount: manifestEntries.length,
          files: fileHashes
        },
        null,
        2
      ) + '\n'
    );

    const zipped = zipSync(files, { level: 6 });
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, zipped);
    console.log(JSON.stringify({ ok: true, outPath, filesCount: manifestEntries.length, bytes: zipped.byteLength }, null, 2));
    return;
  }

  throw new Error(`Unknown airgap-bundle action "${action}". Use: import | export | prewarm`);
}
