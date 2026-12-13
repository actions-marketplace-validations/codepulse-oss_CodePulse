import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import * as cdx from '@cyclonedx/cyclonedx-library';
import { PackageURL } from 'packageurl-js';
import semver from 'semver';
import satisfies from 'spdx-satisfies';
import { toPosixPath } from '../utils/platform.js';

const require = createRequire(import.meta.url);
const spdxCorrect = require('spdx-correct') as (license: string) => string | null;
const spdxLicenseIds = new Set<string>(require('spdx-license-ids') as string[]);

const PERMISSIVE_SPDX_ALLOWLIST = [
  'MIT',
  'Apache-2.0',
  'ISC',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'Unlicense',
  '0BSD',
  'CC0-1.0',
  'BlueOak-1.0.0'
];

export type SbomFormat = 'cyclonedx' | 'spdx';

export interface SbomComponent {
  ecosystem: 'npm' | 'pypi' | 'cargo' | 'golang';
  name: string;
  version: string;
  purl: string;
  license?: string;
  sourceFile: string;
}

export interface SbomLicenseConflict {
  packageName: string;
  version: string;
  license: string;
  reason: string;
}

export interface GeneratedSbomResult {
  format: SbomFormat;
  componentCount: number;
  manifestsScanned: string[];
  components: SbomComponent[];
  licenseBreakdown: Record<string, number>;
  licenseConflicts: SbomLicenseConflict[];
  document: Record<string, unknown>;
  serializedJson: string;
}

/**
 * Normalize raw license strings cleanly into canonical SPDX identifiers using `spdx-correct`
 * and `spdx-license-ids`.
 */
export function normalizeSpdxLicense(rawLicense?: string): string | undefined {
  const raw = rawLicense?.trim();
  if (!raw) return undefined;
  if (spdxLicenseIds.has(raw)) return raw;
  try {
    const corrected = spdxCorrect(raw);
    if (corrected) return corrected;
  } catch {
    // Non-standard compound expressions fall back directly to spdx-satisfies / raw
  }
  return raw;
}

function makePurl(ecosystem: SbomComponent['ecosystem'], name: string, version: string): string {
  const cleanVer = version.replace(/^[^0-9A-Za-z]+/, '') || 'unknown';
  try {
    if (ecosystem === 'npm' && name.startsWith('@') && name.includes('/')) {
      const [ns, pkgName] = name.split('/', 2);
      return new PackageURL('npm', ns, pkgName!, cleanVer).toString();
    }
    return new PackageURL(ecosystem, null, name, cleanVer).toString();
  } catch {
    const encoded = ecosystem === 'npm' && name.startsWith('@') ? `%40${name.slice(1)}` : name;
    return `pkg:${ecosystem}/${encoded}@${cleanVer}`;
  }
}

async function collectLockComponents(repoPath: string): Promise<{ components: SbomComponent[]; manifests: string[] }> {
  const components: SbomComponent[] = [];
  const manifests: string[] = [];
  const seenPurls = new Set<string>();

  const pushComp = (comp: Omit<SbomComponent, 'purl'>) => {
    const normalizedLicense = normalizeSpdxLicense(comp.license);
    const coercedSemver = semver.valid(comp.version) ?? semver.coerce(comp.version)?.version ?? comp.version;
    const purl = makePurl(comp.ecosystem, comp.name, coercedSemver);
    if (seenPurls.has(purl)) return;
    seenPurls.add(purl);
    components.push({
      ...comp,
      ...(normalizedLicense ? { license: normalizedLicense } : {}),
      purl
    });
  };

  // 1. npm package-lock.json (v2/v3 & v1)
  try {
    const lockRaw = await fs.readFile(path.join(repoPath, 'package-lock.json'), 'utf8');
    const lock = JSON.parse(lockRaw) as {
      packages?: Record<string, { version?: string; license?: string }>;
      dependencies?: Record<string, { version?: string }>;
    };
    manifests.push('package-lock.json');
    if (lock.packages) {
      for (const [pkgPath, meta] of Object.entries(lock.packages)) {
        if (!pkgPath || !meta?.version) continue;
        const idx = pkgPath.lastIndexOf('node_modules/');
        const name = idx >= 0 ? pkgPath.slice(idx + 'node_modules/'.length) : pkgPath;
        if (!name) continue;
        pushComp({
          ecosystem: 'npm',
          name,
          version: meta.version,
          ...(meta.license ? { license: meta.license } : {}),
          sourceFile: 'package-lock.json'
        });
      }
    } else if (lock.dependencies) {
      for (const [name, meta] of Object.entries(lock.dependencies)) {
        if (meta?.version) {
          pushComp({ ecosystem: 'npm', name, version: meta.version, sourceFile: 'package-lock.json' });
        }
      }
    }
  } catch {
    try {
      const pkgRaw = await fs.readFile(path.join(repoPath, 'package.json'), 'utf8');
      const pkg = JSON.parse(pkgRaw) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      manifests.push('package.json');
      for (const [name, ver] of Object.entries({ ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) })) {
        pushComp({ ecosystem: 'npm', name, version: ver, sourceFile: 'package.json' });
      }
    } catch {
      // ignore
    }
  }

  // 2. Python requirements.txt
  for (const pyFile of ['requirements.txt', 'requirements-dev.txt']) {
    try {
      const raw = await fs.readFile(path.join(repoPath, pyFile), 'utf8');
      manifests.push(pyFile);
      for (const line of raw.split(/\r?\n/)) {
        const clean = line.split('#')[0]?.trim() ?? '';
        const m = /^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([A-Za-z0-9_.*+-]+)/.exec(clean);
        if (m?.[1] && m[2]) {
          pushComp({ ecosystem: 'pypi', name: m[1], version: m[2], sourceFile: pyFile });
        }
      }
    } catch {
      // ignore
    }
  }

  // 3. Go go.sum
  try {
    const raw = await fs.readFile(path.join(repoPath, 'go.sum'), 'utf8');
    manifests.push('go.sum');
    for (const line of raw.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 2) {
        const mod = parts[0]!;
        const ver = parts[1]!.replace(/\/go\.mod$/, '');
        pushComp({ ecosystem: 'golang', name: mod, version: ver, sourceFile: 'go.sum' });
      }
    }
  } catch {
    // ignore
  }

  // 4. Rust Cargo.lock
  try {
    const raw = await fs.readFile(path.join(repoPath, 'Cargo.lock'), 'utf8');
    manifests.push('Cargo.lock');
    const blockRe = /\[\[package\]\]\s*\r?\nname\s*=\s*"([^"]+)"\s*\r?\nversion\s*=\s*"([^"]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = blockRe.exec(raw)) !== null) {
      pushComp({ ecosystem: 'cargo', name: m[1]!, version: m[2]!, sourceFile: 'Cargo.lock' });
    }
  } catch {
    // ignore
  }

  return {
    components: components.slice(0, 1500),
    manifests: manifests.map(toPosixPath)
  };
}

/**
 * Syft-inspired native Software Bill of Materials (CycloneDX v1.5 via `@cyclonedx/cyclonedx-library`
 * or SPDX v2.3) generator directly from repository lockfiles and package manifests.
 */
export async function generateProjectSbom(options: {
  repoPath: string;
  repoName?: string;
  format?: SbomFormat;
}): Promise<GeneratedSbomResult> {
  const { repoPath, repoName = path.basename(repoPath) || 'workspace', format = 'cyclonedx' } = options;
  const { components, manifests } = await collectLockComponents(repoPath);
  const timestamp = new Date();

  let document: Record<string, unknown>;
  if (format === 'spdx') {
    document = {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: `${repoName}-sbom`,
      documentNamespace: `https://github.com/codepulse-oss/CodePulse/spdx/${crypto.randomUUID()}`,
      creationInfo: {
        created: timestamp.toISOString(),
        creators: ['Tool: CodePulse-SBOM-Generator-3.4.0']
      },
      packages: components.map((c, idx) => ({
        name: c.name,
        SPDXID: `SPDXRef-Package-${idx + 1}`,
        versionInfo: c.version,
        downloadLocation: 'NOASSERTION',
        licenseConcluded: c.license || 'NOASSERTION',
        externalRefs: [
          {
            referenceCategory: 'PACKAGE-MANAGER',
            referenceType: 'purl',
            referenceLocator: c.purl
          }
        ]
      }))
    };
  } else {
    const bom = new cdx.Models.Bom();
    bom.serialNumber = `urn:uuid:${crypto.randomUUID()}`;
    bom.version = 1;
    bom.metadata.timestamp = timestamp;
    bom.metadata.component = new cdx.Models.Component(cdx.Enums.ComponentType.Application, repoName);
    bom.metadata.tools.components.add(
      new cdx.Models.Component(cdx.Enums.ComponentType.Application, 'codepulse-sbom', {
        version: '3.4.0'
      })
    );

    for (const c of components) {
      let parsedPurl: PackageURL | undefined;
      try {
        parsedPurl = PackageURL.fromString(c.purl);
      } catch {
        parsedPurl = undefined;
      }
      const licenses = new cdx.Models.LicenseRepository();
      if (c.license) {
        if (spdxLicenseIds.has(c.license)) {
          licenses.add(new cdx.Models.SpdxLicense(c.license));
        } else {
          licenses.add(new cdx.Models.NamedLicense(c.license));
        }
      }
      const properties = new cdx.Models.PropertyRepository();
      properties.add(new cdx.Models.Property('codepulse:ecosystem', c.ecosystem));
      properties.add(new cdx.Models.Property('codepulse:manifest', c.sourceFile));

      const comp = new cdx.Models.Component(cdx.Enums.ComponentType.Library, c.name, {
        version: c.version,
        bomRef: c.purl,
        ...(parsedPurl ? { purl: parsedPurl.toString() } : { purl: c.purl }),
        ...(licenses.size > 0 ? { licenses } : {}),
        properties
      });
      bom.components.add(comp);
    }

    const serializer = new cdx.Serialize.JsonSerializer(
      new cdx.Serialize.JSON.Normalize.Factory(cdx.Spec.Spec1dot5)
    );
    document = JSON.parse(serializer.serialize(bom)) as Record<string, unknown>;
    if (!Array.isArray(document.components)) {
      document.components = [];
    }
  }

  const licenseBreakdown: Record<string, number> = {};
  const licenseConflicts: SbomLicenseConflict[] = [];
  let rootLic = '';
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(repoPath, 'package.json'), 'utf8')) as { license?: string };
    rootLic = normalizeSpdxLicense(pkg.license) ?? '';
  } catch {
    // optional package.json
  }
  let rootPermissive = false;
  if (rootLic) {
    try {
      rootPermissive = satisfies(rootLic, PERMISSIVE_SPDX_ALLOWLIST);
    } catch {
      rootPermissive = /^(?:MIT|Apache-2\.0|ISC|BSD-2-Clause|BSD-3-Clause|Unlicense|0BSD)$/i.test(rootLic);
    }
  }

  for (const c of components) {
    const rawLic = (c.license || '').trim();
    const bucket = !rawLic
      ? 'Unknown'
      : /\bMIT\b/i.test(rawLic)
        ? 'MIT'
        : /\bApache-2\.0\b/i.test(rawLic)
          ? 'Apache-2.0'
          : /\bISC\b/i.test(rawLic)
            ? 'ISC'
            : /\bBSD/i.test(rawLic)
              ? 'BSD'
              : /\bAGPL/i.test(rawLic)
                ? 'AGPL'
                : /\bGPL/i.test(rawLic)
                  ? 'GPL'
                  : rawLic.slice(0, 32);
    licenseBreakdown[bucket] = (licenseBreakdown[bucket] ?? 0) + 1;
    if (rootPermissive && rawLic) {
      let spdxCompatible = false;
      try {
        spdxCompatible = satisfies(rawLic, PERMISSIVE_SPDX_ALLOWLIST);
      } catch {
        spdxCompatible = !(/\b(?:AGPL|GPL|SSPL|BSL|Elastic-2\.0)\b/i.test(rawLic));
      }
      if (!spdxCompatible && /\b(?:AGPL|GPL|LGPL|SSPL|BSL|Elastic-2\.0|MPL-2\.0|EPL|CDDL)\b/i.test(rawLic)) {
        licenseConflicts.push({
          packageName: c.name,
          version: c.version,
          license: rawLic,
          reason: `SPDX expression "${rawLic}" does not satisfy permissive license policy of "${rootLic}" repository`
        });
      }
    }
  }

  return {
    format,
    componentCount: components.length,
    manifestsScanned: manifests,
    components,
    licenseBreakdown,
    licenseConflicts,
    document,
    serializedJson: JSON.stringify(document, null, 2)
  };
}
