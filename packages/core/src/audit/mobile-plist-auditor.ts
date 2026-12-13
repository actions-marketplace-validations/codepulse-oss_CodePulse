import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { mapSeverityToTier, type FindingSeverity, type ReviewFinding } from '../types/review.js';
import { parsePlistAuto, parseXmlSafe } from '../utils/config-parsers.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

function pushMobFinding(
  out: ReviewFinding[],
  seen: Set<string>,
  opts: {
    ruleId: string;
    severity: FindingSeverity;
    cwe: string;
    file: string;
    line: number;
    title: string;
    body: string;
    recommendation: string;
  }
) {
  const key = `${opts.ruleId}:${opts.file}:${opts.line}`;
  if (seen.has(key)) return;
  seen.add(key);
  out.push({
    id: `mob-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
    severity: opts.severity,
    tier: mapSeverityToTier(opts.severity),
    confidence: 0.94,
    category: 'security',
    title: `[Mobile/XML] ${opts.title}`,
    body: opts.body,
    file: opts.file,
    line_start: opts.line,
    line_end: opts.line,
    source: 'sast',
    rule_id: opts.ruleId,
    cwe: opts.cwe,
    compliance_tags: ['OWASP-MASVS', 'OWASP-A05'],
    blast_radius: {
      risk_score: opts.severity === 'critical' ? 90 : opts.severity === 'high' ? 75 : 48,
      direct_callers: [],
      affected_tests: [],
      impacted_files: [opts.file]
    },
    recommendation: opts.recommendation,
    status: 'open'
  });
}

function asArray<T>(val: T | T[] | undefined): T[] {
  if (!val) return [];
  return Array.isArray(val) ? val : [val];
}

/**
 * Audit iOS/macOS XML & binary `*.plist` / `*.entitlements`, Android `AndroidManifest.xml`,
 * `.csproj`/`pom.xml` XXE hazards, and inline SVG XSS vectors.
 */
export async function runMobilePlistAndXmlAuditor(options: {
  repoPath: string;
  files: string[];
}): Promise<ReviewFinding[]> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    const base = path.posix.basename(posix).toLowerCase();
    const isPlist = base.endsWith('.plist') || base.endsWith('.entitlements');
    const isAndroidManifest = base === 'androidmanifest.xml';
    const isSvg = base.endsWith('.svg');
    const isXmlConfig = isAndroidManifest || base.endsWith('.csproj') || base === 'pom.xml' || base.endsWith('.xml');
    if (!isPlist && !isXmlConfig && !isSvg) continue;

    let buf: Buffer;
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 400_000) continue;
      buf = await fs.readFile(abs);
    } catch {
      continue;
    }

    if (isPlist) {
      const parsed = parsePlistAuto(buf);
      if (!parsed) continue;
      const ats = parsed.NSAppTransportSecurity as Record<string, unknown> | undefined;
      if (ats?.NSAllowsArbitraryLoads === true) {
        pushMobFinding(findings, seen, {
          ruleId: 'CP-MOB-ATS-001',
          severity: 'high',
          cwe: 'CWE-319',
          file: posix,
          line: 1,
          title: 'iOS App Transport Security disabled globally (NSAllowsArbitraryLoads = true)',
          body: 'Allowing arbitrary cleartext HTTP loads disables TLS enforcement across iOS/macOS network requests.',
          recommendation: 'Remove `NSAllowsArbitraryLoads: true` or scope exceptions strictly under `NSExceptionDomains`.'
        });
      }
      if (ats?.NSAllowsArbitraryLoadsInWebContent === true) {
        pushMobFinding(findings, seen, {
          ruleId: 'CP-MOB-ATS-002',
          severity: 'medium',
          cwe: 'CWE-319',
          file: posix,
          line: 1,
          title: 'NSAllowsArbitraryLoadsInWebContent permits insecure HTTP inside WebViews',
          body: 'WKWebView loads may degrade to cleartext HTTP without ATS protection.',
          recommendation: 'Serve WebView origins strictly over HTTPS with ATS enabled.'
        });
      }
      if (parsed['com.apple.security.get-task-allow'] === true || parsed['get-task-allow'] === true) {
        pushMobFinding(findings, seen, {
          ruleId: 'CP-MOB-ENT-001',
          severity: 'high',
          cwe: 'CWE-215',
          file: posix,
          line: 1,
          title: 'Debuggable `get-task-allow` entitlement enabled',
          body: 'Distribution builds with `get-task-allow: true` allow debugger attachment and runtime memory inspection.',
          recommendation: 'Set `get-task-allow` to `false` for release/TestFlight entitlements.'
        });
      }
      if (parsed['com.apple.security.cs.disable-library-validation'] === true || parsed['com.apple.security.cs.allow-dyld-environment-variables'] === true) {
        pushMobFinding(findings, seen, {
          ruleId: 'CP-MOB-ENT-002',
          severity: 'high',
          cwe: 'CWE-426',
          file: posix,
          line: 1,
          title: 'Hardened Runtime dyld injection / library validation disabled',
          body: 'Disabling library validation or allowing DYLD environment variables enables dylib hijacking on macOS.',
          recommendation: 'Keep Hardened Runtime library validation enabled and sign all bundled libraries with your Team ID.'
        });
      }
      continue;
    }

    const rawText = buf.toString('utf8');
    const xmlRes = parseXmlSafe<Record<string, unknown>>(rawText);

    if (xmlRes.hasEntityDecl) {
      pushMobFinding(findings, seen, {
        ruleId: 'CP-XML-XXE-001',
        severity: 'high',
        cwe: 'CWE-611',
        file: posix,
        line: 1,
        title: 'XML document contains DOCTYPE / ENTITY declaration (XXE surface)',
        body: 'External XML entity declarations inside static manifests/assets introduce XML External Entity (XXE) risk when parsed downstream.',
        recommendation: 'Remove `<!DOCTYPE` / `<!ENTITY` declarations and parse untrusted XML with entities disabled.'
      });
    }

    if (isSvg) {
      const svgNode = xmlRes.data?.svg as Record<string, unknown> | undefined;
      if (/<script\b|\bon(?:load|error|click|mouseover)\s*=/i.test(rawText) || (svgNode && 'script' in svgNode)) {
        pushMobFinding(findings, seen, {
          ruleId: 'CP-SVG-XSS-001',
          severity: 'high',
          cwe: 'CWE-79',
          file: posix,
          line: 1,
          title: 'Executable script or inline event handler inside static SVG asset',
          body: 'Serving SVG files containing `<script>` or `onload=`/`onerror=` attributes directly causes stored XSS.',
          recommendation: 'Strip active scripts/handlers from SVG assets and serve user SVGs with sandboxed CSP.'
        });
      }
      continue;
    }

    if (isAndroidManifest && xmlRes.valid && xmlRes.data?.manifest) {
      const manifest = xmlRes.data.manifest as Record<string, unknown>;
      const app = manifest.application as Record<string, unknown> | undefined;
      if (app) {
        if (String(app['@_android:debuggable'] || '').toLowerCase() === 'true') {
          pushMobFinding(findings, seen, {
            ruleId: 'CP-MOB-AND-001',
            severity: 'critical',
            cwe: 'CWE-489',
            file: posix,
            line: 1,
            title: 'AndroidManifest sets android:debuggable="true"',
            body: 'Shipping a debuggable Android app allows full ADB heap inspection and arbitrary code execution in app context.',
            recommendation: 'Remove `android:debuggable="true"` (rely on Gradle debug buildType).'
          });
        }
        if (String(app['@_android:usesCleartextTraffic'] || '').toLowerCase() === 'true') {
          pushMobFinding(findings, seen, {
            ruleId: 'CP-MOB-AND-002',
            severity: 'high',
            cwe: 'CWE-319',
            file: posix,
            line: 1,
            title: 'AndroidManifest enables android:usesCleartextTraffic="true"',
            body: 'App permits unencrypted HTTP network requests across Android API 28+.',
            recommendation: 'Set `android:usesCleartextTraffic="false"` and configure a strict Network Security Config.'
          });
        }
        if (String(app['@_android:allowBackup'] || '').toLowerCase() === 'true') {
          pushMobFinding(findings, seen, {
            ruleId: 'CP-MOB-AND-003',
            severity: 'medium',
            cwe: 'CWE-530',
            file: posix,
            line: 1,
            title: 'AndroidManifest enables android:allowBackup="true"',
            body: 'ADB backup extraction can recover local SQLite databases and SharedPreferences.',
            recommendation: 'Set `android:allowBackup="false"` or supply strict `dataExtractionRules`.'
          });
        }
        for (const compType of ['activity', 'service', 'receiver', 'provider'] as const) {
          for (const comp of asArray(app[compType] as Record<string, unknown> | Array<Record<string, unknown>> | undefined)) {
            const exported = String(comp['@_android:exported'] || '').toLowerCase() === 'true';
            const hasPerm = Boolean(comp['@_android:permission']);
            const hasIntentFilter = Boolean(comp['intent-filter']);
            const isLauncher = JSON.stringify(comp['intent-filter'] || '').includes('android.intent.category.LAUNCHER');
            if ((exported || (hasIntentFilter && !isLauncher)) && !hasPerm && !isLauncher) {
              const compName = String(comp['@_android:name'] || compType);
              pushMobFinding(findings, seen, {
                ruleId: 'CP-MOB-AND-004',
                severity: 'high',
                cwe: 'CWE-926',
                file: posix,
                line: 1,
                title: `Unprotected exported Android ${compType}: ${compName}`,
                body: `Component \`${compName}\` is exported without an explicit \`android:permission\` guard.`,
                recommendation: 'Set `android:exported="false"` or require a signature-level `android:permission`.'
              });
            }
          }
        }
      }
    }
  }

  return findings;
}
