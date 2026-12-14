import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { EventEmitter } from 'node:events';
import type { UpdateStatusPayload } from '@codepulse-oss/web';

export interface UpdaterLike extends EventEmitter {
  autoDownload: boolean;
  autoInstallOnAppQuit: boolean;
  disableDifferentialDownload?: boolean;
  checkForUpdates(): Promise<unknown>;
  downloadUpdate(cancellationToken?: unknown): Promise<unknown>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
}

export interface PersistedUpdaterState {
  downloadedVersion?: string;
  downloadedFilePath?: string;
  usedSha256Fallback?: boolean;
  lastInstallAttemptVersion?: string;
  lastInstallAttemptAt?: number;
  consecutiveFailures?: number;
  failedDownloadVersion?: string;
  failedDownloadAt?: number;
  lastError?: string;
}

export interface DesktopUpdaterOptions {
  stateFilePath?: string;
  pendingCacheDir?: string;
  createCancelToken?: () => { cancelled?: boolean; cancel(): void };
  onBeforeInstall?: () => void | Promise<void>;
  onOpenPath?: (filePath: string) => Promise<string> | Promise<void> | void;
  onQuitApp?: () => void | Promise<void>;
  env?: NodeJS.ProcessEnv;
}

type UpdateListener = (status: UpdateStatusPayload) => void;

export interface FetchResponseLike {
  ok: boolean;
  status?: number;
  headers?: { get(name: string): string | null };
  json(): Promise<unknown>;
  text?(): Promise<string>;
  arrayBuffer?(): Promise<ArrayBuffer>;
  body?: ReadableStream<Uint8Array> | null;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<FetchResponseLike>;

function stripHtmlTagsLinear(input: string): string {
  let out = '';
  let i = 0;
  const lower = input.toLowerCase();
  while (i < input.length) {
    const ch = input[i]!;
    if (ch === '<') {
      if (lower.startsWith('<script', i)) {
        const end = lower.indexOf('</script>', i + 7);
        i = end >= 0 ? end + 9 : input.length;
        out += ' ';
        continue;
      }
      if (lower.startsWith('<style', i)) {
        const end = lower.indexOf('</style>', i + 6);
        i = end >= 0 ? end + 8 : input.length;
        out += ' ';
        continue;
      }
      const gt = input.indexOf('>', i + 1);
      if (gt >= 0) {
        i = gt + 1;
        out += ' ';
        continue;
      }
    }
    if (ch === '&') {
      const semi = input.indexOf(';', i + 1);
      if (semi > i + 1 && semi - i <= 8) {
        const ent = lower.slice(i, semi + 1);
        const mapped =
          ent === '&amp;'
            ? '&'
            : ent === '&lt;'
              ? '<'
              : ent === '&gt;'
                ? '>'
                : ent === '&quot;'
                  ? '"'
                  : ent === '&#39;' || ent === '&apos;'
                    ? "'"
                    : ent === '&nbsp;'
                      ? ' '
                      : null;
        if (mapped !== null) {
          out += mapped;
          i = semi + 1;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  return out;
}

export function stripHtmlTagsForNotes(raw?: string | Array<{ note?: string }>): string | undefined {
  if (!raw) return undefined;
  const joined = typeof raw === 'string' ? raw : Array.isArray(raw) ? raw.map((r) => r.note ?? '').join('\n') : '';
  const cleaned = stripHtmlTagsLinear(joined)
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^#{1,6}\s*/gm, '')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return cleaned || undefined;
}

function isUnsignedPublisherError(msg: string): boolean {
  return /not digitally signed|not signed by the application owner|publisherName|authenticode/i.test(msg);
}

const GITHUB_RELEASES_API = 'https://api.github.com/repos/codepulse-oss/CodePulse/releases/latest';
const GITHUB_RELEASES_URL = 'https://github.com/codepulse-oss/CodePulse/releases';
const LOOP_WINDOW_MS = 10 * 60 * 1000;

function compareSemver(a: string, b: string): number {
  const pa = a.replace(/^v/i, '').split(/[-+]/)[0]!.split('.').map((n) => Number(n) || 0);
  const pb = b.replace(/^v/i, '').split(/[-+]/)[0]!.split('.').map((n) => Number(n) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export class DesktopUpdaterManager {
  private status: UpdateStatusPayload;
  private listeners = new Set<UpdateListener>();
  private activeDownloadPromise: Promise<UpdateStatusPayload> | null = null;
  private activeCancelToken: { cancelled?: boolean; cancel(): void } | null = null;
  private persisted: PersistedUpdaterState = {};
  private readonly isPortable: boolean;
  private readonly stateFilePath?: string;
  private readonly pendingCacheDir?: string;
  private readonly createCancelToken?: () => { cancelled?: boolean; cancel(): void };
  private readonly onBeforeInstall?: () => void | Promise<void>;
  private readonly onOpenPath?: (filePath: string) => Promise<string> | Promise<void> | void;
  private readonly onQuitApp?: () => void | Promise<void>;

  constructor(
    private readonly currentVersion: string,
    private readonly updater: UpdaterLike | null,
    private readonly isPackaged: boolean,
    private readonly platform: NodeJS.Platform = process.platform,
    private readonly fetchFn: FetchLike = (u, i) => fetch(u, i),
    private readonly options: DesktopUpdaterOptions = {}
  ) {
    const env = options.env ?? process.env;
    this.isPortable = this.platform === 'win32' && Boolean(env.PORTABLE_EXECUTABLE_DIR);
    this.stateFilePath = options.stateFilePath;
    this.pendingCacheDir =
      options.pendingCacheDir ??
      (this.platform === 'win32' && env.LOCALAPPDATA ? path.join(env.LOCALAPPDATA, 'codepulse-updater', 'pending') : undefined);
    this.createCancelToken = options.createCancelToken;
    this.onBeforeInstall = options.onBeforeInstall;
    this.onOpenPath = options.onOpenPath;
    this.onQuitApp = options.onQuitApp;

    this.loadPersistedState();

    this.status = {
      currentVersion,
      status: 'idle',
      isDesktop: true,
      ...(this.isPortable ? { isPortable: true, manualDownloadOnly: true } : {}),
      ...(this.persisted.downloadedFilePath && fs.existsSync(this.persisted.downloadedFilePath)
        ? { downloadedFilePath: this.persisted.downloadedFilePath }
        : {})
    };

    // If a previous install attempt matches a newer version and we rebooted into an older one quickly,
    // prevent infinite re-download/reinstall loops and surface the cached installer button.
    if (
      this.persisted.lastInstallAttemptVersion &&
      compareSemver(this.currentVersion, this.persisted.lastInstallAttemptVersion) >= 0
    ) {
      // Previous update succeeded! Clear loop counter cleanly.
      this.persisted = {
        ...this.persisted,
        lastInstallAttemptVersion: undefined,
        lastInstallAttemptAt: undefined,
        consecutiveFailures: 0,
        lastError: undefined
      };
      this.savePersistedState();
    } else if (
      this.persisted.lastInstallAttemptVersion &&
      this.persisted.lastInstallAttemptAt &&
      Date.now() - this.persisted.lastInstallAttemptAt < LOOP_WINDOW_MS &&
      (this.persisted.consecutiveFailures ?? 0) >= 2
    ) {
      this.status.loopDetected = true;
    }

    if (this.updater) {
      // Never allow electron-updater to silently bypass our idempotent state machine & loop guard
      this.updater.autoDownload = false;
      this.updater.autoInstallOnAppQuit = false;
      // Disable .blockmap differential downloads (GitHub CDN range redirects abort & leave partial temp-*.exe files)
      this.updater.disableDifferentialDownload = true;
      this.bindEvents(this.updater);
    }
    this.cleanupStalePendingFiles();
  }

  private cleanupStalePendingFiles(keepTargetVersion?: string): void {
    if (!this.pendingCacheDir) return;
    try {
      if (!fs.existsSync(this.pendingCacheDir)) return;
      for (const name of fs.readdirSync(this.pendingCacheDir)) {
        if (/^temp-/i.test(name) || name === 'current.blockmap') {
          if (keepTargetVersion && name.includes(keepTargetVersion)) continue;
          try {
            fs.rmSync(path.join(this.pendingCacheDir, name), { force: true });
          } catch {
            // Ignore locked temp file cleanup errors
          }
        }
      }
    } catch {
      // Ignore pending cache directory scan failures
    }
  }

  private selectPlatformAssetUrl(
    assets: Array<{ name?: string; browser_download_url?: string }> | undefined,
    fallbackUrl: string
  ): string {
    if (!Array.isArray(assets) || assets.length === 0) return fallbackUrl;
    let matcher: RegExp;
    if (this.platform === 'win32') {
      matcher = this.isPortable ? /CodePulse-Portable-.*-x64\.exe$/i : /CodePulse-Setup-.*-x64\.exe$/i;
    } else if (this.platform === 'darwin') {
      matcher = process.arch === 'arm64' ? /CodePulse-.*-arm64\.dmg$/i : /CodePulse-.*-x64\.dmg$/i;
    } else {
      matcher = /\.AppImage$/i;
    }
    const found = assets.find((a) => typeof a.name === 'string' && matcher.test(a.name) && a.browser_download_url);
    return found?.browser_download_url || fallbackUrl;
  }

  private async queryGitHubReleaseFallback(uploadingMissingLatestYml = false): Promise<UpdateStatusPayload> {
    try {
      const res = await this.fetchFn(GITHUB_RELEASES_API, {
        headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'CodePulse-Desktop' },
        signal: AbortSignal.timeout(8_000)
      });
      if (!res.ok) {
        return this.update({ status: 'up-to-date', errorMessage: undefined, manualDownloadOnly: this.isPortable || undefined });
      }
      const json = (await res.json()) as {
        tag_name?: string;
        body?: string;
        html_url?: string;
        assets?: Array<{ name?: string; browser_download_url?: string }>;
      };
      const latest = String(json.tag_name ?? '').replace(/^v/i, '').trim();
      if (latest && compareSemver(latest, this.currentVersion) > 0) {
        const hasLatestYml = Array.isArray(json.assets) && json.assets.some((a) => /^latest(-linux|-mac)?\.yml$/i.test(String(a.name || '')));
        const releaseUrl = this.selectPlatformAssetUrl(json.assets, json.html_url || `${GITHUB_RELEASES_URL}/tag/v${latest}`);
        const strippedBody = stripHtmlTagsForNotes(json.body);
        if (this.isPortable || this.platform === 'darwin' || (uploadingMissingLatestYml && !hasLatestYml)) {
          const reasonNote = this.isPortable
            ? 'Portable Windows build cannot self-overwrite in place. Download the latest release or use the NSIS installer.'
            : uploadingMissingLatestYml && !hasLatestYml
              ? `Release v${latest} assets are finishing upload — retry in-app update shortly or download manually.`
              : 'Click "Download Release" to get the latest build from GitHub Releases.';
          return this.update({
            status: 'available',
            latestVersion: latest,
            releaseNotes: `${reasonNote}${strippedBody ? `\n\n${strippedBody.slice(0, 600)}` : ''}`,
            manualDownloadOnly: true,
            isPortable: this.isPortable ? true : undefined,
            releaseUrl,
            errorMessage: undefined
          });
        }
        return this.update({
          status: 'available',
          latestVersion: latest,
          releaseNotes: strippedBody ? strippedBody.slice(0, 600) : undefined,
          releaseUrl,
          errorMessage: undefined
        });
      }
      return this.update({
        status: 'up-to-date',
        latestVersion: latest || this.currentVersion,
        manualDownloadOnly: this.isPortable || undefined,
        ...(this.isPortable ? { isPortable: true } : {})
      });
    } catch {
      return this.update({
        status: 'up-to-date',
        errorMessage: undefined,
        manualDownloadOnly: this.isPortable || undefined
      });
    }
  }

  private loadPersistedState(): void {
    if (!this.stateFilePath) return;
    try {
      if (fs.existsSync(this.stateFilePath)) {
        const raw = JSON.parse(fs.readFileSync(this.stateFilePath, 'utf8')) as PersistedUpdaterState;
        if (raw && typeof raw === 'object') {
          this.persisted = raw;
        }
      }
    } catch {
      this.persisted = {};
    }
  }

  private savePersistedState(): void {
    if (!this.stateFilePath) return;
    try {
      fs.mkdirSync(path.dirname(this.stateFilePath), { recursive: true });
      fs.writeFileSync(this.stateFilePath, JSON.stringify(this.persisted, null, 2), 'utf8');
    } catch {
      // Ignore state persistence disk errors
    }
  }

  private bindEvents(updater: UpdaterLike): void {
    updater.on('checking-for-update', () => {
      if (this.activeDownloadPromise || this.status.status === 'downloading') return;
      this.update({ status: 'checking', errorMessage: undefined });
    });

    updater.on('update-available', (info: { version?: string; releaseNotes?: string | Array<{ note?: string }> }) => {
      const latestVersion = info?.version;
      if (this.activeDownloadPromise || (this.status.status === 'downloading' && this.status.latestVersion === latestVersion)) {
        return;
      }
      const notes = stripHtmlTagsForNotes(info?.releaseNotes);
      const loopDetected = Boolean(
        latestVersion &&
          this.persisted.lastInstallAttemptVersion === latestVersion &&
          this.persisted.lastInstallAttemptAt &&
          Date.now() - this.persisted.lastInstallAttemptAt < LOOP_WINDOW_MS &&
          (this.persisted.consecutiveFailures ?? 0) >= 2
      );
      const cachedReady = Boolean(
        latestVersion &&
          this.persisted.downloadedVersion === latestVersion &&
          this.persisted.downloadedFilePath &&
          fs.existsSync(this.persisted.downloadedFilePath)
      );
      this.update({
        status: cachedReady ? 'downloaded' : 'available',
        latestVersion,
        releaseNotes: notes,
        releaseUrl: latestVersion ? `${GITHUB_RELEASES_URL}/tag/v${latestVersion.replace(/^v/i, '')}` : GITHUB_RELEASES_URL,
        manualDownloadOnly: this.isPortable ? true : undefined,
        isPortable: this.isPortable ? true : undefined,
        loopDetected,
        ...(cachedReady
          ? { downloadPercent: 100, downloadedFilePath: this.persisted.downloadedFilePath }
          : {}),
        errorMessage: loopDetected
          ? `Repeated installer restarts detected for v${latestVersion}. Launch the cached installer manually or close background locks.`
          : undefined
      });
    });

    updater.on('update-not-available', () => {
      this.update({ status: 'up-to-date', downloadPercent: undefined, errorMessage: undefined, loopDetected: false });
    });

    updater.on('download-progress', (progress: { percent?: number; bytesPerSecond?: number; transferred?: number; total?: number }) => {
      this.update({
        status: 'downloading',
        downloadPercent: Math.round(progress?.percent ?? 0),
        downloadSpeedBps: typeof progress?.bytesPerSecond === 'number' ? Math.max(0, Math.round(progress.bytesPerSecond)) : undefined,
        transferredBytes: typeof progress?.transferred === 'number' ? Math.max(0, Math.round(progress.transferred)) : undefined,
        totalBytes: typeof progress?.total === 'number' ? Math.max(0, Math.round(progress.total)) : undefined
      });
    });

    updater.on('update-downloaded', (info: { version?: string; downloadedFile?: string }) => {
      const latestVersion = info?.version ?? this.status.latestVersion;
      const downloadedFilePath = info?.downloadedFile ?? this.status.downloadedFilePath ?? this.persisted.downloadedFilePath;
      if (downloadedFilePath || latestVersion) {
        this.persisted = {
          ...this.persisted,
          ...(latestVersion ? { downloadedVersion: latestVersion } : {}),
          ...(downloadedFilePath ? { downloadedFilePath } : {})
        };
        this.savePersistedState();
      }
      this.update({
        status: 'downloaded',
        latestVersion,
        downloadedFilePath,
        downloadPercent: 100,
        errorMessage: undefined
      });
    });

    updater.on('error', (err: Error) => {
      const msg = err?.message ?? 'Update error';
      const failedVer = this.status.latestVersion;
      const wasDownloading = this.status.status === 'downloading' || Boolean(this.activeDownloadPromise);
      if (wasDownloading && isUnsignedPublisherError(msg)) {
        // Handled cleanly inside downloadUpdate() SHA-256 verified installer fallback — do not flash transient error state
        return;
      }
      this.persisted = {
        ...this.persisted,
        lastError: msg,
        ...(wasDownloading && failedVer ? { failedDownloadVersion: failedVer, failedDownloadAt: Date.now() } : {})
      };
      this.savePersistedState();
      if (/404|Cannot find latest|ENOTFOUND|ECONNREFUSED|ERR_NAME_NOT_RESOLVED|net::/i.test(msg)) {
        if (!wasDownloading && this.status.status !== 'downloaded') {
          this.update({
            status: 'up-to-date',
            errorMessage: undefined
          });
        } else if (wasDownloading) {
          this.update({ status: 'error', errorMessage: msg });
        }
        return;
      }
      this.update({
        status: 'error',
        errorMessage: msg
      });
    });
  }

  private update(patch: Partial<UpdateStatusPayload>): UpdateStatusPayload {
    this.status = {
      ...this.status,
      ...patch,
      currentVersion: this.currentVersion,
      isDesktop: true
    };
    for (const listener of this.listeners) {
      listener(this.status);
    }
    return this.status;
  }

  getStatus(): UpdateStatusPayload {
    return { ...this.status };
  }

  getDownloadedInstallerPath(): string | undefined {
    const candidate = this.status.downloadedFilePath || this.persisted.downloadedFilePath;
    if (candidate && fs.existsSync(candidate)) return candidate;
    return undefined;
  }

  subscribe(listener: UpdateListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  async checkForUpdates(): Promise<UpdateStatusPayload> {
    if (!this.isPackaged) {
      return this.update({
        status: 'up-to-date',
        errorMessage: 'Running unpacked dev build — auto-update checks GitHub Releases in packaged builds.'
      });
    }

    // Idempotent State Clobber Guard: never interrupt or reset an active/completed download!
    if (
      this.activeDownloadPromise ||
      this.status.status === 'downloading' ||
      (this.status.status === 'downloaded' &&
        (!this.status.latestVersion || this.persisted.downloadedVersion === this.status.latestVersion))
    ) {
      return this.getStatus();
    }

    // Unsigned macOS or Windows Portable (.exe) -> non-looping GitHub Release check
    if (this.platform === 'darwin' || this.isPortable || !this.updater) {
      this.update({
        status: 'checking',
        errorMessage: undefined,
        manualDownloadOnly: true,
        ...(this.isPortable ? { isPortable: true } : {})
      });
      return this.queryGitHubReleaseFallback(false);
    }

    this.update({ status: 'checking', errorMessage: undefined });
    try {
      await this.updater.checkForUpdates();
    } catch (err) {
      const msg = (err as Error).message;
      if (/404|Cannot find latest/i.test(msg)) {
        return this.queryGitHubReleaseFallback(true);
      }
      if (/ENOTFOUND|ECONNREFUSED|net::/i.test(msg)) {
        return this.update({ status: 'up-to-date', errorMessage: undefined });
      }
      return this.update({ status: 'error', errorMessage: msg });
    }
    return this.getStatus();
  }

  async cancelDownload(): Promise<UpdateStatusPayload> {
    if (this.activeCancelToken) {
      try {
        this.activeCancelToken.cancelled = true;
        this.activeCancelToken.cancel();
      } catch {
        // Ignore cancellation signal error
      }
      this.activeCancelToken = null;
    }
    this.activeDownloadPromise = null;
    this.cleanupStalePendingFiles();
    return this.update({
      status: this.status.latestVersion ? 'available' : 'idle',
      downloadPercent: undefined,
      errorMessage: 'Update download cancelled by user.'
    });
  }

  private async downloadVerifiedInstallerFallback(
    targetVer: string,
    cancelToken: { cancelled?: boolean }
  ): Promise<UpdateStatusPayload> {
    const verClean = targetVer.replace(/^v/i, '').trim();
    const tag = `v${verClean}`;
    const installerName = `CodePulse-Setup-${verClean}-x64.exe`;
    const sumsUrl = `https://github.com/codepulse-oss/CodePulse/releases/download/${tag}/SHA256SUMS.txt`;
    const installerUrl =
      this.status.releaseUrl && /\.exe$/i.test(this.status.releaseUrl)
        ? this.status.releaseUrl
        : `https://github.com/codepulse-oss/CodePulse/releases/download/${tag}/${installerName}`;

    // 1. Fetch cryptographic SHA256SUMS.txt before trusting unsigned installer bytes
    const sumsRes = await this.fetchFn(sumsUrl, {
      headers: { 'User-Agent': 'CodePulse-Desktop' },
      signal: AbortSignal.timeout(15_000)
    });
    if (!sumsRes.ok) {
      throw new Error(`Unable to fetch SHA256SUMS.txt for v${verClean} (HTTP ${sumsRes.status ?? 'error'}).`);
    }
    const sumsText = typeof sumsRes.text === 'function' ? await sumsRes.text() : String((await sumsRes.json()) ?? '');
    const escapedName = installerName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const sumMatch = new RegExp(`^([a-f0-9]{64})\\s+\\*?${escapedName}$`, 'im').exec(sumsText);
    if (!sumMatch?.[1]) {
      throw new Error(`Expected SHA-256 entry for ${installerName} missing in SHA256SUMS.txt.`);
    }
    const expectedSha256 = sumMatch[1].toLowerCase();

    // 2. Stream-download official NSIS installer to pending cache dir cleanly
    const destDir = this.pendingCacheDir || path.join(os.tmpdir(), 'codepulse-updater', 'pending');
    fs.mkdirSync(destDir, { recursive: true });
    this.cleanupStalePendingFiles();
    const destPath = path.join(destDir, installerName);
    const tmpPath = path.join(destDir, `temp-${installerName}.${Date.now()}.part`);

    const binRes = await this.fetchFn(installerUrl, {
      headers: { 'User-Agent': 'CodePulse-Desktop' },
      signal: AbortSignal.timeout(10 * 60 * 1000)
    });
    if (!binRes.ok) {
      throw new Error(`Failed downloading ${installerName} (HTTP ${binRes.status ?? 'error'}).`);
    }

    const headerLen = Number(binRes.headers?.get?.('content-length') || 0);
    const hasher = crypto.createHash('sha256');
    let transferred = 0;
    const startMs = Date.now();
    let lastEmitMs = 0;
    const outStream = fs.createWriteStream(tmpPath);

    try {
      if (binRes.body && typeof binRes.body.getReader === 'function') {
        const reader = binRes.body.getReader();
        while (true) {
          if (cancelToken.cancelled) {
            await reader.cancel().catch(() => undefined);
            throw new Error('Update download cancelled by user.');
          }
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            const buf = Buffer.from(value);
            hasher.update(buf);
            outStream.write(buf);
            transferred += buf.byteLength;
            const now = Date.now();
            if (now - lastEmitMs >= 150) {
              lastEmitMs = now;
              const elapsedSec = Math.max(0.05, (now - startMs) / 1000);
              const pct = headerLen > 0 ? Math.min(99, Math.round((transferred / headerLen) * 100)) : 50;
              this.update({
                status: 'downloading',
                latestVersion: verClean,
                downloadPercent: pct,
                transferredBytes: transferred,
                ...(headerLen > 0 ? { totalBytes: headerLen } : {}),
                downloadSpeedBps: Math.round(transferred / elapsedSec)
              });
            }
          }
        }
      } else if (typeof binRes.arrayBuffer === 'function') {
        const ab = await binRes.arrayBuffer();
        const buf = Buffer.from(ab);
        hasher.update(buf);
        outStream.write(buf);
        transferred = buf.byteLength;
      } else {
        throw new Error('HTTP response stream unavailable for verified installer fallback.');
      }

      await new Promise<void>((resolve, reject) => {
        outStream.end(() => resolve());
        outStream.on('error', reject);
      });

      const actualSha256 = hasher.digest('hex').toLowerCase();
      if (actualSha256 !== expectedSha256) {
        fs.rmSync(tmpPath, { force: true });
        throw new Error(`SHA-256 integrity mismatch for ${installerName} (expected ${expectedSha256}, got ${actualSha256}).`);
      }

      fs.rmSync(destPath, { force: true });
      fs.renameSync(tmpPath, destPath);
    } catch (err) {
      try {
        outStream.destroy();
      } catch {
        // ignore close errors
      }
      fs.rmSync(tmpPath, { force: true });
      throw err;
    }

    this.persisted = {
      ...this.persisted,
      downloadedVersion: verClean,
      downloadedFilePath: destPath,
      usedSha256Fallback: true,
      failedDownloadVersion: undefined,
      failedDownloadAt: undefined,
      lastError: undefined
    };
    this.savePersistedState();

    return this.update({
      status: 'downloaded',
      latestVersion: verClean,
      downloadedFilePath: destPath,
      downloadPercent: 100,
      transferredBytes: transferred,
      totalBytes: headerLen > 0 ? headerLen : transferred,
      errorMessage: undefined
    });
  }

  async downloadUpdate(opts: { explicitUserRetry?: boolean } = {}): Promise<UpdateStatusPayload> {
    if (!this.updater || !this.isPackaged || this.isPortable || this.status.manualDownloadOnly) {
      return this.update({
        status: this.status.manualDownloadOnly ? 'available' : 'up-to-date',
        releaseUrl: this.status.releaseUrl || GITHUB_RELEASES_URL
      });
    }

    if (this.status.loopDetected) {
      return this.getStatus();
    }

    // Failed-download cooldown guard: halt automatic restart loops after an interrupted/corrupt CDN transfer
    const targetVer = this.status.latestVersion;
    if (
      !opts.explicitUserRetry &&
      targetVer &&
      this.persisted.failedDownloadVersion === targetVer &&
      this.persisted.failedDownloadAt &&
      Date.now() - this.persisted.failedDownloadAt < LOOP_WINDOW_MS
    ) {
      return this.update({
        status: 'error',
        errorMessage:
          this.persisted.lastError ||
          `Previous download of v${targetVer} was interrupted. Click Retry or download directly from GitHub Releases.`
      });
    }

    // Idempotent guard: already downloaded for the target version
    if (
      this.status.status === 'downloaded' &&
      (!targetVer || this.persisted.downloadedVersion === targetVer || !this.persisted.downloadedVersion)
    ) {
      return this.getStatus();
    }

    // Idempotent guard: return active in-flight download rather than spawning parallel downloads
    if (this.activeDownloadPromise) {
      return this.activeDownloadPromise;
    }

    if (opts.explicitUserRetry && targetVer && this.persisted.failedDownloadVersion === targetVer) {
      this.persisted = { ...this.persisted, failedDownloadVersion: undefined, failedDownloadAt: undefined, lastError: undefined };
      this.savePersistedState();
    }

    this.cleanupStalePendingFiles();
    const cancelToken = this.createCancelToken
      ? this.createCancelToken()
      : {
          cancelled: false,
          cancel() {
            this.cancelled = true;
          }
        };
    this.activeCancelToken = cancelToken;

    this.update({ status: 'downloading', downloadPercent: 0, errorMessage: undefined });
    this.activeDownloadPromise = (async () => {
      try {
        await this.updater!.downloadUpdate(cancelToken);
      } catch (err) {
        if (cancelToken.cancelled) {
          return this.update({
            status: targetVer ? 'available' : 'idle',
            downloadPercent: undefined,
            errorMessage: 'Update download cancelled by user.'
          });
        }
        const errMsg = (err as Error).message;
        if (isUnsignedPublisherError(errMsg) && targetVer && this.platform === 'win32') {
          try {
            return await this.downloadVerifiedInstallerFallback(targetVer, cancelToken);
          } catch (fbErr) {
            const fbMsg = (fbErr as Error).message;
            this.cleanupStalePendingFiles();
            this.persisted = {
              ...this.persisted,
              failedDownloadVersion: targetVer,
              failedDownloadAt: Date.now(),
              lastError: fbMsg
            };
            this.savePersistedState();
            return this.update({ status: 'error', errorMessage: fbMsg });
          }
        }
        if (targetVer) {
          this.persisted = {
            ...this.persisted,
            failedDownloadVersion: targetVer,
            failedDownloadAt: Date.now(),
            lastError: errMsg
          };
          this.savePersistedState();
        }
        this.update({ status: 'error', errorMessage: errMsg });
      } finally {
        this.activeCancelToken = null;
        this.activeDownloadPromise = null;
      }
      return this.getStatus();
    })();
    return this.activeDownloadPromise;
  }

  async installAndRestart(): Promise<void> {
    if (!this.updater || !this.isPackaged || this.isPortable || this.status.manualDownloadOnly) {
      return;
    }
    const targetVersion = this.status.latestVersion || this.persisted.downloadedVersion;
    const isRepeat =
      Boolean(targetVersion && this.persisted.lastInstallAttemptVersion === targetVersion) &&
      Boolean(this.persisted.lastInstallAttemptAt && Date.now() - this.persisted.lastInstallAttemptAt < LOOP_WINDOW_MS);
    const nextFailures = isRepeat ? (this.persisted.consecutiveFailures ?? 0) + 1 : 1;
    this.persisted = {
      ...this.persisted,
      lastInstallAttemptVersion: targetVersion,
      lastInstallAttemptAt: Date.now(),
      consecutiveFailures: nextFailures
    };
    this.savePersistedState();

    // Release Tray, UtilityProcess worker & BrowserWindow file locks cleanly before NSIS runs
    try {
      await this.onBeforeInstall?.();
    } catch {
      // Never block installer invocation on cleanup warning
    }

    const fallbackExe = this.persisted.usedSha256Fallback ? this.getDownloadedInstallerPath() : undefined;
    if (fallbackExe && this.onOpenPath) {
      await this.onOpenPath(fallbackExe);
    } else {
      this.updater.quitAndInstall(false, true);
    }
    try {
      await this.onQuitApp?.();
    } catch {
      // Ignore post-install quit hook error
    }
  }

  async openCachedInstaller(): Promise<boolean> {
    const installerPath = this.getDownloadedInstallerPath();
    if (!installerPath || !this.onOpenPath) return false;
    try {
      await this.onBeforeInstall?.();
    } catch {
      // Ignore pre-launch cleanup warning
    }
    await this.onOpenPath(installerPath);
    try {
      await this.onQuitApp?.();
    } catch {
      // Ignore quit hook error
    }
    return true;
  }
}
