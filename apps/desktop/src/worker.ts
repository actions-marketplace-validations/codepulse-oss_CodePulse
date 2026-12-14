import path from 'node:path';
import { getFlightRecorder, persistEnvVariables } from '@codepulse-oss/core';
import {
  createCodePulseServer,
  type CodePulseAppInstance,
  type DesktopPreferences,
  type UpdateStatusPayload
} from '@codepulse-oss/web';

interface BootMessage {
  type: 'boot';
  envPath: string;
  dbPath: string;
  publicDir: string;
  wasmDir?: string;
  exportRoot: string;
  preferredPort: number;
  appVersion: string;
  smokeTest: boolean;
  initialUpdateStatus: UpdateStatusPayload;
}

type WorkerInbound =
  | BootMessage
  | { type: 'rpc_response'; reqId: string; result?: unknown; error?: string }
  | { type: 'update_status'; status: UpdateStatusPayload }
  | { type: 'enqueue_scan'; repoPath: string; target: 'local_uncommitted'; mode: 'debate' }
  | { type: 'report_crash'; component: string; errorCode?: string; message?: string }
  | { type: 'record_flight'; level?: 'debug' | 'info' | 'warn' | 'error'; source?: 'ui' | 'api' | 'scan' | 'ai' | 'ipc' | 'system'; event: string; message: string }
  | { type: 'shutdown' };

const port = process.parentPort;
if (!port) {
  throw new Error('CodePulse worker must run inside Electron utilityProcess');
}

let serverInstance: CodePulseAppInstance | null = null;
let cachedUpdateStatus: UpdateStatusPayload = {
  currentVersion: '3.4.1',
  status: 'idle',
  isDesktop: true
};

const pendingRpc = new Map<string, { resolve: (v: unknown) => void; reject: (err: Error) => void }>();
let rpcSeq = 0;

function callMain<T = unknown>(action: string, payload?: unknown): Promise<T> {
  const reqId = `rpc-${++rpcSeq}`;
  return new Promise<T>((resolve, reject) => {
    pendingRpc.set(reqId, {
      resolve: (v) => resolve(v as T),
      reject
    });
    port.postMessage({ type: 'rpc_request', reqId, action, payload });
  });
}

async function handleBoot(msg: BootMessage): Promise<void> {
  cachedUpdateStatus = msg.initialUpdateStatus;
  if (msg.smokeTest) {
    process.env.CODEPULSE_DISABLE_TELEMETRY = '1';
    process.env.CODEPULSE_DESKTOP_SMOKE = '1';
  }
  if (!process.env.CODEPULSE_SCAN_WORKER_PATH) {
    try {
      const workerDir = typeof __dirname === 'string' ? __dirname : process.cwd();
      process.env.CODEPULSE_SCAN_WORKER_PATH = path.join(workerDir, 'scan-worker.cjs');
    } catch {
      // Optional standalone fallback
    }
  }
  if (msg.wasmDir) {
    process.env.CODEPULSE_WASM_DIR = msg.wasmDir;
  }
  if (!process.env.CODEPULSE_EXPORT_ROOT) {
    process.env.CODEPULSE_EXPORT_ROOT = msg.exportRoot;
  }

  const serverOpts = {
    host: '127.0.0.1',
    dbPath: msg.dbPath,
    envPath: msg.envPath,
    publicDir: msg.publicDir,
    appVersion: msg.appVersion,
    secretVault: {
      saveSecrets: async (updates: Record<string, string>) => {
        const encryptedOk = await callMain<boolean>('save-secrets', updates).catch(() => false);
        if (!encryptedOk) {
          await persistEnvVariables(msg.envPath, updates);
        }
      }
    },
    desktopBridge: {
      getUpdateStatus: () => cachedUpdateStatus,
      checkForUpdates: () => callMain<UpdateStatusPayload>('update-check'),
      downloadUpdate: () => callMain<UpdateStatusPayload>('update-download'),
      cancelUpdateDownload: () => callMain<UpdateStatusPayload>('update-cancel'),
      installUpdateAndRestart: async () => {
        await callMain('update-install');
      },
      pickLocalFolder: () => callMain<string | null>('pick-folder'),
      getDesktopPrefs: () => callMain<DesktopPreferences>('get-desktop-prefs'),
      setDesktopPrefs: (patch: Partial<DesktopPreferences>) =>
        callMain<DesktopPreferences>('set-desktop-prefs', patch),
      exportPdf: (html: string, suggestedFilename: string) =>
        callMain<{ saved: boolean; path?: string }>('export-pdf', { html, suggestedFilename }),
      openLogsFolder: () => callMain<boolean>('open-logs-folder')
    }
  };

  const isBusyErr = (err: unknown) => /SQLITE_BUSY|database is locked/i.test(err instanceof Error ? err.message : String(err ?? ''));
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      serverInstance = await createCodePulseServer({ ...serverOpts, port: msg.preferredPort });
      break;
    } catch (err) {
      if (isBusyErr(err) && attempt < 4) {
        await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        continue;
      }
      try {
        serverInstance = await createCodePulseServer({ ...serverOpts, port: 0 });
        break;
      } catch (err2) {
        if (isBusyErr(err2) && attempt < 4) {
          await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
          continue;
        }
        throw err2;
      }
    }
  }
  if (!serverInstance) {
    throw new Error('Failed to start CodePulse Engine server');
  }

  const notifiedDoneJobs = new Set<string>();
  for (const prev of serverInstance.db.listJobSummaries(50)) {
    if (prev.status === 'completed' || prev.status === 'failed') {
      notifiedDoneJobs.add(prev.id);
    }
  }
  serverInstance.queue.subscribe(() => {
    if (!serverInstance) return;
    const recentJobs = serverInstance.db.listJobSummaries(12);
    for (const j of recentJobs) {
      if ((j.status === 'completed' || j.status === 'failed') && !notifiedDoneJobs.has(j.id)) {
        notifiedDoneJobs.add(j.id);
        port.postMessage({
          type: 'job_notification',
          jobId: j.id,
          repoName: j.repoName || 'Workspace',
          mode: j.mode,
          status: j.status,
          verdict: j.verdict || ''
        });
      }
    }
    port.postMessage({
      type: 'queue_stats',
      active: serverInstance.queue.getActiveCount(),
      pending: serverInstance.queue.getPendingCount(),
      concurrency: serverInstance.queue.concurrency,
      recentScans: recentJobs.slice(0, 6).map((j) => ({
        id: j.id,
        label: `${j.repoName || 'Workspace'} · ${j.mode} (${j.status})`
      }))
    });
  });

  if (msg.smokeTest) {
    const res = await fetch(`${serverInstance.url}/api/health`);
    const health = (await res.json()) as { ok: boolean; version: string };
    if (!health.ok) {
      throw new Error('Desktop smoke test failed health check');
    }
    const url = serverInstance.url;
    await serverInstance.close();
    serverInstance = null;
    port.postMessage({ type: 'smoke_ok', url, version: health.version });
    setTimeout(() => process.exit(0), 25);
    return;
  }

  port.postMessage({ type: 'ready', url: serverInstance.url });
}

port.on('message', (event) => {
  const msg = event.data as WorkerInbound;
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'boot') {
    void handleBoot(msg).catch((err) => {
      port.postMessage({ type: 'boot_error', message: (err as Error).message });
    });
  } else if (msg.type === 'rpc_response') {
    const pending = pendingRpc.get(msg.reqId);
    if (!pending) return;
    pendingRpc.delete(msg.reqId);
    if (msg.error) pending.reject(new Error(msg.error));
    else pending.resolve(msg.result);
  } else if (msg.type === 'update_status') {
    cachedUpdateStatus = msg.status;
  } else if (msg.type === 'enqueue_scan') {
    serverInstance?.queue.enqueueScan({
      repoPath: msg.repoPath,
      target: msg.target,
      mode: msg.mode
    });
  } else if (msg.type === 'record_flight') {
    getFlightRecorder().record({
      level: msg.level ?? 'info',
      source: msg.source ?? 'ipc',
      event: msg.event,
      message: msg.message
    });
  } else if (msg.type === 'report_crash') {
    if (serverInstance) {
      void serverInstance.queue.telemetry
        .reportSanitizedCrash({
          component: msg.component || 'desktop-main',
          error: new Error(msg.message || 'Desktop runtime crash'),
          appVersion: serverInstance.queue.appVersion,
          errorCode: msg.errorCode
        })
        .catch(() => undefined);
    }
  } else if (msg.type === 'shutdown') {
    void (async () => {
      if (serverInstance) {
        await serverInstance.close().catch(() => undefined);
        serverInstance = null;
      }
      port.postMessage({ type: 'shutdown_complete' });
    })();
  }
});
