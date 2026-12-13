import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { writeLocalCrashLogSync } from '@codepulse-oss/core';
import { isProcessAlive } from '../worker-lifecycle.js';
import type { DesktopRuntimeState } from './state.js';

export function removeWorkerPidFile(state: DesktopRuntimeState): void {
  if (!state.workerPidFilePath) return;
  try {
    if (fs.existsSync(state.workerPidFilePath)) fs.unlinkSync(state.workerPidFilePath);
  } catch {
    // Ignore PID file unlink failures
  }
}

export function resolveWorkerShutdownWaiters(state: DesktopRuntimeState): void {
  if (state.workerShutdownWaiters.length === 0) return;
  const waiters = state.workerShutdownWaiters.splice(0, state.workerShutdownWaiters.length);
  for (const w of waiters) {
    try {
      w();
    } catch {
      // ignore waiter error
    }
  }
}

export async function shutdownWorkerGracefully(state: DesktopRuntimeState, timeoutMs = 1800): Promise<void> {
  const proc = state.workerProc;
  if (!proc || state.workerShutdownDone) {
    removeWorkerPidFile(state);
    return;
  }
  const pid = proc.pid;
  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    state.workerShutdownWaiters.push(finish);
    try {
      proc.postMessage({ type: 'shutdown' });
    } catch {
      state.workerShutdownDone = true;
      finish();
      return;
    }
    setTimeout(finish, timeoutMs).unref();
  });

  if (!state.workerShutdownDone && state.workerProc === proc) {
    state.workerShutdownDone = true;
    try {
      proc.kill();
    } catch {
      // ignore kill error
    }
    if (process.platform === 'win32' && pid && isProcessAlive(pid)) {
      try {
        execFileSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
          timeout: 3000,
          stdio: 'ignore',
          windowsHide: true
        });
      } catch {
        // ignore taskkill error
      }
    }
    state.workerProc = null;
  }
  removeWorkerPidFile(state);
}

export async function releaseLocksForInstaller(state: DesktopRuntimeState): Promise<void> {
  state.isQuitting = true;
  state.installerTeardownActive = true;
  await shutdownWorkerGracefully(state, 1800);
  try {
    state.tray?.destroy();
  } catch {
    // Ignore tray destroy warning
  }
  state.tray = null;
  try {
    if (state.mainWindow && !state.mainWindow.isDestroyed()) {
      state.mainWindow.removeAllListeners('close');
      state.mainWindow.destroy();
    }
  } catch {
    // Ignore window destroy warning
  }
  state.mainWindow = null;
}

export function installGlobalCrashHandlers(state: DesktopRuntimeState): void {
  process.on('uncaughtException', (err) => {
    writeLocalCrashLogSync({ component: 'desktop-main', error: err });
    state.workerProc?.postMessage({
      type: 'report_crash',
      component: 'desktop-main',
      errorCode: 'UNCAUGHT_EXCEPTION',
      message: err.message
    });
  });

  process.on('unhandledRejection', (reason) => {
    writeLocalCrashLogSync({ component: 'desktop-main', error: reason });
    state.workerProc?.postMessage({
      type: 'report_crash',
      component: 'desktop-main',
      errorCode: 'UNHANDLED_REJECTION',
      message: reason instanceof Error ? reason.message : String(reason)
    });
  });
}
