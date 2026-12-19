import { api, showToast, withButtonLoading } from '../api';
import { escapeHtml } from '../types';
import { bindFlightRecorderViewerUi, refreshFlightRecorderOnce, startFlightRecorderStream } from '../flight-recorder-client';

export function bindAdvancedDiagnosticsUi(): void {
  bindFlightRecorderViewerUi();
  const airGapInput = document.getElementById('importAirGapFileInput') as HTMLInputElement | null;
  if (airGapInput && !airGapInput.dataset.bound) {
    airGapInput.dataset.bound = '1';
    airGapInput.addEventListener('change', () => {
      const file = airGapInput.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = async () => {
        const buf = new Uint8Array(reader.result as ArrayBuffer);
        let binary = '';
        for (let i = 0; i < buf.byteLength; i++) binary += String.fromCharCode(buf[i]!);
        const zipBase64 = btoa(binary);
        const res = await api<{ ok?: boolean; importedFiles?: number; error?: string }>('/api/airgap/import', {
          method: 'POST',
          body: JSON.stringify({ zipBase64 })
        });
        if (res.error) return showToast('err', res.error);
        showToast('ok', `Imported Air-Gap bundle (${res.importedFiles ?? 0} file(s)).`);
      };
      reader.readAsArrayBuffer(file);
    });
  }
}

export function importAirGapBundleUi(): void {
  (document.getElementById('importAirGapFileInput') as HTMLInputElement | null)?.click();
}

export async function prewarmEmbeddingsModelUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ ok?: boolean; result?: { status?: string; filePath?: string; error?: string }; error?: string }>(
      '/api/models/prewarm',
      { method: 'POST', body: JSON.stringify({}) }
    );
    if (res.error) return showToast('err', res.error);
    if (res.result?.status === 'blocked_airgap') {
      return showToast('warn', 'Strict Air-Gap Mode is enabled — import a local Air-Gap Bundle (.zip) instead.');
    }
    showToast(res.ok ? 'ok' : 'info', res.ok ? `Local brain ready at ${res.result?.filePath || 'user cache'}` : String(res.result?.error || res.result?.status || 'Check model status'));
  });
}

export async function downloadDiagnosticBundleUi(): Promise<void> {
  window.open('/api/telemetry/diagnostics.zip', '_blank');
}

export async function openLogsFolderUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ logDir?: string; opened?: boolean; error?: string }>('/api/telemetry/open-logs-folder', {
      method: 'POST',
      body: JSON.stringify({})
    });
    if (res.error) return showToast('err', res.error);
    const el = document.getElementById('flightLogDirPath');
    if (el && res.logDir) el.textContent = escapeHtml(res.logDir);
    showToast('info', res.opened ? 'Opened logs folder.' : `Logs stored at ${res.logDir || '~/.codepulse/logs'}`);
  });
}

export function openAdvancedDiagnosticsDrawer(): void {
  const details = document.getElementById('diagnosticsFlightRecorderPanel') as HTMLDetailsElement | null;
  if (details) {
    details.open = true;
    startFlightRecorderStream();
    void refreshFlightRecorderOnce();
    details.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
}
