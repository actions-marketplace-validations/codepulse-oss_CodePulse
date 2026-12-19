import { api, showToast } from './api';
import { escapeHtml } from './types';

export interface ClientFlightEntry {
  seq: number;
  ts: string;
  level: 'debug' | 'info' | 'warn' | 'error';
  source: 'ui' | 'api' | 'scan' | 'ai' | 'ipc' | 'system';
  event: string;
  message: string;
  statusCode?: number;
  durationMs?: number;
  detail?: Record<string, unknown>;
}

export interface ClientFlightAnomaly {
  id: string;
  ts: string;
  severity: 'warn' | 'error';
  category: string;
  component: string;
  title: string;
  diagnosis: string;
  eventRef?: string;
  count: number;
}

const pendingEvents: Array<{
  ts: string;
  level: 'debug' | 'info' | 'warn' | 'error';
  source: 'ui';
  event: string;
  message: string;
  detail?: Record<string, unknown>;
}> = [];
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let hooksInstalled = false;

let sseSource: EventSource | null = null;
let liveEntries: ClientFlightEntry[] = [];
let liveAnomalies: ClientFlightAnomaly[] = [];
let activeSourceFilter = 'all';
let autoScrollPaused = false;
let viewerBound = false;

function isSecretInputEl(el: HTMLElement): boolean {
  const idOrName = `${el.id || ''} ${el.getAttribute('name') || ''} ${el.getAttribute('data-setting') || ''}`;
  return (
    el.getAttribute('type') === 'password' ||
    /(?:key|token|secret|password|auth|webhook|credential|header)/i.test(idOrName)
  );
}

function scheduleFlush(delayMs = 900): void {
  if (flushTimer) {
    if (delayMs <= 120) {
      clearTimeout(flushTimer);
      flushTimer = null;
    } else {
      return;
    }
  }
  if (pendingEvents.length === 0) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flushPendingEventsNow(false);
  }, delayMs);
}

function flushPendingEventsNow(useBeacon: boolean): void {
  if (pendingEvents.length === 0) return;
  const batch = pendingEvents.splice(0, 40);
  const payload = JSON.stringify({ events: batch });
  if (useBeacon && typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
    try {
      const ok = navigator.sendBeacon('/api/telemetry/events', new Blob([payload], { type: 'application/json' }));
      if (ok) return;
    } catch {
      // fall back to keepalive fetch
    }
  }
  void fetch('/api/telemetry/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: payload,
    keepalive: true
  }).catch(() => undefined);
}

export function enqueueClientFlightEvent(
  event: string,
  message: string,
  level: 'debug' | 'info' | 'warn' | 'error' = 'info',
  detail?: Record<string, unknown>
): void {
  pendingEvents.push({
    ts: new Date().toISOString(),
    level,
    source: 'ui',
    event: String(event || 'ui_action').slice(0, 96),
    message: String(message || event).slice(0, 500),
    ...(detail ? { detail } : {})
  });
  if (pendingEvents.length >= 12 || level === 'error') {
    flushPendingEventsNow(false);
  } else if (level === 'warn' || /scan|start|cancel|reset|save/i.test(event)) {
    scheduleFlush(100);
  } else {
    scheduleFlush(900);
  }
}

export function installFrontendFlightHooks(): void {
  if (hooksInstalled || typeof window === 'undefined') return;
  hooksInstalled = true;

  const origError = console.error.bind(console);
  console.error = (...args: unknown[]) => {
    origError(...args);
    enqueueClientFlightEvent('console.error', args.map((a) => (a instanceof Error ? a.message : String(a))).join(' '), 'error');
  };

  const origWarn = console.warn.bind(console);
  console.warn = (...args: unknown[]) => {
    origWarn(...args);
    enqueueClientFlightEvent('console.warn', args.map((a) => (a instanceof Error ? a.message : String(a))).join(' '), 'warn');
  };

  window.addEventListener('error', (ev) => {
    enqueueClientFlightEvent('window.onerror', ev.message || 'Uncaught window error', 'error', {
      filename: ev.filename ? String(ev.filename).slice(-80) : undefined,
      lineno: ev.lineno
    });
  });

  window.addEventListener('unhandledrejection', (ev) => {
    const msg = ev.reason instanceof Error ? ev.reason.message : String(ev.reason ?? 'Unhandled rejection');
    enqueueClientFlightEvent('unhandledrejection', msg, 'error');
  });

  window.addEventListener('cp:flight-event', (ev) => {
    const d = (ev as CustomEvent<{ level?: 'debug' | 'info' | 'warn' | 'error'; event?: string; message?: string }>).detail;
    if (d?.event && d?.message) {
      enqueueClientFlightEvent(d.event, d.message, d.level || 'warn');
    }
  });

  document.addEventListener(
    'click',
    (ev) => {
      const target = (ev.target as HTMLElement | null)?.closest('button, [role="tab"], a, select, input[type="checkbox"]') as HTMLElement | null;
      if (!target) return;
      const id = target.id ? `#${target.id}` : '';
      const tab = target.dataset.tab ? `[data-tab=${target.dataset.tab}]` : '';
      const spane = target.dataset.spane ? `[data-spane=${target.dataset.spane}]` : '';
      const label = (target.getAttribute('aria-label') || target.textContent || target.tagName).replace(/\s+/g, ' ').trim().slice(0, 64);
      enqueueClientFlightEvent('ui_click', `${label}${id ? ` (${id})` : ''}${tab}${spane}`, 'info');
    },
    { capture: true, passive: true }
  );

  document.addEventListener(
    'change',
    (ev) => {
      const target = ev.target as HTMLInputElement | HTMLSelectElement | null;
      if (!target || !(target instanceof HTMLElement)) return;
      const id = target.id ? `#${target.id}` : target.tagName.toLowerCase();
      if (isSecretInputEl(target)) {
        enqueueClientFlightEvent('ui_change', `${id} = [REDACTED_SECRET]`, 'info');
        return;
      }
      const val =
        target instanceof HTMLInputElement && target.type === 'checkbox'
          ? String(target.checked)
          : String((target as HTMLInputElement | HTMLSelectElement).value || '').slice(0, 48);
      enqueueClientFlightEvent('ui_change', `${id} = ${val}`, 'info');
    },
    { capture: true, passive: true }
  );

  window.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') flushPendingEventsNow(true);
  });
  window.addEventListener('beforeunload', () => {
    flushPendingEventsNow(true);
  });
}

function renderFlightHealthBanner(): void {
  const banner = document.getElementById('flightHealthBanner');
  const textEl = document.getElementById('flightHealthText');
  const copyBtn = document.getElementById('flightCopyIssueBtn');
  if (!banner || !textEl) return;
  if (liveAnomalies.length === 0) {
    textEl.className = 'pill pill-ok';
    textEl.textContent = 'Healthy · 0 Internal Issues';
    copyBtn?.classList.add('hidden');
    return;
  }
  const latest = liveAnomalies[liveAnomalies.length - 1]!;
  const hasErr = liveAnomalies.some((a) => a.severity === 'error');
  textEl.className = hasErr ? 'pill pill-err' : 'pill pill-warn';
  textEl.textContent = `${liveAnomalies.length} Issue(s) Detected · [${latest.component}] ${latest.title}`;
  copyBtn?.classList.remove('hidden');
}

export function buildIssueReportText(): string {
  const tail = liveEntries.slice(-30).map((e) => `[${e.ts}] [${e.source}/${e.level.toUpperCase()}] ${e.event}: ${e.message}`);
  return [
    '# CodePulse Diagnostic Issue Report',
    `Generated: ${new Date().toISOString()}`,
    `Anomalies (${liveAnomalies.length}):`,
    ...liveAnomalies.map((a) => `- [${a.severity.toUpperCase()}] [${a.component}] ${a.title} (x${a.count}): ${a.diagnosis}`),
    '',
    'Recent Redacted Activity Log:',
    ...tail
  ].join('\n');
}

function getFilteredEntries(): ClientFlightEntry[] {
  const q = ((document.getElementById('flightSearchInput') as HTMLInputElement | null)?.value || '').trim().toLowerCase();
  return liveEntries.filter((e) => {
    if (activeSourceFilter === 'errors') {
      if (e.level !== 'error' && e.level !== 'warn') return false;
    } else if (activeSourceFilter !== 'all' && e.source !== activeSourceFilter) {
      return false;
    }
    if (!q) return true;
    return (
      e.event.toLowerCase().includes(q) ||
      e.message.toLowerCase().includes(q) ||
      e.source.toLowerCase().includes(q)
    );
  });
}

function renderFlightEntries(): void {
  const box = document.getElementById('flightLogList');
  if (!box) return;
  const rows = getFilteredEntries();
  if (rows.length === 0) {
    box.innerHTML = '<div class="muted mono" style="padding:10px">No matching activity log entries recorded yet.</div>';
    return;
  }
  box.innerHTML = rows
    .slice(-300)
    .map((e) => {
      const ts = escapeHtml(e.ts.slice(11, 23));
      const lvl = escapeHtml(e.level.toUpperCase());
      const src = escapeHtml(e.source.toUpperCase());
      const meta = [e.statusCode ? `HTTP ${e.statusCode}` : '', e.durationMs !== undefined ? `${e.durationMs}ms` : '']
        .filter(Boolean)
        .join(' · ');
      return `<div class="flight-row flight-${escapeHtml(e.level)}"><span class="flight-ts">${ts}</span><span class="flight-badge">${src}/${lvl}</span><span class="flight-msg"><strong>${escapeHtml(e.event)}</strong> ${escapeHtml(e.message)}${meta ? ` <span class="muted">(${escapeHtml(meta)})</span>` : ''}</span></div>`;
    })
    .join('');

  if (!autoScrollPaused) {
    box.scrollTop = box.scrollHeight;
  }
}

export function startFlightRecorderStream(): void {
  if (sseSource) return;
  try {
    sseSource = new EventSource('/api/telemetry/flight-recorder/stream');
    sseSource.addEventListener('init', (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent<string>).data) as {
          entries?: ClientFlightEntry[];
          anomalies?: ClientFlightAnomaly[];
          logDir?: string;
        };
        liveEntries = Array.isArray(data.entries) ? data.entries : [];
        liveAnomalies = Array.isArray(data.anomalies) ? data.anomalies : [];
        const pathEl = document.getElementById('flightLogDirPath');
        if (pathEl && data.logDir) pathEl.textContent = data.logDir;
        renderFlightHealthBanner();
        renderFlightEntries();
      } catch {
        // ignore parse error
      }
    });
    sseSource.addEventListener('anomaly', (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent<string>).data) as { anomaly?: ClientFlightAnomaly };
        if (data.anomaly) {
          const idx = liveAnomalies.findIndex((a) => a.id === data.anomaly!.id);
          if (idx >= 0) liveAnomalies[idx] = data.anomaly;
          else liveAnomalies.push(data.anomaly);
          renderFlightHealthBanner();
        }
      } catch {
        // ignore parse error
      }
    });
    sseSource.addEventListener('log', (ev) => {
      try {
        const entry = JSON.parse((ev as MessageEvent<string>).data) as ClientFlightEntry;
        liveEntries.push(entry);
        if (liveEntries.length > 1000) liveEntries.splice(0, liveEntries.length - 1000);
        renderFlightEntries();
      } catch {
        // ignore parse error
      }
    });
  } catch {
    // EventSource unsupported fallback
    void refreshFlightRecorderOnce();
  }
}

export function stopFlightRecorderStream(): void {
  if (sseSource) {
    sseSource.close();
    sseSource = null;
  }
}

export async function refreshFlightRecorderOnce(): Promise<void> {
  const res = await api<{ entries?: ClientFlightEntry[]; anomalies?: ClientFlightAnomaly[]; logDir?: string }>('/api/telemetry/flight-recorder').catch(() => ({
    entries: [] as ClientFlightEntry[],
    anomalies: [] as ClientFlightAnomaly[],
    logDir: undefined as string | undefined
  }));
  liveEntries = Array.isArray(res.entries) ? res.entries : [];
  liveAnomalies = Array.isArray(res.anomalies) ? res.anomalies : [];
  const pathEl = document.getElementById('flightLogDirPath');
  if (pathEl && res.logDir) pathEl.textContent = res.logDir;
  renderFlightHealthBanner();
  renderFlightEntries();
}

export function bindFlightRecorderViewerUi(): void {
  if (viewerBound) return;
  viewerBound = true;
  document.getElementById('flightCopyIssueBtn')?.addEventListener('click', () => {
    void navigator.clipboard?.writeText(buildIssueReportText()).then(
      () => showToast('ok', 'Copied diagnostic issue report.'),
      () => showToast('err', 'Clipboard unavailable.')
    );
  });
  const details = document.getElementById('diagnosticsFlightRecorderPanel') as HTMLDetailsElement | null;
  details?.addEventListener('toggle', () => {
    if (details.open) startFlightRecorderStream();
    else stopFlightRecorderStream();
  });

  document.getElementById('flightSearchInput')?.addEventListener('input', renderFlightEntries);
  document.getElementById('flightFilterChips')?.addEventListener('click', (ev) => {
    const btn = (ev.target as HTMLElement | null)?.closest<HTMLButtonElement>('[data-fsrc]');
    if (!btn) return;
    activeSourceFilter = btn.dataset.fsrc || 'all';
    document.querySelectorAll('#flightFilterChips [data-fsrc]').forEach((b) => b.classList.toggle('active', b === btn));
    renderFlightEntries();
  });

  document.getElementById('flightPauseBtn')?.addEventListener('click', () => {
    autoScrollPaused = !autoScrollPaused;
    const btn = document.getElementById('flightPauseBtn');
    if (btn) btn.textContent = autoScrollPaused ? 'Resume Auto-Scroll' : 'Pause Auto-Scroll';
  });

  document.getElementById('flightClearBtn')?.addEventListener('click', async () => {
    await api('/api/telemetry/flight-recorder', { method: 'DELETE' }).catch(() => undefined);
    liveEntries = [];
    renderFlightEntries();
    showToast('info', 'Activity log buffer cleared.');
  });

  document.getElementById('flightCopyBtn')?.addEventListener('click', async () => {
    const rows = getFilteredEntries();
    const txt = rows.map((e) => `[${e.ts}] [${e.source}/${e.level.toUpperCase()}] ${e.event}: ${e.message}`).join('\n');
    try {
      await navigator.clipboard.writeText(txt);
      showToast('ok', `Copied ${rows.length} log entries.`);
    } catch {
      showToast('err', 'Clipboard access denied.');
    }
  });

  document.getElementById('flightExportLogBtn')?.addEventListener('click', () => {
    window.open(`/api/telemetry/flight-recorder/export?format=log&source=${encodeURIComponent(activeSourceFilter)}`, '_blank');
  });

  document.getElementById('flightExportJsonBtn')?.addEventListener('click', () => {
    window.open(`/api/telemetry/flight-recorder/export?format=json&source=${encodeURIComponent(activeSourceFilter)}`, '_blank');
  });

  document.getElementById('flightExportZipBtn')?.addEventListener('click', () => {
    window.open('/api/telemetry/diagnostics.zip', '_blank');
  });

  document.getElementById('flightOpenFolderBtn')?.addEventListener('click', async () => {
    const res = await api<{ ok: boolean; logDir: string; opened?: boolean }>('/api/telemetry/open-logs-folder', {
      method: 'POST',
      body: '{}'
    }).catch(() => ({ ok: false, logDir: '', opened: false }));
    showToast('ok', res.opened ? `Opened logs folder: ${res.logDir}` : `Logs folder: ${res.logDir}`);
  });
}
