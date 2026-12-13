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

const pendingEvents: Array<{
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
let activeSourceFilter = 'all';
let autoScrollPaused = false;
let viewerBound = false;

function scheduleFlush(): void {
  if (flushTimer || pendingEvents.length === 0) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flushPendingEventsNow(false);
  }, 900);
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
    level,
    source: 'ui',
    event: String(event || 'ui_action').slice(0, 96),
    message: String(message || event).slice(0, 500),
    ...(detail ? { detail } : {})
  });
  if (pendingEvents.length >= 12) {
    flushPendingEventsNow(false);
  } else {
    scheduleFlush();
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

  window.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') flushPendingEventsNow(true);
  });
  window.addEventListener('beforeunload', () => {
    flushPendingEventsNow(true);
  });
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
        const data = JSON.parse((ev as MessageEvent<string>).data) as { entries?: ClientFlightEntry[]; logDir?: string };
        liveEntries = Array.isArray(data.entries) ? data.entries : [];
        const pathEl = document.getElementById('flightLogDirPath');
        if (pathEl && data.logDir) pathEl.textContent = data.logDir;
        renderFlightEntries();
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
  const res = await api<{ entries?: ClientFlightEntry[]; logDir?: string }>('/api/telemetry/flight-recorder').catch(() => ({
    entries: [] as ClientFlightEntry[],
    logDir: undefined as string | undefined
  }));
  liveEntries = Array.isArray(res.entries) ? res.entries : [];
  const pathEl = document.getElementById('flightLogDirPath');
  if (pathEl && res.logDir) pathEl.textContent = res.logDir;
  renderFlightEntries();
}

export function bindFlightRecorderViewerUi(): void {
  if (viewerBound) return;
  viewerBound = true;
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
