import cronstrue from 'cronstrue';
import { api, showToast, withButtonLoading } from '../api';
import { escapeHtml, state } from '../types';
import { cockpitBus } from '../event-bus';

export function describeCronExpression(expr: string): { valid: boolean; humanText: string } {
  const clean = String(expr || '').trim();
  if (!clean) {
    return { valid: false, humanText: 'Manual only (no cron schedule set)' };
  }
  try {
    const locale = state.lang === 'ar' ? 'ar' : 'en';
    const text = cronstrue.toString(clean, { locale, throwExceptionOnParseError: true });
    return { valid: true, humanText: text };
  } catch {
    return { valid: false, humanText: 'Invalid cron expression (expected 5 fields, e.g. 0 9 * * 1-5)' };
  }
}

export function previewScheduleCronUi(): void {
  const input = document.getElementById('scheduleCronInput') as HTMLInputElement | null;
  const preview = document.getElementById('scheduleCronPreview');
  if (!input || !preview) return;
  const desc = describeCronExpression(input.value);
  preview.textContent = desc.humanText;
  preview.className = desc.valid ? 'pill pill-ok' : input.value.trim() ? 'pill pill-warn' : 'pill pill-muted';
}

export async function loadRepoSchedulesUi(btnEl?: HTMLElement | null): Promise<void> {
  const host = document.getElementById('scheduleStatusCard');
  const statusLine = document.getElementById('automationStatusLine');
  if (!state.selectedRepoId) {
    if (host) host.innerHTML = '<div class="muted">Select a local repository to configure watch mode or cron sweeps.</div>';
    if (statusLine) statusLine.textContent = 'Select a local repository to enable Watch Mode or Scheduled Sweeps.';
    return;
  }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{
      error?: string;
      schedule?: {
        watchEnabled: boolean;
        intervalMinutes: number;
        cronExpr: string | null;
        paused: boolean;
        lastRunAt: string | null;
        nextRunAt: string | null;
      };
      watchActive?: boolean;
      sweepActive?: boolean;
    }>(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/schedules`);
    if (res.error || !res.schedule) {
      if (host) host.innerHTML = `<div class="muted">${escapeHtml(res.error || 'No schedule saved yet.')}</div>`;
      return;
    }
    const s = res.schedule;
    const watchEl = document.getElementById('watchEnabledToggle') as HTMLInputElement | null;
    const ivEl = document.getElementById('scheduleIntervalSelect') as HTMLSelectElement | null;
    const cronEl = document.getElementById('scheduleCronInput') as HTMLInputElement | null;
    if (watchEl) watchEl.checked = Boolean(s.watchEnabled);
    if (ivEl) ivEl.value = String(s.intervalMinutes || 0);
    if (cronEl) {
      cronEl.value = s.cronExpr || '';
      previewScheduleCronUi();
    }
    const cronSummary = s.cronExpr ? describeCronExpression(s.cronExpr).humanText : 'None';
    if (statusLine) {
      const watchLabel = res.watchActive || s.watchEnabled ? 'ACTIVE (1.5s debounce)' : 'off';
      const schedLabel = s.cronExpr ? cronSummary : s.intervalMinutes > 0 ? `every ${s.intervalMinutes}m` : 'manual';
      statusLine.textContent = `Watch: ${watchLabel} | Schedule: ${schedLabel}`;
    }
    if (host) {
      host.innerHTML = `
        <div class="row-gap" style="justify-content:space-between;flex-wrap:wrap">
          <span>Watch Mode: <strong>${res.watchActive ? 'ACTIVE' : s.watchEnabled ? 'Enabled' : 'Off'}</strong></span>
          <span>Cron: <strong>${escapeHtml(cronSummary)}</strong></span>
          <span class="mono muted">Next run: ${s.nextRunAt ? escapeHtml(s.nextRunAt) : '—'}</span>
        </div>`;
    }
  });
}

export async function saveRepoScheduleUi(btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) {
    showToast('warn', 'Select a repository first.');
    return;
  }
  const watchEnabled = Boolean((document.getElementById('watchEnabledToggle') as HTMLInputElement | null)?.checked);
  const intervalMinutes = Number((document.getElementById('scheduleIntervalSelect') as HTMLSelectElement | null)?.value || '0') || 0;
  const cronExprRaw = (document.getElementById('scheduleCronInput') as HTMLInputElement | null)?.value.trim() || '';
  if (cronExprRaw) {
    const check = describeCronExpression(cronExprRaw);
    if (!check.valid) {
      showToast('warn', check.humanText);
      return;
    }
  }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ error?: string }>(`/api/repos/${encodeURIComponent(state.selectedRepoId!)}/schedules`, {
      method: 'PUT',
      body: JSON.stringify({
        watchEnabled,
        intervalMinutes,
        cronExpr: cronExprRaw || null,
        paused: false
      })
    });
    if (res.error) return showToast('err', res.error);
    cockpitBus.emit('automation:saved', { repoId: state.selectedRepoId! });
    await loadRepoSchedulesUi();
    showToast('ok', 'Repository automation schedule saved.');
  });
}
