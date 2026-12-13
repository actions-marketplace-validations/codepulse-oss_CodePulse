import { api, showToast, withButtonLoading } from '../api';
import { escapeHtml, state } from '../types';

export async function loadEnterpriseTeamUi(): Promise<void> {
  const licenseBox = document.getElementById('teamLicenseStatusBox');
  const overrideBox = document.getElementById('teamOverrideAuditBox');
  const alertsBox = document.getElementById('teamAlertChannelsBox');
  if (!licenseBox && !overrideBox && !alertsBox) return;

  const [licRes, ovRes, alRes] = await Promise.all([
    api<{ edition?: string; orgId?: string | null; seats?: number | null; expiresAt?: string | null; enabledEnterpriseCapabilities?: string[] }>('/api/license').catch(() => null),
    api<{ entries?: Array<{ ts: string; actor: string; actorRole: string; ruleId: string; reason: string }>; integrity?: { valid: boolean } }>('/api/team/override-log?limit=25').catch(() => null),
    api<{ channels?: Array<{ name?: string; kind: string; enabled: boolean; url?: string }> }>('/api/alerts/config').catch(() => null)
  ]);

  if (licenseBox && licRes) {
    licenseBox.innerHTML = `
      <div class="finding-top">
        <strong>Edition: ${escapeHtml(licRes.edition || 'community-agpl')}</strong>
        <span class="pill ${licRes.edition === 'commercial-enterprise' ? 'pill-ok' : 'pill-muted'}">${licRes.orgId ? escapeHtml(licRes.orgId) : 'AGPL-3.0 Community'}</span>
      </div>
      <div class="muted" style="font-size:11.5px;margin-top:4px">Capabilities: ${licRes.enabledEnterpriseCapabilities?.length ? escapeHtml(licRes.enabledEnterpriseCapabilities.join(', ')) : 'Standard local audit & Cockpit workflows'}</div>`;
  }

  if (overrideBox && ovRes) {
    const entries = ovRes.entries || [];
    overrideBox.innerHTML = `
      <div class="row-gap" style="margin-bottom:6px">
        <span class="pill ${ovRes.integrity?.valid !== false ? 'pill-ok' : 'pill-danger'}">Hash Chain: ${ovRes.integrity?.valid !== false ? 'VERIFIED' : 'TAMPERED'}</span>
        <span class="pill pill-muted">${entries.length} entry(s)</span>
      </div>
      ${
        entries.length === 0
          ? '<div class="muted">No policy override waivers recorded.</div>'
          : entries
              .slice(0, 12)
              .map(
                (e) => `<div class="list-item mono" style="font-size:11px">[${escapeHtml(e.ts.slice(0, 19))}] ${escapeHtml(e.actor)} (${escapeHtml(e.actorRole)}) &rarr; ${escapeHtml(e.ruleId)}: ${escapeHtml(e.reason)}</div>`
              )
              .join('')
      }`;
  }

  if (alertsBox && alRes) {
    const channels = alRes.channels || [];
    alertsBox.innerHTML =
      channels.length === 0
        ? '<div class="muted">No Slack, Teams, or Discord webhook alerts configured yet.</div>'
        : channels
            .map(
              (c) => `<div class="list-item"><div class="finding-top"><strong>${escapeHtml(c.name || c.kind)}</strong><span class="pill ${c.enabled ? 'pill-ok' : 'pill-muted'}">${c.enabled ? 'Enabled' : 'Disabled'}</span></div><div class="mono muted" style="font-size:11px">${escapeHtml(c.url || '')}</div></div>`
            )
            .join('');
  }
}

export async function applyTeamLicenseUi(btnEl?: HTMLElement | null): Promise<void> {
  const key = (document.getElementById('teamLicenseInput') as HTMLTextAreaElement | null)?.value.trim() || '';
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ valid?: boolean; edition?: string; error?: string }>('/api/license', {
      method: 'POST',
      body: JSON.stringify({ licenseKey: key })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', `License updated (${res.edition || 'verified'}).`);
    await loadEnterpriseTeamUi();
  });
}

export async function recordTeamOverrideUi(btnEl?: HTMLElement | null): Promise<void> {
  const ruleId = (document.getElementById('teamOverrideRuleInput') as HTMLInputElement | null)?.value.trim() || 'MERGE_GATE';
  const reason = (document.getElementById('teamOverrideReasonInput') as HTMLInputElement | null)?.value.trim() || '';
  if (!reason) {
    showToast('warn', 'Provide an explicit justification reason for the immutable audit log.');
    return;
  }
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ error?: string }>('/api/team/override-log', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId || undefined, ruleId, reason })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'Policy waiver appended to hash-chained override log.');
    await loadEnterpriseTeamUi();
  });
}

export async function testTeamAlertsUi(btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ error?: string }>('/api/alerts/test', {
      method: 'POST',
      body: JSON.stringify({ repoName: state.repos.find((r) => r.id === state.selectedRepoId)?.name || 'CodePulse' })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', 'Dispatched alert verification ping to enabled webhook channels.');
  });
}
