import crypto from 'node:crypto';
import { isStrictOfflineMode, maskSecrets } from '@codepulse-oss/core';

export type AlertChannelKind = 'slack' | 'discord' | 'teams' | 'pagerduty' | 'webhook';

export interface AlertChannelConfig {
  id: string;
  kind: AlertChannelKind;
  url: string;
  enabled: boolean;
  secret?: string;
  routingKey?: string;
}

export interface ScanAlertEvent {
  repoName: string;
  jobId: string;
  verdict: string;
  blockersCount: number;
  highCount: number;
  summary: string;
}

function assertWebhookUrlAllowed(rawUrl: string): URL {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported alert webhook protocol "${parsed.protocol}"`);
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === '169.254.169.254' ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) {
    throw new Error(`Private/metadata alert webhook host "${host}" blocked by SSRF guard`);
  }
  return parsed;
}

export function buildAlertChannelPayload(channel: AlertChannelConfig, ev: ScanAlertEvent): Record<string, unknown> {
  const title = `CodePulse Alert — ${ev.repoName} (${ev.verdict})`;
  const text = maskSecrets(
    `${title}\nBlockers: ${ev.blockersCount} | High: ${ev.highCount}\n${ev.summary.slice(0, 360)}`
  );

  if (channel.kind === 'slack') {
    return { text };
  }
  if (channel.kind === 'discord') {
    return { content: text };
  }
  if (channel.kind === 'teams') {
    return {
      '@type': 'MessageCard',
      '@context': 'http://schema.org/extensions',
      summary: title,
      themeColor: ev.blockersCount > 0 ? 'DC2626' : 'D97706',
      title,
      text
    };
  }
  if (channel.kind === 'pagerduty') {
    return {
      routing_key: channel.routingKey || channel.secret || '',
      event_action: 'trigger',
      dedup_key: `codepulse-${ev.jobId}`,
      payload: {
        summary: text.slice(0, 1024),
        source: 'CodePulse',
        severity: ev.blockersCount > 0 ? 'critical' : 'warning',
        custom_details: {
          repoName: ev.repoName,
          jobId: ev.jobId,
          verdict: ev.verdict,
          blockersCount: ev.blockersCount,
          highCount: ev.highCount
        }
      }
    };
  }
  return {
    event: 'codepulse.scan.alert',
    timestamp: new Date().toISOString(),
    ...ev,
    summary: maskSecrets(ev.summary.slice(0, 500))
  };
}

export async function dispatchTeamScanAlerts(options: {
  channels: AlertChannelConfig[];
  event: ScanAlertEvent;
  airGapMode?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<Array<{ id: string; kind: AlertChannelKind; ok: boolean; error?: string }>> {
  const results: Array<{ id: string; kind: AlertChannelKind; ok: boolean; error?: string }> = [];
  if (isStrictOfflineMode(options.airGapMode)) {
    return options.channels
      .filter((c) => c.enabled)
      .map((c) => ({ id: c.id, kind: c.kind, ok: false, error: 'Blocked by CODEPULSE_OFFLINE / Air-Gap mode.' }));
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  for (const ch of options.channels) {
    if (!ch.enabled || !ch.url.trim()) continue;
    try {
      const target = assertWebhookUrlAllowed(ch.url);
      const bodyStr = JSON.stringify(buildAlertChannelPayload(ch, options.event));
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'User-Agent': 'CodePulse-Notifier/3.4.1'
      };
      if (ch.secret) {
        const sig = crypto.createHmac('sha256', ch.secret).update(bodyStr).digest('hex');
        headers['X-CodePulse-Signature'] = `sha256=${sig}`;
      }
      const res = await fetchFn(target.href, {
        method: 'POST',
        headers,
        body: bodyStr,
        signal: AbortSignal.timeout(8000)
      });
      if (!res.ok) {
        results.push({ id: ch.id, kind: ch.kind, ok: false, error: `HTTP ${res.status}` });
      } else {
        results.push({ id: ch.id, kind: ch.kind, ok: true });
      }
    } catch (err) {
      results.push({ id: ch.id, kind: ch.kind, ok: false, error: maskSecrets((err as Error).message) });
    }
  }
  return results;
}
