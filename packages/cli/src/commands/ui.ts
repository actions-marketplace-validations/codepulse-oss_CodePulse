import crypto from 'node:crypto';
import os from 'node:os';
import { createCodePulseServer } from '@codepulse-oss/web';
import { readPackageVersion } from '../args.js';
import { formatBoxedSummary, renderCodePulseBanner, renderTerminalQrBridge } from '../cli-ui.js';

function resolveLanIpv4Address(): string {
  const nets = os.networkInterfaces();
  for (const addrs of Object.values(nets)) {
    for (const a of addrs ?? []) {
      if (a.family === 'IPv4' && !a.internal) return a.address;
    }
  }
  return '127.0.0.1';
}

export async function runUiCommand(flags: Record<string, string | boolean>): Promise<void> {
  const port = typeof flags.port === 'string' ? Number(flags.port) : undefined;
  const allowLan = Boolean(flags.lan) || flags.host === '0.0.0.0';
  const host = typeof flags.host === 'string' ? flags.host : allowLan ? '0.0.0.0' : '127.0.0.1';
  const authToken = allowLan
    ? (process.env.CODEPULSE_UI_AUTH_TOKEN?.trim() || crypto.randomBytes(18).toString('hex'))
    : (process.env.CODEPULSE_UI_AUTH_TOKEN?.trim() || undefined);

  const srv = await createCodePulseServer({ port, host, ...(authToken ? { authToken } : {}) });
  const version = await readPackageVersion();
  console.log(
    renderCodePulseBanner(version, {
      party: Boolean(flags.party),
      zen: Boolean(flags.zen),
      subtitle: `Cockpit Server running at ${srv.url}`
    })
  );
  if (allowLan && authToken) {
    const parsedUrl = new URL(srv.url);
    const lanIp = resolveLanIpv4Address();
    const lanUrl = `http://${lanIp}:${parsedUrl.port}/?token=${authToken}`;
    const qr = await renderTerminalQrBridge(lanUrl);
    console.log(
      formatBoxedSummary('Mobile / LAN Bridge (Auth Token Enforced)', [
        `LAN URL: ${lanUrl}`,
        `Auth Token: ${authToken}`,
        'Binding restricted to authenticated sessions only.'
      ])
    );
    console.log(qr);
  }
}

export async function runGithubAppCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const sub = rest[0] ?? 'setup';
  if (sub !== 'setup') {
    throw new Error(`Unknown github-app subcommand "${sub}". Use: codepulse github-app setup`);
  }
  const port = typeof flags.port === 'string' ? Number(flags.port) : 4310;
  const org = typeof flags.org === 'string' ? flags.org : undefined;
  const webhookUrl = typeof flags['webhook-url'] === 'string' ? flags['webhook-url'] : undefined;
  const srv = await createCodePulseServer({ port, host: '127.0.0.1' });

  const params = new URLSearchParams();
  if (org) params.set('org', org);
  if (webhookUrl) params.set('webhookUrl', webhookUrl);
  const setupUrl = `${srv.url}/api/github/app-manifest${params.toString() ? `?${params.toString()}` : ''}`;

  console.log(`GitHub App 1-Click Manifest Setup ready!\nOpen this URL in your browser:\n  ${setupUrl}\n`);
  console.log('Callback will persist GITHUB_APP_ID, GITHUB_WEBHOOK_SECRET, and GITHUB_APP_PRIVATE_KEY into .env.');
}
