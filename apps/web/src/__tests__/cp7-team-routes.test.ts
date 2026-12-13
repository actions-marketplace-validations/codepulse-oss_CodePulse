import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { zipSync, strToU8 } from 'fflate';
import {
  defaultEntitlements,
  generateEd25519LicenseKeyPair,
  signEnterpriseLicenseToken
} from '@codepulse-oss/core';
import { createCodePulseServer } from '../server.js';

test('CP7 Team Cockpit routes handle Ed25519 license, immutable override log, multi-channel alert webhooks & Air-Gap bundle import', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp7-web-'));
  const prevModelsDir = process.env.CODEPULSE_MODELS_DIR;
  process.env.CODEPULSE_MODELS_DIR = path.join(tmpDir, 'models');
  const webhookCalls: Array<{ url: string; sig?: string; body: string }> = [];

  const server = await createCodePulseServer({
    dbPath: path.join(tmpDir, 'db.sqlite'),
    envPath: path.join(tmpDir, '.env'),
    host: '127.0.0.1',
    port: 0,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      webhookCalls.push({
        url: String(url),
        sig: hdrs['X-CodePulse-Signature'] || hdrs['x-codepulse-signature'],
        body: String(init?.body ?? '')
      });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch
  });

  try {
    const { publicKeyPem, privateKeyPem } = await generateEd25519LicenseKeyPair();
    const jwt = await signEnterpriseLicenseToken({
      privateKeyPem,
      orgId: 'acme-team',
      seats: 15,
      capabilities: ['enterprise_sso_saml', 'enterprise_scim_rbac', 'enterprise_compliance_packs']
    });

    // Apply commercial Ed25519 license
    const licRes = await fetch(`${server.url}/api/license`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: jwt, publicKeyPem })
    });
    assert.equal(licRes.status, 200);
    const licJson = (await licRes.json()) as { valid: boolean; edition: string };
    assert.equal(licJson.valid, true);
    assert.equal(licJson.edition, 'commercial-enterprise');

    // Viewer role rejected from waiving policy (RBAC!), Security Lead permitted
    const denyRes = await fetch(`${server.url}/api/team/override-log`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-codepulse-actor': 'bob',
        'x-codepulse-role': 'viewer'
      },
      body: JSON.stringify({ ruleId: 'CP-SQL-001', reason: 'should fail for viewer' })
    });
    assert.equal(denyRes.status, 403);

    const allowRes = await fetch(`${server.url}/api/team/override-log`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-codepulse-actor': 'sec-lead',
        'x-codepulse-role': 'security_lead'
      },
      body: JSON.stringify({ ruleId: 'CP-SQL-001', reason: 'Verified compensating auth filter' })
    });
    assert.equal(allowRes.status, 200);
    const allowJson = (await allowRes.json()) as { entry: { actor: string }; integrity: { valid: boolean } };
    assert.equal(allowJson.entry.actor, 'sec-lead');
    assert.equal(allowJson.integrity.valid, true);

    // Configure & dispatch Slack + Signed HMAC webhook alert
    const secret = 'team-hmac-secret';
    await fetch(`${server.url}/api/alerts/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-codepulse-role': 'admin' },
      body: JSON.stringify({
        channels: [
          { id: 'ch-1', kind: 'slack', url: 'https://hooks.slack.com/services/T/B/X', enabled: true },
          { id: 'ch-2', kind: 'webhook', url: 'https://siem.example.com/hook', enabled: true, secret }
        ]
      })
    });
    const alertTestRes = await fetch(`${server.url}/api/alerts/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoName: 'acme/api' })
    });
    assert.equal(alertTestRes.status, 200);
    assert.equal(webhookCalls.length, 2);
    const hmacCall = webhookCalls.find((c) => c.url.includes('siem.example.com'));
    assert.ok(hmacCall?.sig?.startsWith('sha256='));
    const expectedSig = 'sha256=' + crypto.createHmac('sha256', secret).update(hmacCall!.body).digest('hex');
    assert.equal(hmacCall!.sig, expectedSig);

    // Import Air-Gap Bundle (.zip) via endpoint
    const bundleBytes = zipSync({ 'manifest.json': strToU8(JSON.stringify({ version: '3.4.0' })) });
    const importRes = await fetch(`${server.url}/api/airgap/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ zipBase64: Buffer.from(bundleBytes).toString('base64') })
    });
    assert.equal(importRes.status, 200);
    const importJson = (await importRes.json()) as { ok: boolean; manifestVersion: string };
    assert.equal(importJson.ok, true);
    assert.equal(importJson.manifestVersion, '3.4.0');
  } finally {
    defaultEntitlements.resetToCommunity();
    await server.close();
    if (prevModelsDir === undefined) delete process.env.CODEPULSE_MODELS_DIR;
    else process.env.CODEPULSE_MODELS_DIR = prevModelsDir;
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
});
