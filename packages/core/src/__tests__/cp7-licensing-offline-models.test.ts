import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { zipSync, strToU8 } from 'fflate';
import {
  ByokAiClient,
  CodePulseDatabase,
  EntitlementRegistry,
  FREE_CORE_CAPABILITIES,
  downloadModelFileWithResume,
  generateEd25519LicenseKeyPair,
  hasTeamRbacPermission,
  importAirGapBundle,
  prewarmDefaultEmbeddingsModel,
  resolveAiConfigFromEnv,
  safeFetchWithSsrfPinning,
  signEnterpriseLicenseToken,
  verifyEnterpriseLicenseToken
} from '../index.js';

test('CP7 Ed25519 JWT licensing verifies valid, rejects tampered/expired, keeps Free tier unlocked, and enforces immutable Override Audit Log', async () => {
  const { publicKeyPem, privateKeyPem } = await generateEd25519LicenseKeyPair();
  const validJwt = await signEnterpriseLicenseToken({
    privateKeyPem,
    orgId: 'acme-corp',
    seats: 25,
    capabilities: ['enterprise_sso_saml', 'enterprise_scim_rbac', 'enterprise_compliance_packs']
  });

  const reg = new EntitlementRegistry();
  // Community / Solo Free tier MUST always keep all 18 core capabilities unrestricted!
  for (const freeCap of FREE_CORE_CAPABILITIES) {
    assert.equal(reg.isAllowed(freeCap), true);
  }
  assert.equal(reg.isAllowed('enterprise_sso_saml'), false);

  const okRes = await reg.applyLicenseToken(validJwt, publicKeyPem);
  assert.equal(okRes.valid, true);
  assert.equal(okRes.orgId, 'acme-corp');
  assert.equal(reg.isAllowed('enterprise_sso_saml'), true);
  assert.equal(reg.getContext().edition, 'commercial-enterprise');

  // Tampered JWT fails cleanly & resets to community-agpl without locking free features
  const tamperedJwt = `${validJwt.slice(0, -4)}AAAA`;
  const badRes = await reg.applyLicenseToken(tamperedJwt, publicKeyPem);
  assert.equal(badRes.valid, false);
  assert.equal(reg.getContext().edition, 'community-agpl');
  assert.equal(reg.isAllowed('local_ui'), true);

  // Expired JWT fails cleanly via jose `exp` verification
  const expiredRes = await verifyEnterpriseLicenseToken(
    await signEnterpriseLicenseToken({ privateKeyPem, orgId: 'old', seats: 5, expiresInSeconds: -120 }),
    publicKeyPem
  ).catch(() => ({ valid: false, capabilities: [] }));
  assert.equal(expiredRes.valid, false);

  // RBAC permissions check
  assert.equal(hasTeamRbacPermission(['admin'], 'manage_license'), true);
  assert.equal(hasTeamRbacPermission(['security_lead'], 'waive_policy'), true);
  assert.equal(hasTeamRbacPermission(['viewer'], 'waive_policy'), false);

  // Immutable Override Audit Log with SQLite trigger & SHA-256 chain check
  const db = new CodePulseDatabase(':memory:');
  try {
    const e1 = db.recordPolicyOverride({
      repoId: 'r1',
      findingId: 'f1',
      actor: 'alice@acme.com',
      actorRole: 'security_lead',
      ruleId: 'CP-SQL-001',
      reason: 'Compensating WAF control verified in ticket SEC-14'
    });
    const e2 = db.recordPolicyOverride({
      repoId: 'r1',
      findingId: 'f2',
      actor: 'bob@acme.com',
      actorRole: 'admin',
      ruleId: 'CP-SECRET-001',
      reason: 'Example unit test fixture verified'
    });
    assert.equal(e1.seq, 1);
    assert.equal(e2.seq, 2);
    assert.equal(e2.prevHash, e1.entryHash);
    assert.equal(db.verifyOverrideAuditLogIntegrity().valid, true);

    assert.throws(() => {
      db.db.prepare('DELETE FROM policy_override_audit_log WHERE id = ?').run(e1.id);
    }, /immutable/i);
    assert.throws(() => {
      db.db.prepare('UPDATE policy_override_audit_log SET reason = ? WHERE id = ?').run('tampered', e1.id);
    }, /immutable/i);
  } finally {
    db.close();
  }
});

test('CP7 CODEPULSE_OFFLINE=1 fails closed across AI client, SSRF fetcher, telemetry & Pre-Warmer', async () => {
  const prevOffline = process.env.CODEPULSE_OFFLINE;
  process.env.CODEPULSE_OFFLINE = '1';
  try {
    const cfg = resolveAiConfigFromEnv({ provider: 'openai', apiKey: 'sk-test-12345678901234567890' });
    assert.equal(cfg.airGapMode, true);
    const client = new ByokAiClient(cfg);
    await assert.rejects(() => client.complete({ systemPrompt: 'hi', userPrompt: 'test' }), /Air-Gap|OFFLINE/i);

    await assert.rejects(() => safeFetchWithSsrfPinning('https://example.com/health'), /OFFLINE|Air-Gap/i);

    const prewarmRes = await prewarmDefaultEmbeddingsModel();
    assert.equal(prewarmRes.status, 'skipped_offline');
  } finally {
    if (prevOffline === undefined) delete process.env.CODEPULSE_OFFLINE;
    else process.env.CODEPULSE_OFFLINE = prevOffline;
  }
});

test('CP7 HTTP Range resume downloader verifies SHA-256 and importAirGapBundle rejects zip-slip & extracts cleanly', async () => {
  const prevOffline = process.env.CODEPULSE_OFFLINE;
  const prevAirGap = process.env.CODEPULSE_AIR_GAP;
  delete process.env.CODEPULSE_OFFLINE;
  delete process.env.CODEPULSE_AIR_GAP;

  const tmpCache = await fs.mkdtemp(path.join(os.tmpdir(), 'cp7-hf-'));
  try {
    const payload = Buffer.from('0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 'utf8');
    const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

    // Seed partial file (first 16 bytes) and verify `Range: bytes=16-` resumes seamlessly
    const modelFileAbs = path.join(tmpCache, 'Xenova/all-MiniLM-L6-v2', 'onnx/model_quantized.onnx');
    await fs.mkdir(path.dirname(modelFileAbs), { recursive: true });
    await fs.writeFile(`${modelFileAbs}.part`, payload.subarray(0, 16));

    let seenRange = '';
    const res = await downloadModelFileWithResume({
      modelId: 'Xenova/all-MiniLM-L6-v2',
      filename: 'onnx/model_quantized.onnx',
      cacheDir: tmpCache,
      expectedSha256: expectedSha,
      directUrl: 'https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/onnx/model_quantized.onnx',
      fetchImpl: (async (_url: string, init?: RequestInit) => {
        seenRange = String((init?.headers as Record<string, string> | undefined)?.Range ?? '');
        const slice = payload.subarray(16);
        return new Response(slice, {
          status: 206,
          headers: { 'content-length': String(slice.byteLength) }
        });
      }) as typeof fetch
    });

    assert.equal(seenRange, 'bytes=16-');
    assert.equal(res.status, 'completed');
    assert.equal(res.sha256, expectedSha);
    assert.deepEqual(await fs.readFile(modelFileAbs), payload);

    // Import Air-Gap Bundle (.zip) with SHA256 manifest verification
    const modelBytes = strToU8('airgap-onnx-weights');
    const modelSha = crypto.createHash('sha256').update(modelBytes).digest('hex');
    const validZip = zipSync({
      'manifest.json': strToU8(JSON.stringify({ version: '3.4.0', files: { 'Xenova/all-MiniLM-L6-v2/config.json': modelSha } })),
      'Xenova/all-MiniLM-L6-v2/config.json': modelBytes
    });
    const impDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cp7-airgap-'));
    try {
      const imp = await importAirGapBundle(validZip, impDir);
      assert.equal(imp.extractedFilesCount, 2);
      assert.equal(imp.verifiedChecksumsCount, 1);
      assert.equal(imp.manifestVersion, '3.4.0');

      const slipZip = zipSync({ '../evil.txt': strToU8('pwn') });
      await assert.rejects(() => importAirGapBundle(slipZip, impDir), /Unsafe zip entry/i);
    } finally {
      await fs.rm(impDir, { recursive: true, force: true }).catch(() => undefined);
    }
  } finally {
    if (prevOffline !== undefined) process.env.CODEPULSE_OFFLINE = prevOffline;
    if (prevAirGap !== undefined) process.env.CODEPULSE_AIR_GAP = prevAirGap;
    await fs.rm(tmpCache, { recursive: true, force: true }).catch(() => undefined);
  }
});
