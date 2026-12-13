import crypto from 'node:crypto';
import type { ReviewOutput } from './types/review.js';

export type CoreCapability =
  | 'local_ui'
  | 'docker_server'
  | 'byok_single_key'
  | 'tree_sitter_ast'
  | 'blast_radius'
  | 'sast_rdformat'
  | 'debate_review'
  | 'adversarial_review'
  | 'local_diff_review'
  | 'pr_review'
  | 'main_branch_scan'
  | 'project_docs_generator'
  | 'worktree_autofix'
  | 'markdown_autosave'
  | 'mcp_closed_loop'
  | 'github_poller'
  | 'github_app'
  | 'community_rule_packs';

export type EnterpriseExtensionCapability =
  | 'enterprise_sso_saml'
  | 'enterprise_scim_rbac'
  | 'enterprise_compliance_packs'
  | 'enterprise_multi_tenant_audit';

export type AnyCapability = CoreCapability | EnterpriseExtensionCapability;

export type TeamRole = 'admin' | 'security_lead' | 'reviewer' | 'viewer';
export type TeamRbacAction =
  | 'manage_license'
  | 'waive_policy'
  | 'export_compliance'
  | 'run_scan'
  | 'autofix'
  | 'view';

const ROLE_ACTIONS: Record<TeamRole, ReadonlySet<TeamRbacAction>> = {
  admin: new Set(['manage_license', 'waive_policy', 'export_compliance', 'run_scan', 'autofix', 'view']),
  security_lead: new Set(['waive_policy', 'export_compliance', 'run_scan', 'autofix', 'view']),
  reviewer: new Set(['run_scan', 'autofix', 'view']),
  viewer: new Set(['view'])
};

export function hasTeamRbacPermission(roles: string[], action: TeamRbacAction): boolean {
  for (const raw of roles) {
    const clean = raw.trim().toLowerCase() as TeamRole;
    if (ROLE_ACTIONS[clean]?.has(action)) return true;
  }
  return false;
}

export const FREE_CORE_CAPABILITIES: readonly CoreCapability[] = [
  'local_ui',
  'docker_server',
  'byok_single_key',
  'tree_sitter_ast',
  'blast_radius',
  'sast_rdformat',
  'debate_review',
  'adversarial_review',
  'local_diff_review',
  'pr_review',
  'main_branch_scan',
  'project_docs_generator',
  'worktree_autofix',
  'markdown_autosave',
  'mcp_closed_loop',
  'github_poller',
  'github_app',
  'community_rule_packs'
] as const;

export const ENTERPRISE_CAPABILITIES: readonly EnterpriseExtensionCapability[] = [
  'enterprise_sso_saml',
  'enterprise_scim_rbac',
  'enterprise_compliance_packs',
  'enterprise_multi_tenant_audit'
] as const;

/**
 * Default CodePulse Ed25519 SPKI public key used for offline commercial license verification.
 * Self-hosted deployments may override via `CODEPULSE_LICENSE_PUBLIC_KEY`.
 */
export const DEFAULT_CODEPULSE_LICENSE_PUBLIC_SPKI = [
  '-----BEGIN PUBLIC KEY-----',
  'MCowBQYDK2VwAyEAuV0Y8M5zQx9F5M1lQ2M3j0s6N2mQx5L3w2hR2lZ3w8E=',
  '-----END PUBLIC KEY-----'
].join('\n');

export interface EntitlementContext {
  edition: 'community-agpl' | 'commercial-enterprise';
  licenseKeyPresent: boolean;
  orgId?: string;
  seats?: number;
  expiresAt?: string;
  licenseError?: string;
  enabledEnterpriseCapabilities: Set<EnterpriseExtensionCapability>;
}

export interface VerifiedLicensePayload {
  valid: boolean;
  orgId?: string;
  seats?: number;
  expiresAt?: string;
  capabilities: EnterpriseExtensionCapability[];
  error?: string;
}

/**
 * Generate a fresh Ed25519 keypair (`EdDSA`) for signing & offline verification of licenses.
 */
export async function generateEd25519LicenseKeyPair(): Promise<{ publicKeyPem: string; privateKeyPem: string }> {
  const jose = await import('jose');
  const { publicKey, privateKey } = await jose.generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
  return {
    publicKeyPem: await jose.exportSPKI(publicKey),
    privateKeyPem: await jose.exportPKCS8(privateKey)
  };
}

/**
 * Sign a CodePulse Enterprise Team license JWT using Ed25519 (`EdDSA`).
 */
export async function signEnterpriseLicenseToken(options: {
  privateKeyPem: string;
  orgId: string;
  seats: number;
  capabilities?: EnterpriseExtensionCapability[];
  expiresInSeconds?: number;
}): Promise<string> {
  const jose = await import('jose');
  const priv = await jose.importPKCS8(options.privateKeyPem, 'EdDSA');
  const expSec = typeof options.expiresInSeconds === 'number' && Number.isFinite(options.expiresInSeconds)
    ? options.expiresInSeconds
    : 365 * 86_400;
  return await new jose.SignJWT({
    orgId: options.orgId,
    seats: options.seats,
    capabilities: options.capabilities ?? [...ENTERPRISE_CAPABILITIES]
  })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
    .setIssuer('codepulse-oss')
    .setSubject(options.orgId)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + expSec)
    .sign(priv);
}

/**
 * Offline Ed25519 signature verification via `jose` (`EdDSA`).
 * Gracefully falls back cleanly with `{ valid: false, error }` if expired or tampered.
 */
export async function verifyEnterpriseLicenseToken(
  token: string,
  publicKeyPem?: string
): Promise<VerifiedLicensePayload> {
  const clean = token.trim();
  if (!clean) {
    return { valid: false, capabilities: [], error: 'Empty license token' };
  }
  try {
    const jose = await import('jose');
    const pem = (publicKeyPem ?? process.env.CODEPULSE_LICENSE_PUBLIC_KEY ?? DEFAULT_CODEPULSE_LICENSE_PUBLIC_SPKI).trim();
    const pub = await jose.importSPKI(pem, 'EdDSA');
    const { payload } = await jose.jwtVerify(clean, pub, {
      algorithms: ['EdDSA'],
      issuer: 'codepulse-oss'
    });
    const rawCaps = Array.isArray(payload.capabilities) ? payload.capabilities : [];
    const caps = rawCaps.filter((c): c is EnterpriseExtensionCapability =>
      (ENTERPRISE_CAPABILITIES as readonly string[]).includes(String(c))
    );
    return {
      valid: true,
      orgId: typeof payload.orgId === 'string' ? payload.orgId : typeof payload.sub === 'string' ? payload.sub : undefined,
      seats: typeof payload.seats === 'number' ? payload.seats : undefined,
      expiresAt: typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined,
      capabilities: caps
    };
  } catch (err) {
    return {
      valid: false,
      capabilities: [],
      error: (err as Error).message
    };
  }
}

export interface AuthPrincipal {
  subject: string;
  roles: string[];
  tenantId?: string;
}

export interface AuthAdapter {
  readonly name: string;
  authenticate(authHeader: string | undefined, headers?: Record<string, string | string[] | undefined>): Promise<AuthPrincipal | null>;
}

export class LocalTokenAuthAdapter implements AuthAdapter {
  public readonly name = 'local-token';
  constructor(private readonly expectedToken?: string) {}

  async authenticate(authHeader: string | undefined): Promise<AuthPrincipal | null> {
    if (!this.expectedToken) {
      return { subject: 'local-user', roles: ['admin'] };
    }
    const token = (authHeader ?? '').replace(/^Bearer\s+/i, '').trim();
    const expectedHash = crypto.createHash('sha256').update(this.expectedToken).digest();
    const tokenHash = crypto.createHash('sha256').update(token).digest();
    if (!crypto.timingSafeEqual(tokenHash, expectedHash)) return null;
    return { subject: 'api-token-user', roles: ['admin'] };
  }
}

/**
 * Enterprise OIDC / SAML JWT Auth Adapter verified offline against a configured JWKS / PEM public key.
 */
export class OidcJwtAuthAdapter implements AuthAdapter {
  public readonly name = 'enterprise-oidc-jwt';
  constructor(
    private readonly options: {
      publicKeyPem: string;
      issuer?: string;
      audience?: string;
    }
  ) {}

  async authenticate(authHeader: string | undefined): Promise<AuthPrincipal | null> {
    const token = (authHeader ?? '').replace(/^Bearer\s+/i, '').trim();
    if (!token) return null;
    try {
      const jose = await import('jose');
      const pub = await jose.importSPKI(this.options.publicKeyPem, 'EdDSA');
      const { payload } = await jose.jwtVerify(token, pub, {
        ...(this.options.issuer ? { issuer: this.options.issuer } : {}),
        ...(this.options.audience ? { audience: this.options.audience } : {})
      });
      const roles = Array.isArray(payload.roles)
        ? payload.roles.map((r) => String(r).toLowerCase())
        : typeof payload.role === 'string'
          ? [payload.role.toLowerCase()]
          : ['viewer'];
      return {
        subject: typeof payload.sub === 'string' ? payload.sub : 'sso-user',
        roles,
        ...(typeof payload.orgId === 'string' ? { tenantId: payload.orgId } : {})
      };
    } catch {
      return null;
    }
  }
}

export interface OrgAuditEvent {
  timestamp: string;
  orgId?: string;
  repoId: string;
  jobId: string;
  action: string;
  verdict?: string;
  blockersCount?: number;
}

export interface TelemetrySink {
  readonly name: string;
  emitAuditEvent(event: OrgAuditEvent): Promise<void>;
  exportReport?(output: ReviewOutput, metadata: Record<string, string>): Promise<void>;
}

export class EntitlementRegistry {
  private authAdapter: AuthAdapter = new LocalTokenAuthAdapter(process.env.CODEPULSE_AUTH_TOKEN || undefined);
  private readonly telemetrySinks: TelemetrySink[] = [];
  private readonly enterpriseCapabilities = new Set<EnterpriseExtensionCapability>();
  private edition: EntitlementContext['edition'] = 'community-agpl';
  private orgId: string | undefined;
  private seats: number | undefined;
  private expiresAt: string | undefined;
  private licenseError: string | undefined;

  /**
   * Core capabilities are ALWAYS enabled and can never be gated or paywalled.
   */
  isAllowed(capability: AnyCapability): boolean {
    if ((FREE_CORE_CAPABILITIES as readonly string[]).includes(capability)) {
      return true;
    }
    return this.enterpriseCapabilities.has(capability as EnterpriseExtensionCapability);
  }

  enableEnterprisePack(capabilities: EnterpriseExtensionCapability[]): void {
    this.edition = 'commercial-enterprise';
    for (const cap of capabilities) {
      this.enterpriseCapabilities.add(cap);
    }
  }

  async applyLicenseToken(token: string | undefined, publicKeyPem?: string): Promise<VerifiedLicensePayload> {
    if (!token || !token.trim()) {
      this.resetToCommunity();
      return { valid: false, capabilities: [], error: 'No license key configured' };
    }
    const res = await verifyEnterpriseLicenseToken(token, publicKeyPem);
    if (!res.valid) {
      this.resetToCommunity(res.error);
      return res;
    }
    this.edition = 'commercial-enterprise';
    this.orgId = res.orgId;
    this.seats = res.seats;
    this.expiresAt = res.expiresAt;
    this.licenseError = undefined;
    this.enterpriseCapabilities.clear();
    for (const cap of res.capabilities) {
      this.enterpriseCapabilities.add(cap);
    }
    return res;
  }

  resetToCommunity(error?: string): void {
    this.edition = 'community-agpl';
    this.orgId = undefined;
    this.seats = undefined;
    this.expiresAt = undefined;
    this.licenseError = error;
    this.enterpriseCapabilities.clear();
  }

  getContext(): EntitlementContext {
    return {
      edition: this.edition,
      licenseKeyPresent: this.edition === 'commercial-enterprise',
      ...(this.orgId ? { orgId: this.orgId } : {}),
      ...(this.seats !== undefined ? { seats: this.seats } : {}),
      ...(this.expiresAt ? { expiresAt: this.expiresAt } : {}),
      ...(this.licenseError ? { licenseError: this.licenseError } : {}),
      enabledEnterpriseCapabilities: new Set(this.enterpriseCapabilities)
    };
  }

  registerAuthAdapter(adapter: AuthAdapter): void {
    this.authAdapter = adapter;
  }

  getAuthAdapter(): AuthAdapter {
    return this.authAdapter;
  }

  registerTelemetrySink(sink: TelemetrySink): void {
    this.telemetrySinks.push(sink);
  }

  async publishAuditEvent(event: OrgAuditEvent): Promise<void> {
    for (const sink of this.telemetrySinks) {
      await sink.emitAuditEvent(event).catch(() => undefined);
    }
  }
}

export const defaultEntitlements = new EntitlementRegistry();
