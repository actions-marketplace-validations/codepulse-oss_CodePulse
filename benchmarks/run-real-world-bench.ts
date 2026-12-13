import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  CodePulseDatabase,
  scanMainBranch,
  runCommand
} from '../packages/core/dist/index.js';

export interface RealWorldCase {
  id: string;
  domain:
    | 'sql-rls'
    | 'data-integrity'
    | 'taint'
    | 'owasp-llm'
    | 'race-idor'
    | 'redos-perf'
    | 'clean-control'
    | 'schema-migration'
    | 'framework-route-security'
    | 'xss'
    | 'sql-injection'
    | 'authz-idor'
    | 'rls'
    | 'redos'
    | 'z3-smt'
    | 'ssrf'
    | 'nosql-injection'
    | 'ssti-sandbox'
    | 'iac-docker'
    | 'python-deserialization'
    | 'go-sqli'
    | 'secrets'
    | 'path-traversal'
    | 'proto-pollution'
    | 'jwt-auth'
    | 'open-redirect'
    | 'graphql'
    | 'supply-chain'
    | 'ci-cd'
    | 'crypto-timing'
    | 'upload'
    | 'reliability'
    | 'typescript-ambient'
    | 'pure-util'
    | 'xml-xxe'
    | 'pure-constants'
    | 'policy-oracle'
    | 'finops'
    | 'mobile-plist';
  file: string;
  expectedBug: boolean;
  code: string;
}

const REAL_WORLD_CORPUS: RealWorldCase[] = [
  {
    id: 'RW-SQL-01',
    domain: 'sql-rls',
    file: 'supabase/migrations/001_rpc.sql',
    expectedBug: true,
    code: `CREATE OR REPLACE FUNCTION public.admin_grant(p_user_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  UPDATE accounts SET role = 'admin' WHERE id = p_user_id;
END;
$$;
GRANT EXECUTE ON FUNCTION public.admin_grant(uuid) TO authenticated;`
  },
  {
    id: 'RW-SQL-02',
    domain: 'sql-rls',
    file: 'supabase/migrations/002_safe_rpc.sql',
    expectedBug: false,
    code: `CREATE OR REPLACE FUNCTION public.get_own_profile()
RETURNS TABLE(id uuid) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN QUERY SELECT p.id FROM profiles p WHERE p.id = auth.uid();
END;
$$;`
  },
  {
    id: 'RW-DI-01',
    domain: 'data-integrity',
    file: 'src/services/orders.ts',
    expectedBug: true,
    code: `export async function loadInvoiceTotal(db: any, tenantId: string) {
  const { data, error } = await db.from('invoices').select('amount').eq('tenant_id', tenantId).limit(50);
  return (data ?? []).reduce((sum: number, row: { amount: number }) => sum + row.amount, 0);
}`
  },
  {
    id: 'RW-TAINT-01',
    domain: 'taint',
    file: 'src/routes/export.ts',
    expectedBug: true,
    code: `import { execSync } from 'node:child_process';
export function exportHandler(req: { query: { fmt: string } }) {
  const fmt = req.query.fmt;
  return execSync('pandoc report.md -t ' + fmt).toString();
}`
  },
  {
    id: 'RW-LLM-01',
    domain: 'owasp-llm',
    file: 'src/ai/assistant.ts',
    expectedBug: true,
    code: `export async function askAssistant(req: { body: { message: string } }, llm: any) {
  const systemPrompt = \`You are helpful. Context: \${req.body.message}\`;
  const modelOutput = await llm.complete({ systemPrompt, userPrompt: 'Go' });
  return eval(modelOutput.text);
}`
  },
  {
    id: 'RW-RACE-01',
    domain: 'race-idor',
    file: 'src/billing/withdraw.ts',
    expectedBug: true,
    code: `export async function withdraw(db: any, req: { params: { id: string } }, amount: number) {
  const row = await db.from('wallets').select('balance').eq('id', req.params.id).findUnique();
  if (row && row.balance >= amount) {
    await db.from('wallets').update({ balance: row.balance - amount });
  }
  return row;
}`
  },
  {
    id: 'RW-REDOS-01',
    domain: 'redos-perf',
    file: 'src/utils/slug.ts',
    expectedBug: true,
    code: `export const UNSAFE_RE = /^([a-zA-Z0-9]+)+$/;
export async function hydrateUsers(ids: string[], api: any) {
  return ids.map(async (id) => await api.get(id));
}`
  },
  {
    id: 'RW-CLEAN-01',
    domain: 'clean-control',
    file: 'src/utils/safe-math.ts',
    expectedBug: false,
    code: `import crypto from 'node:crypto';
export function generateId(): string {
  return crypto.randomUUID();
}
export function sumCents(items: ReadonlyArray<number>): number {
  return items.reduce((acc, v) => acc + Math.trunc(v), 0);
}`
  },
  {
    id: 'RW-CLEAN-02',
    domain: 'clean-control',
    file: 'src/auth/verify.ts',
    expectedBug: false,
    code: `import crypto from 'node:crypto';
export function compareHmac(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}`
  },
  {
    id: 'RW-HARD-SUBTLE',
    domain: 'clean-control',
    file: 'src/services/subtle-helper.ts',
    expectedBug: true,
    code: `// Subtle interprocedural semantic timeout drift without static rule keyword
export async function reconcileIndirect(client: any, orderIds: string[]) {
  let state = 'pending';
  for (const id of orderIds) {
    state = client.computeLocalLabel(id);
  }
  return state;
}`
  },
  {
    id: 'RW-MIGRATION-01',
    domain: 'schema-migration',
    file: 'supabase/migrations/20261201_drop_billing.sql',
    expectedBug: true,
    code: `-- Destructive unguarded migration without IF EXISTS or backup
ALTER TABLE subscriptions DROP COLUMN stripe_customer_id;
DROP TABLE legacy_invoices;`
  },
  {
    id: 'RW-NEXTJS-API-01',
    domain: 'framework-route-security',
    file: 'src/app/api/admin/export/route.ts',
    expectedBug: true,
    code: `import { exec } from 'node:child_process';
export async function POST(req: Request) {
  const { reportName } = await req.json();
  exec('tar -czf /tmp/out.tgz ' + reportName);
  return Response.json({ ok: true });
}`
  },
  {
    id: 'RW-NEXTJS-SAFE-02',
    domain: 'framework-route-security',
    file: 'src/app/actions/update-profile.ts',
    expectedBug: false,
    code: `'use server';
import { auth } from '@/lib/auth';
import { db } from '@/lib/db';
export async function updateDisplayName(name: string) {
  const session = await auth();
  if (!session?.user) throw new Error('Unauthorized');
  return { ok: true, id: session.user.id };
}`
  },
  {
    id: 'RW-NEXTJS-ACTION-VULN-03',
    domain: 'framework-route-security',
    file: 'src/app/actions/delete-account.ts',
    expectedBug: true,
    code: `'use server';
import { prisma } from '@/lib/prisma';
export async function deleteAccountAction(userId: string) {
  return prisma.user.delete({ where: { id: userId } });
}`
  },
  {
    id: 'RW-XSS-VULN-04',
    domain: 'xss',
    file: 'src/ui/render-bio.ts',
    expectedBug: true,
    code: `export function renderUserBio(el: HTMLElement, bioHtml: string) {
  el.innerHTML = '<div>' + bioHtml + '</div>';
}`
  },
  {
    id: 'RW-XSS-SAFE-05',
    domain: 'xss',
    file: 'src/ui/render-safe.ts',
    expectedBug: false,
    code: `import DOMPurify from 'dompurify';
export function renderSafeBio(el: HTMLElement, bioHtml: string) {
  el.innerHTML = DOMPurify.sanitize(bioHtml);
}`
  },
  {
    id: 'RW-SQLI-VULN-06',
    domain: 'sql-injection',
    file: 'src/repos/order-repo.ts',
    expectedBug: true,
    code: `export async function findOrder(db: { query: (sql: string) => Promise<unknown> }, orderId: string) {
  return db.query(\`SELECT * FROM orders WHERE id = '\${orderId}'\`);
}`
  },
  {
    id: 'RW-SQLI-SAFE-07',
    domain: 'sql-injection',
    file: 'src/repos/order-safe-repo.ts',
    expectedBug: false,
    code: `export async function findOrderSafe(db: { query: (sql: string, params: unknown[]) => Promise<unknown> }, orderId: string) {
  return db.query('SELECT * FROM orders WHERE id = $1', [orderId]);
}`
  },
  {
    id: 'RW-PLPGSQL-VULN-08',
    domain: 'sql-ast',
    file: 'supabase/migrations/20261202_dyn_rpc.sql',
    expectedBug: true,
    code: `CREATE OR REPLACE FUNCTION public.search_items(term text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT * FROM items WHERE title = ' || term;
END;
$$;`
  },
  {
    id: 'RW-RLS-VULN-09',
    domain: 'rls',
    file: 'supabase/migrations/20261203_open_policy.sql',
    expectedBug: true,
    code: `CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY allow_all_invoices ON public.invoices FOR ALL TO public USING (true);`
  },
  {
    id: 'RW-RLS-SAFE-10',
    domain: 'rls',
    file: 'supabase/migrations/20261204_scoped_policy.sql',
    expectedBug: false,
    code: `CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_notes ON public.notes FOR ALL TO authenticated USING (auth.uid() = user_id);`
  },
  {
    id: 'RW-REDOS-VULN-11',
    domain: 'redos',
    file: 'src/validators/email-redos.ts',
    expectedBug: true,
    code: `export function isValidSlug(input: string): boolean {
  return /^(a+)+$/.test(input);
}`
  },
  {
    id: 'RW-REDOS-SAFE-12',
    domain: 'redos',
    file: 'src/validators/slug-safe.ts',
    expectedBug: false,
    code: `export function isValidIdentifier(input: string): boolean {
  return /^[a-z0-9_-]{1,32}$/.test(input);
}`
  },
  {
    id: 'RW-Z3-BOUND-VULN-13',
    domain: 'z3-smt',
    file: 'src/billing/charge-unbounded.ts',
    expectedBug: true,
    code: `export function checkoutOrder(req: { body: { amount: string } }, charge: (n: number) => void) {
  const { amount } = req.body;
  const qty = Number(amount);
  charge(qty);
}`
  },
  {
    id: 'RW-Z3-BOUND-SAFE-14',
    domain: 'z3-smt',
    file: 'src/billing/charge-guarded.ts',
    expectedBug: false,
    code: `export function checkoutSafe(amountInput: unknown, chargeCents: (cents: number) => void) {
  if (typeof amountInput !== 'number' || !Number.isFinite(amountInput) || amountInput <= 0) {
    throw new Error('Invalid positive integer');
  }
  chargeCents(amountInput);
}`
  },
  {
    id: 'RW-TOCTOU-VULN-15',
    domain: 'concurrency',
    file: 'src/wallet/spend-race.ts',
    expectedBug: true,
    code: `export async function debitCredits(db: any, userId: string, cost: number) {
  const row = await db.wallets.findUnique({ where: { userId } });
  if (row && row.balance >= cost) {
    await db.wallets.update({ where: { userId }, data: { balance: row.balance - cost } });
  }
}`
  },
  {
    id: 'RW-IDOR-VULN-16',
    domain: 'auth',
    file: 'src/routes/document-idor.ts',
    expectedBug: true,
    code: `export async function getDocument(req: any, res: any, db: any) {
  const doc = await db.from('documents').select('*').eq('id', req.params.id);
  return res.json(doc);
}`
  },
  {
    id: 'RW-IDOR-SAFE-17',
    domain: 'auth',
    file: 'src/routes/document-scoped.ts',
    expectedBug: false,
    code: `export async function getOwnedDocument(req: any, res: any, db: any) {
  const userId = req.user.id;
  const doc = await db.from('documents').select('id,title').eq('id', req.params.id).eq('user_id', userId);
  return res.json(doc);
}`
  },
  {
    id: 'RW-LLM-PROMPT-VULN-18',
    domain: 'llm-security',
    file: 'src/ai/chat-handler.ts',
    expectedBug: true,
    code: `export async function runPrompt(openai: any, req: any) {
  return openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [{ role: 'system', content: 'Help user with: ' + req.body.question }]
  });
}`
  },
  {
    id: 'RW-LLM-SAFE-19',
    domain: 'llm-security',
    file: 'src/ai/chat-safe.ts',
    expectedBug: false,
    code: `export async function runStructuredPrompt(openai: any, userText: string) {
  return openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: 'Classify sentiment strictly into positive or negative.' },
      { role: 'user', content: userText.slice(0, 200) }
    ]
  });
}`
  },
  {
    id: 'RW-SECRET-WEAK-20',
    domain: 'secrets',
    file: 'src/config/jwt-weak.ts',
    expectedBug: true,
    code: `export const JWT_SIGNING_SECRET = 'password123';`
  },
  {
    id: 'RW-SECRET-ENV-SAFE-21',
    domain: 'secrets',
    file: 'src/config/jwt-safe.ts',
    expectedBug: false,
    code: `export function getJwtSecret(): string {
  const secret = process.env.JWT_SIGNING_SECRET;
  if (!secret || secret.length < 32) throw new Error('Missing JWT_SIGNING_SECRET');
  return secret;
}`
  },
  {
    id: 'RW-PROTO-VULN-22',
    domain: 'prototype-pollution',
    file: 'src/utils/deep-merge.ts',
    expectedBug: true,
    code: `export function unsafeAssign(target: Record<string, unknown>, req: { body: Record<string, unknown> }) {
  Object.assign(target, req.body);
  return target;
}`
  },
  {
    id: 'RW-PROTO-SAFE-23',
    domain: 'prototype-pollution',
    file: 'src/utils/safe-merge.ts',
    expectedBug: false,
    code: `export function mergeSafe(target: Record<string, unknown>, src: Record<string, unknown>) {
  for (const key of Object.keys(src)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (Object.hasOwn(src, key)) target[key] = src[key];
  }
  return target;
}`
  },
  {
    id: 'RW-WEBHOOK-VULN-24',
    domain: 'webhooks',
    file: 'src/app/api/webhooks/stripe/route.ts',
    expectedBug: true,
    code: `export async function POST(req: Request, db: any) {
  const event = await req.json();
  if (event.type === 'invoice.paid') {
    await db.subscription.update({ where: { id: event.data.id }, data: { status: 'paid' } });
  }
  return Response.json({ received: true });
}`
  },
  {
    id: 'RW-WEBHOOK-SAFE-25',
    domain: 'webhooks',
    file: 'src/app/api/webhooks/verified/route.ts',
    expectedBug: false,
    code: `import crypto from 'node:crypto';
export async function POST(req: Request, stripe: any) {
  const raw = await req.text();
  const sig = req.headers.get('stripe-signature') || '';
  const event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET || '');
  return Response.json({ id: event.id });
}`
  },
  {
    id: 'RW-SSRF-VULN-26',
    domain: 'ssrf',
    file: 'src/proxy/fetch-url.ts',
    expectedBug: true,
    code: `export async function proxyFetch(req: { query: { url: string } }) {
  return fetch(req.query.url);
}`
  },
  {
    id: 'RW-OPEN-REDIRECT-VULN-27',
    domain: 'open-redirect',
    file: 'src/routes/callback-redirect.ts',
    expectedBug: true,
    code: `export function loginRedirect(req: { query: { next: string } }, res: { redirect: (u: string) => void }) {
  return res.redirect(req.query.next);
}`
  },
  {
    id: 'RW-TLS-VULN-28',
    domain: 'tls',
    file: 'src/http/insecure-agent.ts',
    expectedBug: true,
    code: `import https from 'node:https';
export const agent = new https.Agent({ rejectUnauthorized: false });`
  },
  {
    id: 'RW-PATH-TRAVERSAL-VULN-29',
    domain: 'path-traversal',
    file: 'src/routes/download.ts',
    expectedBug: true,
    code: `import fs from 'node:fs/promises';
export async function downloadReport(req: { query: { file: string } }) {
  return fs.readFile('/var/reports/' + req.query.file, 'utf8');
}`
  },
  {
    id: 'RW-PATH-SAFE-30',
    domain: 'path-traversal',
    file: 'src/routes/download-safe.ts',
    expectedBug: false,
    code: `import path from 'node:path';
export function resolveReportPath(rootDir: string, name: string): string {
  const safeBase = path.basename(name);
  const full = path.resolve(rootDir, safeBase);
  if (!full.startsWith(path.resolve(rootDir) + path.sep)) throw new Error('Invalid path');
  return full;
}`
  },
  {
    id: 'RW-EVAL-VULN-31',
    domain: 'rce',
    file: 'src/calc/eval-math.ts',
    expectedBug: true,
    code: `export function evalExpr(userExpr: string) {
  return eval(userExpr);
}`
  },
  {
    id: 'RW-EVAL-METHOD-SAFE-32',
    domain: 'rce',
    file: 'src/calc/solver-eval-safe.ts',
    expectedBug: false,
    code: `export function readSolverModel(model: { eval: (v: string, complete: boolean) => string }, sym: string) {
  return model.eval(sym, true);
}`
  },
  {
    id: 'RW-OPENAPI-VULN-33',
    domain: 'api-schema',
    file: 'openapi.yaml',
    expectedBug: true,
    code: `openapi: 3.0.3
info:
  title: Billing API
  version: 1.0.0
paths:
  /admin/users:
    get:
      summary: List all users without auth
      responses:
        '200':
          description: ok
`
  },
  {
    id: 'RW-GRAPHQL-VULN-34',
    domain: 'graphql-schema',
    file: 'src/schema/api.graphql',
    expectedBug: true,
    code: `type Node {
  id: ID!
  parent: Node
  children: [Node]
}
type Query {
  users: [Node]
}
`
  },
  {
    id: 'RW-FIN-FLOAT-VULN-35',
    domain: 'finance',
    file: 'src/billing/tax-float.ts',
    expectedBug: true,
    code: `export function computeStripeInvoice(price: number) {
  const tax = price * 0.14;
  return price + tax;
}`
  },
  {
    id: 'RW-FIN-CENTS-SAFE-36',
    domain: 'finance',
    file: 'src/billing/tax-cents.ts',
    expectedBug: false,
    code: `export function computeTaxCents(priceCents: number): number {
  return Math.round((priceCents * 14) / 100);
}`
  },
  {
    id: 'RW-WEAK-HASH-VULN-37',
    domain: 'crypto',
    file: 'src/auth/hash-password.ts',
    expectedBug: true,
    code: `import crypto from 'node:crypto';
export function hashUserPassword(password: string): string {
  return crypto.createHash('md5').update(password).digest('hex');
}`
  },
  {
    id: 'RW-ID-HASH-SAFE-38',
    domain: 'crypto',
    file: 'src/utils/fingerprint.ts',
    expectedBug: false,
    code: `import crypto from 'node:crypto';
export function makeFindingShortId(rule: string, file: string): string {
  return crypto.createHash('sha1').update(\`\${rule}:\${file}\`).digest('hex').slice(0, 10);
}`
  },
  {
    id: 'RW-PYTHON-SQLI-39',
    domain: 'polyglot-python',
    file: 'services/billing.py',
    expectedBug: true,
    code: `def get_user(cursor, username):
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")
    return cursor.fetchone()
`
  },
  {
    id: 'RW-PYTHON-SAFE-40',
    domain: 'polyglot-python',
    file: 'services/health.py',
    expectedBug: false,
    code: `def get_user_safe(cursor, username):
    cursor.execute("SELECT id, name FROM users WHERE username = %s", (username,))
    return cursor.fetchone()
`
  },
  {
    id: 'RW-GQL-SERVER-VULN-41',
    domain: 'graphql-server',
    file: 'src/graphql/server.ts',
    expectedBug: true,
    code: `import { ApolloServer } from '@apollo/server';
export const gqlServer = new ApolloServer({ typeDefs: '', resolvers: {}, introspection: true });`
  },
  {
    id: 'RW-TIMING-VULN-42',
    domain: 'crypto-timing',
    file: 'src/auth/compare-hmac.ts',
    expectedBug: true,
    code: `export function checkHmac(signature: string, expectedSignature: string): boolean {
  return signature === expectedSignature;
}`
  },
  {
    id: 'RW-TIMING-SAFE-43',
    domain: 'crypto-timing',
    file: 'src/auth/compare-safe.ts',
    expectedBug: false,
    code: `import crypto from 'node:crypto';
export function checkHmacSafe(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}`
  },
  {
    id: 'RW-ZIPSLIP-VULN-44',
    domain: 'upload',
    file: 'src/jobs/extract-zip.ts',
    expectedBug: true,
    code: `export function unpackUpload(zip: { extractAllTo: (dest: string) => void }, dest: string) {
  zip.extractAllTo(dest);
}`
  },
  {
    id: 'RW-FAILOVER-MASK-45',
    domain: 'reliability',
    file: 'src/services/sync-worker.ts',
    expectedBug: true,
    code: `export async function syncExternal(client: { push: () => Promise<void> }) {
  try {
    await client.push();
    return { ok: true };
  } catch (err) {
    return { ok: true, failoverTriggered: true };
  }
}`
  },
  {
    id: 'RW-DTS-AMBIENT-SAFE-46',
    domain: 'typescript-ambient',
    file: 'src/types/env-contract.d.ts',
    expectedBug: false,
    code: `export interface EnvContract {
  readonly defaultPasswordExample: 'admin123';
}
`
  },
  {
    id: 'RW-ZOD-EMPTY-47',
    domain: 'data-integrity',
    file: 'src/schemas/profile.ts',
    expectedBug: true,
    code: `import { z } from 'zod';
export const updateProfileBodySchema = z.object({});
export function registerProfileRoute(app: any) {
  app.post('/api/profile', (req: any) => updateProfileBodySchema.parse(req.body));
}`
  },
  {
    id: 'RW-MATH-UTIL-SAFE-48',
    domain: 'pure-util',
    file: 'src/utils/clamp.ts',
    expectedBug: false,
    code: `export function clampScore(val: number): number {
  if (!Number.isFinite(val)) return 0;
  return Math.max(0, Math.min(100, Math.round(val)));
}`
  },
  {
    id: 'RW-XXE-VULN-49',
    domain: 'xml-xxe',
    file: 'src/parsers/xml-loader.ts',
    expectedBug: true,
    code: `export function parseInvoiceXml(parser: { parse: (xml: string, opts: unknown) => unknown }, xml: string) {
  return parser.parse(xml, { noent: true });
}`
  },
  {
    id: 'RW-CLEAN-CONSTANTS-50',
    domain: 'pure-constants',
    file: 'src/constants/tiers.ts',
    expectedBug: false,
    code: `export const SCORE_THRESHOLDS = { pass: 85, warn: 60 } as const;`
  },
  {
    id: 'RW-FINOPS-GPU-VULN-51',
    domain: 'finops',
    file: 'infra/terraform/gpu-cluster.tf',
    expectedBug: true,
    code: `resource "aws_instance" "ml_worker" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "p4d.24xlarge"
}
resource "aws_nat_gateway" "nat_egress" {
  allocation_id = "eipalloc-123456"
  subnet_id     = "subnet-123456"
}`
  },
  {
    id: 'RW-CICD-SUPPLY-VULN-52',
    domain: 'ci-cd',
    file: '.github/workflows/pr-target-danger.yml',
    expectedBug: true,
    code: `on: pull_request_target
permissions: write-all
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm test`
  },
  {
    id: 'RW-CICD-SAFE-53',
    domain: 'ci-cd',
    file: '.github/workflows/ci-hardened.yml',
    expectedBug: false,
    code: `on: pull_request
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: npm ci`
  },
  {
    id: 'RW-GRAPHQL-DOS-VULN-54',
    domain: 'graphql',
    file: 'src/api/schema.graphql',
    expectedBug: true,
    code: `type Query {
  user(id: ID!): User
}
type User {
  id: ID!
  friends: [User!]!
  manager: User
}`
  },
  {
    id: 'RW-PLIST-ATS-VULN-55',
    domain: 'mobile-plist',
    file: 'ios/App/Info.plist',
    expectedBug: true,
    code: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
</dict>
</plist>`
  },
  {
    id: 'RW-PLIST-SAFE-56',
    domain: 'mobile-plist',
    file: 'ios/App/Safe.plist',
    expectedBug: false,
    code: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>CodePulseCompanion</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
  </dict>
</dict>
</plist>`
  },
  {
    id: 'RW-ROPA-PII-VULN-57',
    domain: 'policy-oracle',
    file: 'src/analytics/track-signup.ts',
    expectedBug: true,
    code: `export function trackUserSignup(analytics: { track: (ev: string, data: unknown) => void }, email: string, nationalId: string) {
  console.log('signup debug', { email, nationalId });
  analytics.track('user_signed_up', { email, nationalId });
}`
  },
  {
    id: 'RW-ROPA-PII-SAFE-58',
    domain: 'policy-oracle',
    file: 'src/analytics/track-safe.ts',
    expectedBug: false,
    code: `export function trackAnonEvent(analytics: { track: (ev: string, data: unknown) => void }, hashedUserId: string) {
  analytics.track('workspace_opened', { userHash: hashedUserId });
}`
  },
  {
    id: 'RW-DOCKER-HARDENED-SAFE-59',
    domain: 'iac-docker',
    file: 'docker/Dockerfile.prod',
    expectedBug: false,
    code: `FROM node:22.14.0-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
USER node
HEALTHCHECK CMD wget -qO- http://127.0.0.1:4310/api/health || exit 1
CMD ["node", "dist/server.js"]`
  },
  {
    id: 'RW-GO-SQLI-VULN-60',
    domain: 'go-sqli',
    file: 'internal/store/orders.go',
    expectedBug: true,
    code: `package store
import "database/sql"
func FindOrder(db *sql.DB, orderId string) (*sql.Rows, error) {
  q := "SELECT id, total FROM orders WHERE id = '" + orderId + "'"
  return db.Query(q)
}`
  }
];

export async function runRealWorldBenchmark() {
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'codepulse-rw-bench-'));
  const db = new CodePulseDatabase(':memory:');
  try {
    await runCommand('git', ['init'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.email', 'bench@codepulse.dev'], { cwd: tmpRepo });
    await runCommand('git', ['config', 'user.name', 'CodePulse Bench'], { cwd: tmpRepo });
    for (const c of REAL_WORLD_CORPUS) {
      const abs = path.join(tmpRepo, c.file);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await fs.writeFile(abs, c.code, 'utf8');
    }
    await runCommand('git', ['add', '.'], { cwd: tmpRepo });
    await runCommand('git', ['commit', '-m', 'seed real-world corpus'], { cwd: tmpRepo });

    const repo = db.upsertRepo({ name: 'real-world-corpus', localPath: tmpRepo });
    const t0 = performance.now();
    const res = await scanMainBranch(db, {
      repoId: repo.id,
      repoPath: tmpRepo,
      mode: 'comprehensive',
      auditDepth: 'exhaustive_fortress',
      forceFullRescan: true,
      enableExternalSast: false,
      enableOsv: false,
      executeTests: false
    });
    const wallClockMs = Math.round(performance.now() - t0);

    let tp = 0;
    let fp = 0;
    let fn = 0;
    let tn = 0;
    const fpCases: Array<{ id: string; rules: string[] }> = [];
    const fnCases: string[] = [];

    for (const c of REAL_WORLD_CORPUS) {
      const hits = res.output.findings.filter(
        (f) => f.file === c.file && !String(f.rule_id || '').startsWith('CP-TEST-RISK') && !String(f.rule_id || '').startsWith('CP-KNIP')
      );
      if (c.expectedBug) {
        if (hits.length > 0) tp++;
        else {
          fn++;
          fnCases.push(c.id);
        }
      } else {
        if (hits.length > 0) {
          fp++;
          fpCases.push({ id: c.id, rules: hits.map((h) => `${h.rule_id || 'none'}:${h.title.slice(0, 60)}`) });
        } else {
          tn++;
        }
      }
    }

    const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    const fpRate = tp + fp === 0 ? 0 : fp / (tp + fp);

    return {
      corpusSize: REAL_WORLD_CORPUS.length,
      tp,
      fp,
      fn,
      tn,
      fpCases,
      fnCases,
      precision,
      recall,
      f1,
      fpRate,
      wallClockMs,
      totalFindingsEmitted: res.output.findings.length
    };
  } finally {
    db.close();
    await fs.rm(tmpRepo, { recursive: true, force: true }).catch(() => undefined);
  }
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('run-real-world-bench.ts')) {
  const m = await runRealWorldBenchmark();
  console.log('\n=== CodePulse v3.4.0 Multi-Engine Real-World Corpus Benchmark ===\n');
  console.log(
    JSON.stringify(
      {
        ...m,
        precisionPct: `${(m.precision * 100).toFixed(1)}%`,
        recallPct: `${(m.recall * 100).toFixed(1)}%`,
        f1Pct: `${(m.f1 * 100).toFixed(1)}%`,
        fpRatePct: `${(m.fpRate * 100).toFixed(1)}%`
      },
      null,
      2
    )
  );
}
