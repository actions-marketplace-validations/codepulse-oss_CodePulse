import dns from 'node:dns';
import net from 'node:net';
import ipaddr from 'ipaddr.js';
import psl from 'psl';
import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { isStrictOfflineMode } from '../utils/platform.js';

const BLOCKED_V4_RANGES = new Set([
  'unspecified',
  'broadcast',
  'multicast',
  'linkLocal',
  'loopback',
  'carrierGradeNat',
  'private',
  'reserved',
  'amt'
]);

const BLOCKED_V6_RANGES = new Set([
  'unspecified',
  'linkLocal',
  'multicast',
  'loopback',
  'uniqueLocal',
  'ipv4Mapped',
  'rfc6145',
  'rfc6052',
  '6to4',
  'teredo',
  'reserved',
  'benchmarking',
  'amt'
]);

/**
 * Parse decimal integer (`2130706433`), hex (`0x7f000001`), octal (`0177.0.0.1`),
 * or shorthand (`127.1`, `10.1`) IPv4 representations into canonical dotted-quad `a.b.c.d`.
 */
function parseNonCanonicalIpv4(host: string): ipaddr.IPv4 | null {
  if (/^\d+$/.test(host)) {
    const val = Number(host);
    if (!Number.isFinite(val) || val < 0 || val > 0xffffffff) return null;
    return new ipaddr.IPv4([(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff]);
  }
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const val = Number.parseInt(host.slice(2), 16);
    if (!Number.isFinite(val) || val < 0 || val > 0xffffffff) return null;
    return new ipaddr.IPv4([(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff]);
  }
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|[1-9]\d*|0)$/i.test(p))) {
    const nums = parts.map((p) => {
      if (/^0x/i.test(p)) return Number.parseInt(p.slice(2), 16);
      if (p.length > 1 && p.startsWith('0')) return Number.parseInt(p, 8);
      return Number(p);
    });
    if (nums.some((n) => !Number.isFinite(n) || n < 0)) return null;
    if (parts.length === 2) {
      if (nums[0]! > 255 || nums[1]! > 0xffffff) return null;
      return new ipaddr.IPv4([nums[0]!, (nums[1]! >>> 16) & 0xff, (nums[1]! >>> 8) & 0xff, nums[1]! & 0xff]);
    }
    if (parts.length === 3) {
      if (nums[0]! > 255 || nums[1]! > 255 || nums[2]! > 0xffff) return null;
      return new ipaddr.IPv4([nums[0]!, nums[1]!, (nums[2]! >>> 8) & 0xff, nums[2]! & 0xff]);
    }
    if (nums.some((n) => n > 255)) return null;
    return new ipaddr.IPv4([nums[0]!, nums[1]!, nums[2]!, nums[3]!]);
  }
  return null;
}

function isBlockedIpv4Obj(addr: ipaddr.IPv4): boolean {
  if (BLOCKED_V4_RANGES.has(addr.range())) return true;
  const [a, b, c] = addr.octets;
  // Block 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, Alibaba 100.100.100.200
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true;
  return false;
}

function isBlockedIpv6Obj(addr: ipaddr.IPv6): boolean {
  const range = addr.range();
  if (BLOCKED_V6_RANGES.has(range)) return true;
  if (addr.isIPv4MappedAddress()) {
    return isBlockedIpv4Obj(addr.toIPv4Address());
  }
  const p = addr.parts;
  // 2002::/16 (6to4 embeds IPv4 in parts[1], parts[2])
  if (p[0] === 0x2002) {
    const v4 = new ipaddr.IPv4([(p[1]! >>> 8) & 0xff, p[1]! & 0xff, (p[2]! >>> 8) & 0xff, p[2]! & 0xff]);
    if (isBlockedIpv4Obj(v4)) return true;
    return true;
  }
  // 64:ff9b::/96 or 64:ff9b:1::/48 NAT64
  if (p[0] === 0x0064 && p[1] === 0xff9b) return true;
  // 2001::/32 Teredo & 2001:db8::/32 documentation
  if (p[0] === 0x2001 && (p[1] === 0 || p[1] === 0x0db8)) return true;
  // fec0::/10 deprecated site-local & ::ffff:0:0/96 SIIT
  if ((p[0]! & 0xffc0) === 0xfec0) return true;
  if (p[0] === 0 && p[1] === 0 && p[2] === 0 && p[3] === 0 && p[4] === 0xffff && p[5] === 0) {
    const v4 = new ipaddr.IPv4([(p[6]! >>> 8) & 0xff, p[6]! & 0xff, (p[7]! >>> 8) & 0xff, p[7]! & 0xff]);
    return isBlockedIpv4Obj(v4);
  }
  return false;
}

const INTERNAL_HOST_SUFFIXES = [
  '.internal',
  '.local',
  '.localhost',
  '.localdomain',
  '.arpa',
  '.home',
  '.lan',
  '.corp',
  '.intranet'
];

export function isBlockedPrivateOrMetadataIp(host: string): boolean {
  let clean = host.toLowerCase().trim();
  while (clean.endsWith('.')) clean = clean.slice(0, -1);
  if (clean.startsWith('[')) clean = clean.slice(1);
  if (clean.endsWith(']')) clean = clean.slice(0, -1);
  clean = clean.split('%')[0] ?? '';
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean === 'instance-data' ||
    clean === 'metadata' ||
    clean === '100.100.100.200' ||
    INTERNAL_HOST_SUFFIXES.some((suf) => clean.endsWith(suf))
  ) {
    return true;
  }

  const nonCanonV4 = parseNonCanonicalIpv4(clean);
  if (nonCanonV4) {
    return isBlockedIpv4Obj(nonCanonV4);
  }

  if (ipaddr.isValid(clean)) {
    const parsed = ipaddr.parse(clean);
    if (parsed.kind() === 'ipv4') {
      return isBlockedIpv4Obj(parsed as ipaddr.IPv4);
    }
    if (parsed.kind() === 'ipv6') {
      return isBlockedIpv6Obj(parsed as ipaddr.IPv6);
    }
  }

  // Non-IP hostname check: block single-label hosts and internal/metadata suffixes cleanly,
  // while leaving RFC-6761 `.test`/`.example` hosts to DNS resolution & IP validation.
  if (!clean.includes('.')) return true;
  return false;
}

/**
 * Extract canonical registrable domain (eTLD+1) using Public Suffix List (`psl`).
 */
export function extractRegistrableDomain(rawHost: string): string | null {
  let clean = rawHost.toLowerCase().trim();
  while (clean.endsWith('.')) clean = clean.slice(0, -1);
  if (clean.startsWith('[')) clean = clean.slice(1);
  if (clean.endsWith(']')) clean = clean.slice(0, -1);
  if (!clean || ipaddr.isValid(clean)) return null;
  const domain = psl.get(clean);
  return typeof domain === 'string' && domain.length > 0 ? domain : null;
}

export function isExplicitLoopbackHostname(host: string): boolean {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  return clean === 'localhost' || clean === '127.0.0.1' || clean === '::1';
}

export interface LookupAddressRecord {
  address: string;
  family: 4 | 6;
}

export type CustomDnsResolver = (hostname: string) => Promise<LookupAddressRecord[]>;

async function defaultDnsLookupAll(hostname: string): Promise<LookupAddressRecord[]> {
  const ipVer = net.isIP(hostname);
  if (ipVer === 4 || ipVer === 6) {
    return [{ address: hostname, family: ipVer }];
  }
  const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4
  }));
}

/**
 * Create an Undici Dispatcher (`Agent`) with custom `connect.lookup` hook that resolves DNS once,
 * verifies EVERY returned IP against private/loopback/metadata ranges (anti-DNS-rebinding),
 * and pins the validated IP directly to the TCP socket.
 */
export function createSsrfPinningAgent(options: {
  allowExplicitLoopback?: boolean;
  dnsLookup?: CustomDnsResolver;
} = {}): Agent {
  const allowLoopback = options.allowExplicitLoopback ?? false;
  const resolveHost = options.dnsLookup ?? defaultDnsLookupAll;

  return new Agent({
    connect: {
      lookup: (hostname, opts, callback) => {
        const cleanHost = hostname.toLowerCase().replace(/^\[|\]$/g, '');
        const explicitLoopback = isExplicitLoopbackHostname(cleanHost);
        if (explicitLoopback && !allowLoopback) {
          callback(new Error(`Blocked loopback host "${cleanHost}" by SSRF policy.`), '');
          return;
        }
        resolveHost(cleanHost)
          .then((addrs) => {
            if (!addrs || addrs.length === 0) {
              callback(new Error(`DNS lookup returned no addresses for "${cleanHost}"`), '');
              return;
            }
            for (const rec of addrs) {
              const blocked = isBlockedPrivateOrMetadataIp(rec.address);
              const permittedLoopback = explicitLoopback && allowLoopback && isExplicitLoopbackHostname(rec.address);
              if (blocked && !permittedLoopback) {
                callback(
                  new Error(
                    `Blocked SSRF/DNS-rebinding attempt: "${cleanHost}" resolved to restricted IP ${rec.address}`
                  ),
                  ''
                );
                return;
              }
            }
            const wantAll = Boolean((opts as { all?: boolean } | undefined)?.all);
            if (wantAll) {
              (callback as (err: NodeJS.ErrnoException | null, addresses: LookupAddressRecord[]) => void)(null, addrs);
            } else {
              callback(null, addrs[0]!.address, addrs[0]!.family);
            }
          })
          .catch((err) => {
            callback(err as NodeJS.ErrnoException, '');
          });
      }
    }
  });
}

export interface SsrfFetchOptions {
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  timeoutMs?: number;
  allowExplicitLoopback?: boolean;
  airGapMode?: boolean;
  dnsLookup?: CustomDnsResolver;
  maxRedirects?: number;
  maxBodyBytes?: number;
}

export interface SsrfFetchResult {
  status: number;
  headers: Headers;
  finalUrl: string;
  redirectChain: Array<{ url: string; status: number }>;
  text: (maxBytes?: number) => Promise<string>;
}

/**
 * Perform HTTP/HTTPS fetch protected against DNS-rebinding & multi-hop redirect SSRF
 * via Undici `Agent` `connect.lookup` IP pinning.
 */
export async function safeFetchWithSsrfPinning(
  rawUrl: string,
  options: SsrfFetchOptions = {}
): Promise<SsrfFetchResult> {
  const maxRedirects = options.maxRedirects ?? 5;
  const allowLoopback = options.allowExplicitLoopback ?? false;

  const assertStaticUrlSafe = (urlStr: string): URL => {
    const trimmed = urlStr.trim();
    // Inspect unparsed authority host BEFORE WHATWG URL normalization collapses
    // obfuscated integer/octal/hex/shorthand IPs (`2130706433`, `0177.0.0.1`, `0x7f.0.0.1`, `127.1`).
    const rawAuthMatch = /^https?:\/\/([^\/?#]+)/i.exec(trimmed);
    const rawAuthNoUser = (rawAuthMatch?.[1] ?? '').split('@').pop() ?? '';
    const rawHostOnly = rawAuthNoUser.startsWith('[')
      ? rawAuthNoUser.slice(1, rawAuthNoUser.indexOf(']'))
      : rawAuthNoUser.split(':')[0] ?? '';
    const isCanonicalDottedIpv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(rawHostOnly);
    if (rawHostOnly && !isCanonicalDottedIpv4 && parseNonCanonicalIpv4(rawHostOnly)) {
      throw new Error(`Blocked obfuscated non-canonical IPv4 host "${rawHostOnly}" for SSRF safety.`);
    }

    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Unsupported live URL protocol "${parsed.protocol}". Only http: and https: are allowed.`);
    }
    if (parsed.username || parsed.password) {
      throw new Error('URL credentials (user:pass@) are blocked for security.');
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const explicitLoopback = isExplicitLoopbackHostname(host);
    if (isBlockedPrivateOrMetadataIp(host) && !(allowLoopback && explicitLoopback)) {
      throw new Error(`Blocked internal/private or cloud metadata host "${host}" for SSRF safety.`);
    }
    return parsed;
  };

  let current = assertStaticUrlSafe(rawUrl);
  const currentHost = current.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isStrictOfflineMode(options.airGapMode) && !(allowLoopback && isExplicitLoopbackHostname(currentHost))) {
    throw new Error(`Blocked outbound fetch to "${currentHost}" under strict CODEPULSE_OFFLINE / Air-Gap policy.`);
  }
  const agent = createSsrfPinningAgent({
    allowExplicitLoopback: allowLoopback,
    dnsLookup: options.dnsLookup
  });
  const redirectChain: Array<{ url: string; status: number }> = [];

  try {
    let lastRes: Awaited<ReturnType<typeof undiciFetch>> | null = null;
    for (let hop = 0; hop <= maxRedirects; hop++) {
      try {
        lastRes = await undiciFetch(current.href, {
          method: options.method ?? 'GET',
          headers: options.headers,
          redirect: 'manual',
          dispatcher: agent as unknown as Dispatcher,
          signal: AbortSignal.timeout(options.timeoutMs ?? 12_000)
        });
      } catch (err) {
        const cause = (err as { cause?: unknown })?.cause;
        if (cause instanceof Error && /SSRF|DNS-rebinding|Blocked/i.test(cause.message)) {
          throw cause;
        }
        throw err;
      }
      if (lastRes.status >= 300 && lastRes.status < 400) {
        const loc = lastRes.headers.get('location');
        if (!loc) break;
        if (hop === maxRedirects) {
          throw new Error(`Exceeded maximum redirect depth (${maxRedirects} hops).`);
        }
        const next = assertStaticUrlSafe(new URL(loc, current.href).href);
        redirectChain.push({ url: current.href, status: lastRes.status });
        current = next;
        continue;
      }
      if (redirectChain.length > 0) {
        redirectChain.push({ url: current.href, status: lastRes.status });
      }
      break;
    }
    if (!lastRes) {
      throw new Error('No HTTP response received');
    }
    const finalResponse = lastRes;
    const isHead = (options.method ?? 'GET') === 'HEAD';
    const maxBodyBytes = options.maxBodyBytes ?? 6_000_000;
    let bufferedText = '';
    if (!isHead && finalResponse.body) {
      const reader = finalResponse.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          const remaining = maxBodyBytes - total;
          if (remaining <= 0) {
            await reader.cancel().catch(() => undefined);
            break;
          }
          if (value.byteLength > remaining) {
            chunks.push(value.subarray(0, remaining));
            total += remaining;
            await reader.cancel().catch(() => undefined);
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      } finally {
        reader.releaseLock();
      }
      bufferedText = Buffer.concat(chunks, total).toString('utf8');
    }
    return {
      status: finalResponse.status,
      headers: finalResponse.headers as unknown as Headers,
      finalUrl: current.href,
      redirectChain,
      text: async (maxBytes = 1_500_000) => {
        return bufferedText.length > maxBytes ? bufferedText.slice(0, maxBytes) : bufferedText;
      }
    };
  } finally {
    await agent.close().catch(() => undefined);
  }
}
