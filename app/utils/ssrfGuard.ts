import dns from 'node:dns/promises';
import net from 'node:net';
import { getThresholdsConfig } from './configLoader.ts';

export interface SsrfValidationResult {
  allowed: boolean;
  reason?: string;
  normalizedUrl?: string;
  hostname?: string;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Strip IPv4-mapped IPv6 prefix ::ffff:
  const mappedMatch = cleaned.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  const ipv4Candidate = mappedMatch ? mappedMatch[1] : cleaned;

  if (net.isIPv4(ipv4Candidate)) {
    const parts = ipv4Candidate.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local + cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (net.isIPv6(cleaned)) {
    if (cleaned === '::' || cleaned === '::1') return true;
    if (cleaned.startsWith('fe80:') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) {
      return true; // Unique local fc00::/7
    }
    if (cleaned.startsWith('ff')) {
      return true; // Multicast
    }
    return false;
  }

  // Non-standard integer/octal/hex IP notation check (e.g. http://2130706433 or http://0x7f000001)
  if (/^(0x[0-9a-f]+|\d+|0[0-7]+)$/i.test(cleaned)) {
    return true;
  }

  return false;
}

export function validateOutboundUrlSyntax(rawUrl: string): SsrfValidationResult {
  const limits = getThresholdsConfig().limits;
  if (!rawUrl || rawUrl.length > limits.maxUrlLength) {
    return { allowed: false, reason: 'URL is empty or exceeds maximum allowed length.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, reason: 'Malformed URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `Disallowed URL scheme: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return { allowed: false, reason: 'URL missing hostname.' };
  }

  if (BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.internal') || hostname.endsWith('.local')) {
    return { allowed: false, reason: 'Internal or loopback hostname is blocked for SSRF protection.' };
  }

  if (isPrivateOrReservedIp(hostname)) {
    return { allowed: false, reason: 'Private, loopback, or metadata IP address is blocked.' };
  }

  return {
    allowed: true,
    normalizedUrl: parsed.toString(),
    hostname,
  };
}

export async function validateOutboundUrlWithDns(rawUrl: string): Promise<SsrfValidationResult> {
  const syntaxCheck = validateOutboundUrlSyntax(rawUrl);
  if (!syntaxCheck.allowed || !syntaxCheck.hostname) {
    return syntaxCheck;
  }

  // If hostname is already a public IP literal, we verified it in syntaxCheck
  if (net.isIP(syntaxCheck.hostname)) {
    return syntaxCheck;
  }

  try {
    const addresses = await dns.lookup(syntaxCheck.hostname, { all: true });
    for (const entry of addresses) {
      if (isPrivateOrReservedIp(entry.address)) {
        return {
          allowed: false,
          reason: 'Domain resolves to a private, loopback, or metadata IP address.',
        };
      }
    }
  } catch {
    // Unresolvable domain cannot be fetched anyway; do not leak DNS details
    return {
      allowed: false,
      reason: 'Domain could not be resolved safely.',
    };
  }

  return syntaxCheck;
}

export interface SandboxedFetchOutcome {
  fetched: boolean;
  statusCode?: number;
  finalUrl?: string;
  title?: string;
  skippedReason?: string;
}

/**
 * Sandboxed, SSRF-hardened URL metadata fetch (strictly gated behind ENABLE_SANDBOX_URL_FETCH=true).
 * Never executes scripts or renders HTML; caps redirects and downloaded bytes.
 */
export async function sandboxedHeadFetch(rawUrl: string): Promise<SandboxedFetchOutcome> {
  if (process.env.ENABLE_SANDBOX_URL_FETCH !== 'true') {
    return {
      fetched: false,
      skippedReason: 'Live link inspection disabled by default for safety (static analysis used).',
    };
  }

  const limits = getThresholdsConfig().limits;
  let currentUrl = rawUrl;
  let redirects = 0;

  while (redirects <= limits.maxRedirects) {
    const check = await validateOutboundUrlWithDns(currentUrl);
    if (!check.allowed || !check.normalizedUrl) {
      return { fetched: false, skippedReason: check.reason ?? 'Blocked by SSRF policy.' };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), limits.externalApiTimeoutMs);
    try {
      const response = await fetch(check.normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'AI-Scam-Shield-Inspector/1.0',
          Accept: 'text/html,text/plain;q=0.8',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) {
          return { fetched: false, skippedReason: 'Redirect missing location header.' };
        }
        currentUrl = new URL(location, check.normalizedUrl).toString();
        redirects += 1;
        continue;
      }

      const reader = response.body?.getReader();
      let received = 0;
      let snippet = '';
      if (reader) {
        const decoder = new TextDecoder();
        while (received < limits.maxSandboxDownloadBytes) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          received += value.byteLength;
          snippet += decoder.decode(value.slice(0, Math.min(value.byteLength, 8192)), { stream: true });
          if (snippet.length > 8192) break;
        }
        await reader.cancel().catch(() => undefined);
      }

      const titleMatch = snippet.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
      return {
        fetched: true,
        statusCode: response.status,
        finalUrl: check.normalizedUrl,
        title: titleMatch ? titleMatch[1].trim() : undefined,
      };
    } catch {
      return { fetched: false, skippedReason: 'Sandboxed inspection timed out or failed.' };
    } finally {
      clearTimeout(timer);
    }
  }

  return { fetched: false, skippedReason: 'Too many redirects.' };
}
