import net from 'node:net';
import type { Signal, SkippedCheck, UrlInspectionResult } from '../types.ts';
import { getBlocklistConfig, getThresholdsConfig } from '../utils/configLoader.ts';
import { CircuitBreaker, withTimeoutAndRetry } from '../utils/resilience.ts';
import { validateOutboundUrlSyntax } from '../utils/ssrfGuard.ts';

const safeBrowsingBreaker = new CircuitBreaker(3, 60000);
const virusTotalBreaker = new CircuitBreaker(3, 60000);

export function extractUrlsFromText(text: string): string[] {
  if (!text) return [];
  const urlRegex = /\b(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+/gi;
  const matches = text.match(urlRegex) ?? [];
  const normalized = matches.map((raw) => {
    const trimmed = raw.replace(/[),.;!?]+$/, '');
    return trimmed.startsWith('www.') ? `https://${trimmed}` : trimmed;
  });
  return Array.from(new Set(normalized)).slice(0, 10);
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }
  return dp[m][n];
}

function getRegistrableBase(hostname: string): string {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 2) return hostname;
  const twoPartSuffixes = new Set(['co.in', 'org.in', 'gov.in', 'co.uk', 'com.au', 'ac.in']);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (twoPartSuffixes.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function detectHomograph(hostname: string): boolean {
  if (hostname.includes('xn--')) return true;
  // Detect non-ASCII Unicode confusable characters in domain
  return /[^\x20-\x7E]/.test(hostname);
}

async function checkExternalReputation(
  url: string,
  skippedChecks: SkippedCheck[],
): Promise<{ status: 'clean' | 'flagged' | 'skipped' | 'error'; detail?: string }> {
  const timeoutMs = getThresholdsConfig().limits.externalApiTimeoutMs;

  if (process.env.ENABLE_SAFE_BROWSING === 'true' && process.env.GOOGLE_SAFE_BROWSING_API_KEY) {
    if (!safeBrowsingBreaker.canExecute()) {
      skippedChecks.push({
        check: 'Google Safe Browsing',
        reason: 'Circuit breaker open after repeated external timeouts; using local rules.',
      });
      return { status: 'skipped' };
    }
    try {
      const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
      const result = await withTimeoutAndRetry(
        async (signal) => {
          const res = await fetch(
            `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              signal,
              body: JSON.stringify({
                client: { clientId: 'ai-scam-shield', clientVersion: '1.0.0' },
                threatInfo: {
                  threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
                  platformTypes: ['ANY_PLATFORM'],
                  threatEntryTypes: ['URL'],
                  threatEntries: [{ url }],
                },
              }),
            },
          );
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          return (await res.json()) as { matches?: Array<{ threatType: string }> };
        },
        { timeoutMs, retries: 1 },
      );
      safeBrowsingBreaker.recordSuccess();
      if (result.matches && result.matches.length > 0) {
        return { status: 'flagged', detail: result.matches[0].threatType };
      }
      return { status: 'clean' };
    } catch {
      safeBrowsingBreaker.recordFailure();
      skippedChecks.push({
        check: 'Google Safe Browsing',
        reason: 'Reputation lookup timed out or errored; fell back to local URL checks.',
      });
      return { status: 'error' };
    }
  }

  if (process.env.ENABLE_VIRUSTOTAL === 'true' && process.env.VIRUSTOTAL_API_KEY) {
    if (!virusTotalBreaker.canExecute()) {
      skippedChecks.push({
        check: 'VirusTotal',
        reason: 'Circuit breaker open; fell back to local URL checks.',
      });
      return { status: 'skipped' };
    }
    try {
      const vtKey = process.env.VIRUSTOTAL_API_KEY;
      const urlId = Buffer.from(url).toString('base64url');
      const data = await withTimeoutAndRetry(
        async (signal) => {
          const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
            headers: { 'x-apikey': vtKey },
            signal,
          });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          return (await res.json()) as {
            data?: { attributes?: { last_analysis_stats?: { malicious?: number } } };
          };
        },
        { timeoutMs, retries: 1 },
      );
      virusTotalBreaker.recordSuccess();
      const malicious = data.data?.attributes?.last_analysis_stats?.malicious ?? 0;
      if (malicious > 0) {
        return { status: 'flagged', detail: `${malicious} engines flagged` };
      }
      return { status: 'clean' };
    } catch {
      virusTotalBreaker.recordFailure();
      skippedChecks.push({
        check: 'VirusTotal',
        reason: 'Reputation lookup unavailable; fell back to local URL checks.',
      });
      return { status: 'error' };
    }
  }

  return { status: 'skipped' };
}

export async function inspectUrl(
  rawUrlInput: string,
  skippedChecks: SkippedCheck[] = [],
): Promise<UrlInspectionResult> {
  const blocklist = getBlocklistConfig();
  const candidate = rawUrlInput.trim().startsWith('http://') || rawUrlInput.trim().startsWith('https://')
    ? rawUrlInput.trim()
    : `https://${rawUrlInput.trim()}`;

  const signals: Signal[] = [];
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      url: rawUrlInput,
      normalizedUrl: rawUrlInput,
      hostname: '',
      isHttps: false,
      isIpLiteral: false,
      hasAtSymbol: rawUrlInput.includes('@'),
      isShortener: false,
      hasHomograph: false,
      typosquatTarget: null,
      isBlocklisted: false,
      isTrustedDomain: false,
      subdomainCount: 0,
      hyphenCount: 0,
      suspiciousTld: false,
      domainAgeDays: null,
      reputationStatus: 'skipped',
      riskScore: 45,
      signals: [
        {
          id: 'url_malformed',
          source: 'url',
          category: 'url_syntax',
          severity: 'medium',
          scoreDelta: 45,
          title: 'Malformed or obfuscated URL',
          evidence: rawUrlInput.slice(0, 120),
        },
      ],
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const registrableBase = getRegistrableBase(hostname);
  const isHttps = parsed.protocol === 'https:';
  const isIpLiteral = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
  const hasAtSymbol = parsed.username.length > 0 || parsed.password.length > 0 || rawUrlInput.includes('@');
  const subdomainCount = Math.max(0, hostname.split('.').length - 2);
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  const tld = hostname.split('.').pop() ?? '';
  const suspiciousTld = blocklist.suspiciousTlds.includes(tld);
  const isShortener = blocklist.shortenerDomains.some(
    (d) => hostname === d || hostname.endsWith(`.${d}`),
  );
  const hasHomograph = detectHomograph(hostname);

  const isTrustedDomain = blocklist.trustedDomains.some(
    (d) => hostname === d || hostname.endsWith(`.${d}`),
  );

  const isBlocklisted = blocklist.blockedDomains.some(
    (d) => hostname === d || hostname.endsWith(`.${d}`),
  );

  let score = 0;

  // Hard blocklist check
  if (isBlocklisted) {
    score = 95;
    signals.push({
      id: 'url_blocklisted',
      source: 'url',
      category: 'blocklist',
      severity: 'critical',
      scoreDelta: 95,
      title: 'Known scam or phishing domain',
      evidence: hostname,
    });
  }

  // Trusted domain credit
  if (isTrustedDomain && !hasAtSymbol && !hasHomograph) {
    signals.push({
      id: 'url_trusted_domain',
      source: 'url',
      category: 'trusted_domain',
      severity: 'info',
      scoreDelta: -25,
      title: 'Verified official domain',
      evidence: hostname,
    });
  }

  // Structural risk signals
  if (!isHttps) {
    score += 14;
    signals.push({
      id: 'url_no_https',
      source: 'url',
      category: 'transport',
      severity: 'medium',
      scoreDelta: 14,
      title: 'Unencrypted HTTP link (missing HTTPS)',
      evidence: parsed.protocol,
    });
  }

  if (isIpLiteral) {
    score += 36;
    signals.push({
      id: 'url_ip_literal',
      source: 'url',
      category: 'url_structure',
      severity: 'high',
      scoreDelta: 36,
      title: 'Raw IP address used instead of domain name',
      evidence: hostname,
    });
  }

  if (hasAtSymbol) {
    score += 32;
    signals.push({
      id: 'url_at_symbol',
      source: 'url',
      category: 'url_obfuscation',
      severity: 'high',
      scoreDelta: 32,
      title: 'URL contains "@" credential-masking trick',
      evidence: parsed.toString().slice(0, 120),
    });
  }

  if (rawUrlInput.length > 90) {
    score += 10;
    signals.push({
      id: 'url_excessive_length',
      source: 'url',
      category: 'url_structure',
      severity: 'low',
      scoreDelta: 10,
      title: 'Unusually long URL',
      evidence: `${rawUrlInput.length} characters`,
    });
  }

  if (subdomainCount >= 3) {
    score += 18;
    signals.push({
      id: 'url_excessive_subdomains',
      source: 'url',
      category: 'url_structure',
      severity: 'medium',
      scoreDelta: 18,
      title: 'Excessive subdomain nesting',
      evidence: `${subdomainCount} subdomains in ${hostname}`,
    });
  }

  if (hyphenCount >= 2 && !isTrustedDomain) {
    score += 16;
    signals.push({
      id: 'url_excessive_hyphens',
      source: 'url',
      category: 'url_structure',
      severity: 'medium',
      scoreDelta: 16,
      title: 'Multiple hyphens in domain (common phishing pattern)',
      evidence: hostname,
    });
  }

  if (hasHomograph) {
    score += 58;
    signals.push({
      id: 'url_homograph',
      source: 'url',
      category: 'homograph',
      severity: 'critical',
      scoreDelta: 58,
      title: 'Lookalike Unicode / Punycode homograph domain',
      evidence: hostname,
    });
  }

  if (isShortener) {
    score += 22;
    signals.push({
      id: 'url_shortener',
      source: 'url',
      category: 'url_obfuscation',
      severity: 'medium',
      scoreDelta: 22,
      title: 'Shortened link hides the real destination',
      evidence: hostname,
    });
  }

  if (suspiciousTld && !isTrustedDomain) {
    score += 20;
    signals.push({
      id: 'url_suspicious_tld',
      source: 'url',
      category: 'domain_reputation',
      severity: 'medium',
      scoreDelta: 20,
      title: `High-abuse top-level domain (.${tld})`,
      evidence: hostname,
    });
  }

  // Typosquatting & brand-in-domain impersonation checks
  let typosquatTarget: string | null = null;
  if (!isTrustedDomain && !isIpLiteral) {
    const baseLabel = registrableBase.split('.')[0];
    for (const trusted of blocklist.trustedDomains) {
      const trustedLabel = getRegistrableBase(trusted).split('.')[0];
      const dist = levenshtein(baseLabel, trustedLabel);
      if (dist >= 1 && dist <= 2 && baseLabel.length >= 4) {
        typosquatTarget = trusted;
        score += 34;
        signals.push({
          id: 'url_typosquat',
          source: 'url',
          category: 'typosquatting',
          severity: 'high',
          scoreDelta: 34,
          title: `Lookalike typosquatting of ${trusted}`,
          evidence: `${hostname} resembles ${trusted}`,
        });
        break;
      }
    }

    if (!typosquatTarget) {
      for (const brand of blocklist.protectedBrandKeywords) {
        if (hostname.includes(brand) || parsed.pathname.toLowerCase().includes(`/${brand}`)) {
          typosquatTarget = brand;
          score += 28;
          signals.push({
            id: 'url_brand_impersonation',
            source: 'url',
            category: 'brand_spoofing',
            severity: 'high',
            scoreDelta: 28,
            title: `Uses protected brand "${brand}" on an unofficial domain`,
            evidence: hostname,
          });
          break;
        }
      }
    }
  }

  // SSRF check note (if user submitted an internal/localhost URL to test)
  const ssrfCheck = validateOutboundUrlSyntax(parsed.toString());
  if (!ssrfCheck.allowed) {
    skippedChecks.push({
      check: 'External URL Reputation & Fetch',
      reason: ssrfCheck.reason ?? 'Blocked internal/private URL.',
    });
  }

  // Optional reputation API check (behind env flags, strictly skipped for private/SSRF targets)
  let reputationStatus: UrlInspectionResult['reputationStatus'] = 'skipped';
  if (ssrfCheck.allowed && !isTrustedDomain) {
    const rep = await checkExternalReputation(parsed.toString(), skippedChecks);
    reputationStatus = rep.status;
    if (rep.status === 'flagged') {
      score = Math.max(score, 90);
      signals.push({
        id: 'url_reputation_flagged',
        source: 'url',
        category: 'reputation_api',
        severity: 'critical',
        scoreDelta: 90,
        title: 'Flagged by external threat intelligence API',
        evidence: rep.detail ?? hostname,
      });
    }
  }

  if (isTrustedDomain && !hasAtSymbol && !hasHomograph) {
    score = Math.max(0, score - 25);
  }

  return {
    url: rawUrlInput,
    normalizedUrl: parsed.toString(),
    hostname,
    isHttps,
    isIpLiteral,
    hasAtSymbol,
    isShortener,
    hasHomograph,
    typosquatTarget,
    isBlocklisted,
    isTrustedDomain,
    subdomainCount,
    hyphenCount,
    suspiciousTld,
    domainAgeDays: null,
    reputationStatus,
    riskScore: Math.max(0, Math.min(100, score)),
    signals,
  };
}
