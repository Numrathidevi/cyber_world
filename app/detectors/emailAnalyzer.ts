import type { EmailAnalysisResult, Signal } from '../types.ts';
import { getBlocklistConfig, getRulesConfig } from '../utils/configLoader.ts';

export interface ParsedEmail {
  analysis: EmailAnalysisResult;
  bodyText: string;
  subject: string;
}

function unfoldHeaders(headerBlock: string): string {
  return headerBlock.replace(/\r?\n[ \t]+/g, ' ');
}

function extractHeader(headers: string, name: string): string | null {
  const regex = new RegExp(`^${name}:\\s*(.+)$`, 'im');
  const match = headers.match(regex);
  return match ? match[1].trim() : null;
}

function extractEmailAddress(headerVal: string | null): { address: string | null; displayName: string | null } {
  if (!headerVal) return { address: null, displayName: null };
  const angleMatch = headerVal.match(/^(?:"?([^"<]*)"?\s*)?<([^>\s]+@[^>\s]+)>/);
  if (angleMatch) {
    return {
      displayName: angleMatch[1]?.trim() || null,
      address: angleMatch[2].trim().toLowerCase(),
    };
  }
  const plainMatch = headerVal.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return {
    displayName: null,
    address: plainMatch ? plainMatch[1].toLowerCase() : null,
  };
}

function getEmailDomain(address: string | null): string | null {
  if (!address || !address.includes('@')) return null;
  return address.split('@')[1].toLowerCase();
}

function parseAuthResult(
  authHeader: string,
  receivedSpf: string,
  mechanism: 'spf' | 'dkim' | 'dmarc',
): 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unknown' {
  const combined = `${authHeader}\n${receivedSpf}`.toLowerCase();
  const mechRegex = new RegExp(`\\b${mechanism}=(pass|fail|softfail|neutral|none|permerror|temperror)\\b`);
  const match = combined.match(mechRegex);
  if (match) {
    const val = match[1];
    if (val === 'pass' || val === 'fail' || val === 'softfail' || val === 'neutral' || val === 'none') {
      return val;
    }
    return 'fail';
  }
  if (mechanism === 'spf' && receivedSpf) {
    if (/^\s*pass\b/i.test(receivedSpf)) return 'pass';
    if (/^\s*fail\b/i.test(receivedSpf)) return 'fail';
    if (/^\s*softfail\b/i.test(receivedSpf)) return 'softfail';
  }
  return 'unknown';
}

export function analyzeEmail(rawEmailInput: string): ParsedEmail {
  const raw = rawEmailInput.trim();
  const splitIdx = raw.search(/\r?\n\r?\n/);
  const hasExplicitHeaders = /^(from|received|return-path|authentication-results|subject|reply-to):/im.test(raw);

  const headerPart = hasExplicitHeaders
    ? unfoldHeaders(splitIdx >= 0 ? raw.slice(0, splitIdx) : raw)
    : '';
  const bodyPart = hasExplicitHeaders
    ? (splitIdx >= 0 ? raw.slice(splitIdx).trim() : '')
    : raw;

  const subject = extractHeader(headerPart, 'Subject') ?? '';
  const fromRaw = extractHeader(headerPart, 'From');
  const replyToRaw = extractHeader(headerPart, 'Reply-To');
  const returnPathRaw = extractHeader(headerPart, 'Return-Path');
  const authResults = extractHeader(headerPart, 'Authentication-Results') ?? '';
  const receivedSpf = extractHeader(headerPart, 'Received-SPF') ?? '';

  const fromParsed = extractEmailAddress(fromRaw);
  const replyToParsed = extractEmailAddress(replyToRaw);
  const returnPathParsed = extractEmailAddress(returnPathRaw);

  const fromDomain = getEmailDomain(fromParsed.address);
  const replyToDomain = getEmailDomain(replyToParsed.address);
  const returnPathDomain = getEmailDomain(returnPathParsed.address);

  const spfResult = parseAuthResult(authResults, receivedSpf, 'spf') as EmailAnalysisResult['spfResult'];
  const dkimResult = parseAuthResult(authResults, receivedSpf, 'dkim') as EmailAnalysisResult['dkimResult'];
  const dmarcResult = parseAuthResult(authResults, receivedSpf, 'dmarc') as EmailAnalysisResult['dmarcResult'];

  const signals: Signal[] = [];
  let riskScore = 0;

  // 1. SPF / DKIM / DMARC evaluation
  if (spfResult === 'fail' || spfResult === 'softfail') {
    const delta = spfResult === 'fail' ? 28 : 18;
    riskScore += delta;
    signals.push({
      id: 'email_spf_fail',
      source: 'email',
      category: 'email_auth',
      severity: spfResult === 'fail' ? 'high' : 'medium',
      scoreDelta: delta,
      title: `SPF authentication ${spfResult}`,
      evidence: `SPF=${spfResult}`,
    });
  }

  if (dkimResult === 'fail') {
    riskScore += 26;
    signals.push({
      id: 'email_dkim_fail',
      source: 'email',
      category: 'email_auth',
      severity: 'high',
      scoreDelta: 26,
      title: 'DKIM cryptographic signature failed',
      evidence: 'DKIM=fail',
    });
  }

  if (dmarcResult === 'fail') {
    riskScore += 30;
    signals.push({
      id: 'email_dmarc_fail',
      source: 'email',
      category: 'email_auth',
      severity: 'high',
      scoreDelta: 30,
      title: 'DMARC policy alignment failed',
      evidence: 'DMARC=fail',
    });
  }

  // 2. Reply-To vs From domain mismatch
  const replyToMismatch =
    Boolean(fromDomain && replyToDomain && fromDomain !== replyToDomain && !replyToDomain.endsWith(`.${fromDomain}`));
  if (replyToMismatch) {
    riskScore += 28;
    signals.push({
      id: 'email_reply_to_mismatch',
      source: 'email',
      category: 'header_spoofing',
      severity: 'high',
      scoreDelta: 28,
      title: 'Reply-To domain differs from From domain',
      evidence: `From: ${fromParsed.address} vs Reply-To: ${replyToParsed.address}`,
    });
  }

  // Return-Path mismatch
  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain && spfResult !== 'pass') {
    riskScore += 14;
    signals.push({
      id: 'email_return_path_mismatch',
      source: 'email',
      category: 'header_spoofing',
      severity: 'medium',
      scoreDelta: 14,
      title: 'Return-Path bounce domain differs from From domain',
      evidence: `From: ${fromDomain} vs Return-Path: ${returnPathDomain}`,
    });
  }

  // 3. Display-name brand spoofing
  const blocklist = getBlocklistConfig();
  let displayNameSpoof: string | null = null;
  if (fromParsed.displayName && fromDomain) {
    const lowerName = fromParsed.displayName.toLowerCase();
    for (const brand of blocklist.protectedBrandKeywords) {
      if (lowerName.includes(brand) && !fromDomain.includes(brand)) {
        displayNameSpoof = brand;
        riskScore += 34;
        signals.push({
          id: 'email_display_name_spoof',
          source: 'email',
          category: 'brand_spoofing',
          severity: 'critical',
          scoreDelta: 34,
          title: `Display name claims "${brand}" but sender domain is "${fromDomain}"`,
          evidence: fromRaw ?? fromParsed.displayName,
        });
        break;
      }
    }
  }

  // 4. Risky attachment filenames in headers or body
  const rules = getRulesConfig();
  const riskyAttachments = new Set<string>();
  const filenameMatches = raw.matchAll(/(?:filename|name)\s*=\s*"?([^"\r\n;]+)"?|\b[\w.-]+\.(?:exe|scr|bat|cmd|vbs|js|ps1|msi|iso|img|apk|jar|hta|lnk|html|htm)\b/gi);
  for (const m of filenameMatches) {
    const candidate = (m[1] || m[0]).trim();
    const lowerCand = candidate.toLowerCase();
    if (rules.riskyEmailExtensions.some((ext) => lowerCand.endsWith(ext))) {
      riskyAttachments.add(candidate);
    }
  }

  if (riskyAttachments.size > 0) {
    riskScore += 32;
    signals.push({
      id: 'email_risky_attachment',
      source: 'email',
      category: 'malware_attachment',
      severity: 'critical',
      scoreDelta: 32,
      title: 'Potentially dangerous attachment file type',
      evidence: Array.from(riskyAttachments).join(', '),
    });
  }

  // Legitimate authentication credit if all three pass and no spoofing
  if (
    spfResult === 'pass' &&
    dkimResult === 'pass' &&
    dmarcResult === 'pass' &&
    !replyToMismatch &&
    !displayNameSpoof
  ) {
    signals.push({
      id: 'email_auth_all_pass',
      source: 'email',
      category: 'legitimate_cue',
      severity: 'info',
      scoreDelta: -18,
      title: 'SPF, DKIM, and DMARC authentication all passed',
      evidence: `Verified sender domain ${fromDomain ?? 'unknown'}`,
    });
  }

  return {
    analysis: {
      fromAddress: fromParsed.address,
      fromDisplayName: fromParsed.displayName,
      replyToAddress: replyToParsed.address,
      spfResult,
      dkimResult,
      dmarcResult,
      replyToMismatch,
      displayNameSpoof,
      riskyAttachments: Array.from(riskyAttachments),
      riskScore: Math.max(0, Math.min(100, riskScore)),
      signals,
    },
    subject,
    bodyText: [subject, bodyPart].filter(Boolean).join('\n'),
  };
}
