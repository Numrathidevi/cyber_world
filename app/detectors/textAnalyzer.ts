import type { HighlightSpan, Signal } from '../types.ts';
import { getRulesConfig } from '../utils/configLoader.ts';

export interface TextAnalysisResult {
  riskScore: number;
  legitimacyCredit: number;
  signals: Signal[];
  highlights: HighlightSpan[];
  hasSafetyDisclaimer: boolean;
  detectedCategories: string[];
}

const CATEGORY_META: Record<
  string,
  { title: string; reason: string; severity: 'low' | 'medium' | 'high' | 'critical' }
> = {
  urgency: {
    title: 'Artificial time pressure',
    reason: 'Creates panic or a strict deadline so you act without checking.',
    severity: 'medium',
  },
  threats: {
    title: 'Account block or legal threat',
    reason: 'Threatens suspension, arrest, or penalty to force compliance.',
    severity: 'high',
  },
  credentialRequest: {
    title: 'Sensitive credential or KYC request',
    reason: 'Asks you to submit or share an OTP, PIN, password, CVV, or KYC details.',
    severity: 'critical',
  },
  paymentRequest: {
    title: 'Suspicious payment or fee demand',
    reason: 'Requests upfront fees, gift cards, crypto, or scanning a QR/entering UPI PIN to receive money.',
    severity: 'high',
  },
  fakeReward: {
    title: 'Too-good-to-be-true reward or job offer',
    reason: 'Promises unexpected cash prizes, refunds, or unrealistic daily income.',
    severity: 'high',
  },
  impersonation: {
    title: 'Bank, brand, or government impersonation cue',
    reason: 'Invokes a trusted institution alongside risky action triggers.',
    severity: 'medium',
  },
  isolation: {
    title: 'Secrecy or isolation pressure',
    reason: 'Tells you not to inform family/bank or simulates a "digital arrest".',
    severity: 'critical',
  },
};

function mergeOverlappingHighlights(spans: HighlightSpan[]): HighlightSpan[] {
  if (spans.length === 0) return [];
  const severityRank: Record<HighlightSpan['severity'], number> = {
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
  };
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: HighlightSpan[] = [sorted[0]];

  for (let i = 1; i < sorted.length; i += 1) {
    const prev = merged[merged.length - 1];
    const curr = sorted[i];
    if (curr.start < prev.end) {
      if (severityRank[curr.severity] > severityRank[prev.severity]) {
        prev.severity = curr.severity;
        prev.category = curr.category;
        prev.reason = curr.reason;
      }
      prev.end = Math.max(prev.end, curr.end);
      // Note: text slice will be refreshed from original string by caller if needed
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

export function analyzeText(input: string): TextAnalysisResult {
  const text = (input ?? '').trim();
  if (!text) {
    return {
      riskScore: 0,
      legitimacyCredit: 0,
      signals: [],
      highlights: [],
      hasSafetyDisclaimer: false,
      detectedCategories: [],
    };
  }

  const rules = getRulesConfig();
  const signals: Signal[] = [];
  const rawHighlights: HighlightSpan[] = [];
  const detectedCategories: string[] = [];

  let totalScore = 0;

  for (const [category, config] of Object.entries(rules.textSignals)) {
    const matchedSnippets = new Set<string>();
    for (const patternStr of config.patterns) {
      const regex = new RegExp(patternStr, 'gi');
      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        if (match[0].length === 0) break;
        const prefix = text.slice(Math.max(0, match.index - 28), match.index);
        if (
          (category === 'credentialRequest' || category === 'paymentRequest') &&
          /\b(?:never|do\s+not|don't|not\s+to|will\s+never\s+ask\s+(?:you\s+)?to)\s*$/i.test(prefix)
        ) {
          continue;
        }
        const snippet = match[0];
        matchedSnippets.add(snippet);
        const meta = CATEGORY_META[category] ?? {
          title: category,
          reason: 'Suspicious phrase detected.',
          severity: 'medium' as const,
        };
        rawHighlights.push({
          start: match.index,
          end: match.index + snippet.length,
          text: snippet,
          category,
          reason: meta.reason,
          severity: meta.severity,
        });
      }
    }

    if (matchedSnippets.size > 0) {
      detectedCategories.push(category);
      // Diminishing marginal return for multiple hits in the same category
      const bonus = Math.min(10, (matchedSnippets.size - 1) * 4);
      const delta = config.weight + bonus;
      totalScore += delta;
      const meta = CATEGORY_META[category];
      signals.push({
        id: `text_${category}`,
        source: 'text',
        category,
        severity: meta?.severity ?? 'medium',
        scoreDelta: delta,
        title: meta?.title ?? category,
        evidence: Array.from(matchedSnippets).slice(0, 3).join(' | '),
      });
    }
  }

  // Check legitimate safety disclaimers (reduces false positives on real bank OTPs / tx alerts)
  let disclaimerHits = 0;
  const disclaimerMatches: string[] = [];
  for (const patternStr of rules.legitimateSafetyDisclaimers) {
    const regex = new RegExp(patternStr, 'i');
    const match = regex.exec(text);
    if (match) {
      disclaimerHits += 1;
      disclaimerMatches.push(match[0]);
    }
  }

  const hasSafetyDisclaimer = disclaimerHits > 0;
  let legitimacyCredit = 0;
  if (hasSafetyDisclaimer) {
    legitimacyCredit = Math.min(28, disclaimerHits * 14);
    signals.push({
      id: 'text_legitimate_disclaimer',
      source: 'text',
      category: 'legitimate_cue',
      severity: 'info',
      scoreDelta: -legitimacyCredit,
      title: 'Standard bank security warning present',
      evidence: disclaimerMatches.slice(0, 2).join(' | '),
    });
  }

  // Multi-tactic compound multiplier: genuine scams often combine urgency/threat + credential/payment
  const hasPressure = detectedCategories.includes('urgency') || detectedCategories.includes('threats') || detectedCategories.includes('isolation');
  const hasActionAsk = detectedCategories.includes('credentialRequest') || detectedCategories.includes('paymentRequest');
  if (hasPressure && hasActionAsk) {
    totalScore += 15;
    signals.push({
      id: 'text_compound_pressure_ask',
      source: 'text',
      category: 'compound_pattern',
      severity: 'high',
      scoreDelta: 15,
      title: 'Combined pressure and credential/payment demand',
      evidence: 'Urgency or threat combined with sensitive request',
    });
  }

  // Excessive shouting / exclamation density mild indicator when paired with other signals
  const letters = text.replace(/[^a-zA-Z]/g, '');
  const upperLetters = text.replace(/[^A-Z]/g, '');
  if (letters.length >= 20 && upperLetters.length / letters.length > 0.55 && totalScore > 0) {
    totalScore += 6;
    signals.push({
      id: 'text_excessive_caps',
      source: 'text',
      category: 'formatting',
      severity: 'low',
      scoreDelta: 6,
      title: 'Excessive uppercase formatting',
      evidence: 'Over 55% uppercase characters',
    });
  }

  const mergedHighlights = mergeOverlappingHighlights(rawHighlights).map((span) => ({
    ...span,
    text: text.slice(span.start, span.end),
  }));

  const netScore = Math.max(0, Math.min(100, totalScore - (hasActionAsk ? Math.floor(legitimacyCredit * 0.35) : legitimacyCredit)));

  return {
    riskScore: netScore,
    legitimacyCredit,
    signals,
    highlights: mergedHighlights,
    hasSafetyDisclaimer,
    detectedCategories,
  };
}
