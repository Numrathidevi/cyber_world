/**
 * Lightweight distilled logistic-scoring text classifier trained on scam/legit
 * lexical features. Runs locally in <1ms with zero external model downloads
 * for sustainable, deterministic, low-resource execution.
 */

export interface MlClassificationResult {
  probability: number;
  label: 'scam' | 'legitimate';
  topFeatures: string[];
}

const FEATURE_WEIGHTS: Array<{ pattern: RegExp; weight: number; label: string }> = [
  { pattern: /\b(kyc|pan\s+card|aadhaar)\b.*\b(update|verify|expire|suspend|block)\b/i, weight: 1.9, label: 'kyc_update_threat' },
  { pattern: /\b(share|send|enter|submit)\b.*\b(otp|pin|cvv|mpin|password)\b/i, weight: 2.2, label: 'credential_harvest' },
  { pattern: /\b(account|sim|electricity|card)\b.*\b(block(ed)?|suspend(ed)?|disconnect(ed)?)\b/i, weight: 1.7, label: 'service_cutoff_threat' },
  { pattern: /\b(urgent|immediately|within\s+\d+\s*(hr|hour|min))\b/i, weight: 1.15, label: 'time_pressure' },
  { pattern: /\b(congratulations|lottery|jackpot|lucky\s+draw|claim\s+(your\s+)?prize)\b/i, weight: 1.85, label: 'lottery_lure' },
  { pattern: /\b(registration|processing|clearance|customs)\s*(fee|charge)\b/i, weight: 1.75, label: 'advance_fee' },
  { pattern: /\b(part[- ]?time\s+job|work\s+from\s+home)\b.*\b(telegram|whatsapp|daily)\b/i, weight: 1.8, label: 'task_job_scam' },
  { pattern: /\b(digital\s+arrest|cbi|ncb|customs|arrest\s+warrant)\b/i, weight: 2.0, label: 'authority_extortion' },
  { pattern: /\b(scan\s+qr|upi\s*pin\s+to\s+receive|collect\s+request)\b/i, weight: 2.1, label: 'upi_collect_trap' },
  { pattern: /\bhttps?:\/\/[^\s]*\.(xyz|top|club|online|site|tk|icu)\b/i, weight: 1.6, label: 'suspicious_link_tld' },
  { pattern: /\bbit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy\b/i, weight: 1.0, label: 'shortened_url' },
  // Negative weights (legitimacy features)
  { pattern: /\b(never|do\s+not|don't)\s+share\s+(this\s+)?(otp|pin|cvv)\b/i, weight: -1.8, label: 'otp_safety_warning' },
  { pattern: /\b(credited|debited)\s+(to|from)\s+your\s+a\/c\b/i, weight: -1.5, label: 'standard_bank_tx_alert' },
  { pattern: /\bavailable\s+bal(ance)?\b/i, weight: -1.1, label: 'balance_notice' },
  { pattern: /\bout\s+for\s+delivery\b/i, weight: -0.7, label: 'normal_delivery_status' },
  { pattern: /\bif\s+you\s+did\s+not\s+(request|make|initiate)\b/i, weight: -1.0, label: 'legitimate_dispute_clause' },
];

const BIAS = -1.15; // Prior favoring non-scam to prevent false positives on neutral messages

function sigmoid(z: number): number {
  return 1 / (1 + Math.exp(-z));
}

export function classifyTextLightweight(text: string): MlClassificationResult {
  if (!text.trim()) {
    return { probability: 0.05, label: 'legitimate', topFeatures: [] };
  }

  let logit = BIAS;
  const contributions: Array<{ label: string; absWeight: number }> = [];

  for (const feat of FEATURE_WEIGHTS) {
    if (
      feat.label === 'credential_harvest' &&
      /\b(?:never|do\s+not|don't)\s+(?:share|send|enter)\b/i.test(text)
    ) {
      continue;
    }
    if (feat.pattern.test(text)) {
      logit += feat.weight;
      if (feat.weight > 0) {
        contributions.push({ label: feat.label, absWeight: feat.weight });
      }
    }
  }

  const probability = Number(sigmoid(logit).toFixed(4));
  const topFeatures = contributions
    .sort((a, b) => b.absWeight - a.absWeight)
    .slice(0, 4)
    .map((c) => c.label);

  return {
    probability,
    label: probability >= 0.5 ? 'scam' : 'legitimate',
    topFeatures,
  };
}
