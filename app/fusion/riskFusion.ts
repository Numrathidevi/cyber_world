import {
  InputMode,
  RiskLevel,
  ScamType,
  type EmailAnalysisResult,
  type Signal,
  type TacticMatch,
  type UrlInspectionResult,
} from '../types.ts';
import type { MlClassificationResult } from '../detectors/mlClassifier.ts';
import type { TextAnalysisResult } from '../detectors/textAnalyzer.ts';
import { getThresholdsConfig } from '../utils/configLoader.ts';

export interface FusionInput {
  mode: InputMode;
  analyzedText: string;
  textResult: TextAnalysisResult;
  urlResults: UrlInspectionResult[];
  emailResult: EmailAnalysisResult | null;
  mlResult: MlClassificationResult;
  tactics: TacticMatch[];
  hasQrOrOcrSignals?: boolean;
}

export interface FusionOutput {
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  scamType: ScamType;
  conflictDetected: boolean;
  blocklistOverride: boolean;
  allSignals: Signal[];
}

function inferScamType(
  text: string,
  riskLevel: RiskLevel,
  textResult: TextAnalysisResult,
  urlResults: UrlInspectionResult[],
  emailResult: EmailAnalysisResult | null,
): ScamType {
  if (riskLevel === RiskLevel.LOW) {
    return ScamType.LEGITIMATE;
  }

  const lower = text.toLowerCase();
  if (/digital\s+arrest|cbi|ncb|arrest\s+warrant|police\s+case/i.test(lower)) {
    return ScamType.DIGITAL_ARREST_SCAM;
  }
  if (/upi|qr\s*code|collect\s+request|gpay|phonepe|paytm/i.test(lower) && textResult.detectedCategories.includes('paymentRequest')) {
    return ScamType.UPI_PAYMENT_SCAM;
  }
  if (/part[- ]?time\s+job|work\s+from\s+home|telegram.*earn|daily\s+income/i.test(lower)) {
    return ScamType.JOB_SCAM;
  }
  if (/parcel|customs|fedex|dhl|india\s+post|delivery.*fee/i.test(lower)) {
    return ScamType.DELIVERY_SCAM;
  }
  if (/lottery|jackpot|prize|won|cashback|lucky\s+draw|refund/i.test(lower) && textResult.detectedCategories.includes('fakeReward')) {
    return ScamType.FAKE_OFFER_LOTTERY;
  }
  if (/kyc|pan|aadhaar|sbi|hdfc|icici|axis|bank|netbanking/i.test(lower)) {
    return ScamType.KYC_BANK_SCAM;
  }
  if (/anydesk|teamviewer|tech\s+support|microsoft.*virus|remote\s+access/i.test(lower)) {
    return ScamType.TECH_SUPPORT_IMPERSONATION;
  }
  if (emailResult && emailResult.riskScore >= 40) {
    return ScamType.PHISHING;
  }
  if (urlResults.some((u) => u.riskScore >= 40) && text.trim().length < 160) {
    return ScamType.SUSPICIOUS_LINK;
  }
  return ScamType.PHISHING;
}

export function fuseRiskSignals(input: FusionInput): FusionOutput {
  const cfg = getThresholdsConfig();
  const maxUrlScore = input.urlResults.reduce((acc, u) => Math.max(acc, u.riskScore), 0);
  const mlScore100 = Math.round(input.mlResult.probability * 100);

  const allSignals: Signal[] = [
    ...input.textResult.signals,
    ...input.urlResults.flatMap((u) => u.signals),
    ...(input.emailResult ? input.emailResult.signals : []),
  ];

  if (input.mlResult.probability >= 0.55) {
    allSignals.push({
      id: 'ml_classifier_positive',
      source: 'ml',
      category: 'ml_classification',
      severity: input.mlResult.probability >= 0.8 ? 'high' : 'medium',
      scoreDelta: Math.round((input.mlResult.probability - 0.5) * 30),
      title: 'Language model matches known scam phrasing',
      evidence: input.mlResult.topFeatures.join(', ') || 'Scam probability elevated',
    });
  }

  // Determine modality weights dynamically based on available inputs
  let weightedSum = 0;
  let weightTotal = 0;

  const hasText = input.analyzedText.trim().length > 0;
  const hasUrls = input.urlResults.length > 0;
  const hasEmail = input.emailResult !== null;

  if (input.mode === InputMode.URL && hasUrls) {
    weightedSum = maxUrlScore * 0.92 + mlScore100 * 0.08;
    weightTotal = 1;
  } else {
    if (hasText) {
      weightedSum += input.textResult.riskScore * cfg.weights.textRules;
      weightTotal += cfg.weights.textRules;

      weightedSum += mlScore100 * cfg.weights.mlModel;
      weightTotal += cfg.weights.mlModel;
    }
    if (hasUrls) {
      weightedSum += maxUrlScore * cfg.weights.urlAnalysis;
      weightTotal += cfg.weights.urlAnalysis;
    }
    if (hasEmail && input.emailResult) {
      weightedSum += input.emailResult.riskScore * cfg.weights.emailAuth;
      weightTotal += cfg.weights.emailAuth;
    }
  }

  let fusedScore = weightTotal > 0 ? Math.round(weightedSum / weightTotal) : 0;

  // High-severity single-channel escalation: if any single detector is critically high, don't let neutral channels overly dilute it
  const peakChannel = Math.max(
    input.textResult.riskScore,
    maxUrlScore,
    input.emailResult?.riskScore ?? 0,
  );
  if (peakChannel >= 75) {
    fusedScore = Math.max(fusedScore, Math.round(peakChannel * 0.88));
  } else if (peakChannel >= 50) {
    fusedScore = Math.max(fusedScore, Math.round(peakChannel * 0.78));
  }

  // Hard override for blocklisted or reputation-flagged URLs
  const blocklistOverride = input.urlResults.some(
    (u) => u.isBlocklisted || u.reputationStatus === 'flagged',
  );
  if (blocklistOverride) {
    fusedScore = Math.max(fusedScore, cfg.blocklistOverrideMinScore);
  }

  // Apply legitimate email authentication credit when all auth checks pass cleanly
  const emailAuthAllPass =
    input.emailResult !== null &&
    input.emailResult.spfResult === 'pass' &&
    input.emailResult.dkimResult === 'pass' &&
    input.emailResult.dmarcResult === 'pass' &&
    !input.emailResult.replyToMismatch &&
    !input.emailResult.displayNameSpoof &&
    input.emailResult.riskyAttachments.length === 0;
  if (emailAuthAllPass && !blocklistOverride) {
    fusedScore = Math.max(0, fusedScore - 15);
  }

  // If every URL in a message is an official trusted domain and there are no threats/urgency/payment asks, reduce false positive risk
  const allUrlsTrusted =
    hasUrls &&
    input.urlResults.every((u) => u.isTrustedDomain && !u.hasAtSymbol && !u.hasHomograph);
  const hasHighRiskTextCue =
    input.textResult.detectedCategories.includes('threats') ||
    input.textResult.detectedCategories.includes('urgency') ||
    input.textResult.detectedCategories.includes('paymentRequest') ||
    input.textResult.detectedCategories.includes('isolation');
  if (allUrlsTrusted && !hasHighRiskTextCue && !blocklistOverride) {
    fusedScore = Math.max(0, fusedScore - 18);
  }

  // Conflict detection: e.g. trusted domain or official bank OTP warning paired with moderate risk triggers
  const hasTrustedUrl = input.urlResults.some((u) => u.isTrustedDomain) && !blocklistOverride;
  const hasStrongLegitCue = input.textResult.hasSafetyDisclaimer || hasTrustedUrl;
  const positiveSignals = allSignals.filter((s) => s.scoreDelta > 0);
  const spread = Math.abs(input.textResult.riskScore - maxUrlScore);

  const conflictDetected =
    !blocklistOverride &&
    ((hasStrongLegitCue && fusedScore >= 20 && fusedScore < 72) ||
      (hasUrls && hasText && spread >= cfg.conflictSpreadThreshold && fusedScore >= 22 && fusedScore < 65));

  if (conflictDetected && fusedScore >= 55 && hasTrustedUrl) {
    // Soften borderline false positive when official domain is verified and not blocklisted
    fusedScore = Math.min(fusedScore, 52);
  }

  fusedScore = Math.max(0, Math.min(100, fusedScore));

  let riskLevel: RiskLevel;
  if (fusedScore <= cfg.riskLevels.lowMax) {
    riskLevel = RiskLevel.LOW;
  } else if (fusedScore <= cfg.riskLevels.mediumMax) {
    riskLevel = RiskLevel.MEDIUM;
  } else if (fusedScore <= cfg.riskLevels.highMax) {
    riskLevel = RiskLevel.HIGH;
  } else {
    riskLevel = RiskLevel.CRITICAL;
  }

  // Enforce hard override minimum High
  if (blocklistOverride && (riskLevel === RiskLevel.LOW || riskLevel === RiskLevel.MEDIUM)) {
    riskLevel = RiskLevel.HIGH;
  }

  // Honest confidence calculation based on signal agreement & input richness
  let confidence = 0.65;
  if (blocklistOverride) {
    confidence = 0.96;
  } else if (conflictDetected) {
    confidence = 0.54;
  } else if (positiveSignals.length >= 3 && fusedScore >= 65) {
    confidence = 0.91;
  } else if (positiveSignals.length === 0 && fusedScore <= 15 && input.analyzedText.length >= 25) {
    confidence = 0.86;
  } else if (input.analyzedText.length < 20 && !hasUrls && !hasEmail) {
    confidence = 0.45;
  } else {
    confidence = Number((0.68 + Math.min(0.22, positiveSignals.length * 0.05)).toFixed(2));
  }

  const scamType = inferScamType(
    input.analyzedText,
    riskLevel,
    input.textResult,
    input.urlResults,
    input.emailResult,
  );

  return {
    riskScore: fusedScore,
    riskLevel,
    confidence,
    scamType,
    conflictDetected,
    blocklistOverride,
    allSignals,
  };
}
