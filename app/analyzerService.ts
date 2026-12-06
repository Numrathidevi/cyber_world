import crypto from 'node:crypto';
import {
  InputMode,
  LanguageCode,
  type AnalysisRequest,
  type AnalysisResponse,
  type EmailAnalysisResult,
  type Signal,
  type SkippedCheck,
  type UrlInspectionResult,
} from './types.ts';
import { analyzeEmail } from './detectors/emailAnalyzer.ts';
import { classifyTextLightweight } from './detectors/mlClassifier.ts';
import { analyzeImageScreenshotOrQr } from './detectors/ocrQrAnalyzer.ts';
import { tagSocialEngineeringTactics } from './detectors/tacticTagger.ts';
import { analyzeText } from './detectors/textAnalyzer.ts';
import { extractUrlsFromText, inspectUrl } from './detectors/urlAnalyzer.ts';
import { buildActionGuidance, generateStructuredExplanation } from './explain/explainer.ts';
import { fuseRiskSignals } from './fusion/riskFusion.ts';
import { getThresholdsConfig } from './utils/configLoader.ts';
import { redactPII } from './utils/piiRedactor.ts';
import { hashContent, logEvent, LruContentCache } from './utils/resilience.ts';

const analysisCache = new LruContentCache<AnalysisResponse>();

export class ValidationError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function clearAnalysisCache(): void {
  analysisCache.clear();
}

export async function runScamAnalysis(req: AnalysisRequest): Promise<AnalysisResponse> {
  const startedAt = Date.now();
  const cfg = getThresholdsConfig();
  const mode = req.mode ?? InputMode.TEXT;
  const language: LanguageCode =
    req.language === LanguageCode.HI || req.language === LanguageCode.TA
      ? req.language
      : LanguageCode.EN;

  const rawText = typeof req.text === 'string' ? req.text.trim() : '';
  const rawUrl = typeof req.url === 'string' ? req.url.trim() : '';
  const rawEmail = typeof req.rawEmail === 'string' ? req.rawEmail.trim() : '';
  const imageDataUrl = typeof req.imageDataUrl === 'string' ? req.imageDataUrl.trim() : '';

  if (mode === InputMode.TEXT && !rawText) {
    throw new ValidationError('Please paste a message or SMS to analyze.');
  }
  if (mode === InputMode.URL && !rawUrl) {
    throw new ValidationError('Please enter a URL to inspect.');
  }
  if (mode === InputMode.EMAIL && !rawEmail) {
    throw new ValidationError('Please paste email headers or content to analyze.');
  }
  if (mode === InputMode.IMAGE && !imageDataUrl && !rawText) {
    throw new ValidationError('Please upload a PNG, JPEG, or WebP screenshot or QR image.');
  }
  if (rawText.length > cfg.limits.maxTextLength) {
    throw new ValidationError(`Message exceeds ${cfg.limits.maxTextLength} character limit.`, 413);
  }
  if (rawUrl.length > cfg.limits.maxUrlLength) {
    throw new ValidationError(`URL exceeds ${cfg.limits.maxUrlLength} character limit.`, 413);
  }
  if (rawEmail.length > cfg.limits.maxEmailLength) {
    throw new ValidationError(`Email exceeds ${cfg.limits.maxEmailLength} character limit.`, 413);
  }

  const normalizedKeyMaterial = JSON.stringify({
    mode,
    language,
    rawText,
    rawUrl,
    rawEmail,
    imageHash: imageDataUrl ? hashContent(imageDataUrl) : '',
    useAi: req.useAiExplanation !== false,
  });
  const contentHash = hashContent(normalizedKeyMaterial);

  const cachedHit = analysisCache.get(contentHash);
  if (cachedHit) {
    return {
      ...cachedHit,
      requestId: crypto.randomUUID(),
      cached: true,
      latencyMs: Date.now() - startedAt,
    };
  }

  const skippedChecks: SkippedCheck[] = [];
  let analyzedText = rawText;
  let emailAnalysis: EmailAnalysisResult | null = null;
  let qrDecodedText: string | null = null;
  let extraSignals: Signal[] = [];

  if (mode === InputMode.URL) {
    analyzedText = rawUrl;
  } else if (mode === InputMode.EMAIL) {
    const parsedEmail = analyzeEmail(rawEmail);
    emailAnalysis = parsedEmail.analysis;
    analyzedText = parsedEmail.bodyText || rawEmail;
  } else if (mode === InputMode.IMAGE) {
    if (imageDataUrl) {
      try {
        const imgResult = await analyzeImageScreenshotOrQr(imageDataUrl, rawText, skippedChecks);
        analyzedText = imgResult.extractedText;
        qrDecodedText = imgResult.qrDecodedText;
        extraSignals = imgResult.signals;
      } catch (err) {
        throw new ValidationError(
          err instanceof Error ? err.message : 'Invalid image upload.',
          400,
        );
      }
    }
  }

  // 1. Cheap deterministic rule-based checks first
  const textResult =
    mode === InputMode.URL
      ? {
          riskScore: 0,
          legitimacyCredit: 0,
          signals: [],
          highlights: [],
          hasSafetyDisclaimer: false,
          detectedCategories: [],
        }
      : analyzeText(analyzedText);

  if (extraSignals.length > 0) {
    textResult.signals.push(...extraSignals);
    const extraScore = extraSignals.reduce((acc, s) => acc + Math.max(0, s.scoreDelta), 0);
    textResult.riskScore = Math.min(100, textResult.riskScore + extraScore);
  }

  const extractedUrls =
    mode === InputMode.URL
      ? [rawUrl]
      : extractUrlsFromText(analyzedText);

  const urlInspections: UrlInspectionResult[] = [];
  for (const candidateUrl of extractedUrls.slice(0, 5)) {
    const inspection = await inspectUrl(candidateUrl, skippedChecks);
    urlInspections.push(inspection);
  }

  // 2. Social-engineering tactics & lightweight local ML classifier
  const tactics = tagSocialEngineeringTactics(analyzedText);
  const mlResult = classifyTextLightweight(analyzedText);

  // 3. Risk fusion
  const fused = fuseRiskSignals({
    mode,
    analyzedText,
    textResult,
    urlResults: urlInspections,
    emailResult: emailAnalysis,
    mlResult,
    tactics,
  });

  // 4. PII redaction check before external LLM phrasing
  const piiResult = redactPII(analyzedText);

  // 5. Explanation (LLM phrasing from structured evidence only, with grounded validation & fallback)
  const explanation = await generateStructuredExplanation({
    riskScore: fused.riskScore,
    riskLevel: fused.riskLevel,
    scamType: fused.scamType,
    conflictDetected: fused.conflictDetected,
    blocklistOverride: fused.blocklistOverride,
    signals: fused.allSignals,
    tactics,
    language,
    useAiExplanation: req.useAiExplanation !== false,
    skippedChecks,
  });

  const guidance = buildActionGuidance(fused.scamType, fused.riskLevel, language);

  const limitations = [
    'Automated checks cannot guarantee 100% accuracy on brand-new zero-day scam domains or private offline conversations.',
    'Live link content inspection and external threat-reputation APIs are disabled unless configured, preserving your privacy.',
    'Always verify financial or account requests directly inside your official bank or service app.',
  ];

  const response: AnalysisResponse = {
    requestId: crypto.randomUUID(),
    contentHash,
    cached: false,
    language,
    inputMode: mode,
    analyzedText,
    extractedUrls,
    qrDecodedText,
    riskScore: fused.riskScore,
    riskLevel: fused.riskLevel,
    confidence: fused.confidence,
    scamType: fused.scamType,
    conflictDetected: fused.conflictDetected,
    blocklistOverride: fused.blocklistOverride,
    signals: fused.allSignals,
    highlights: textResult.highlights,
    tactics,
    urlInspections,
    emailAnalysis,
    mlScore: mlResult,
    explanation,
    guidance,
    piiRedactionSummary: {
      redactedBeforeExternalCalls: true,
      redactionCount: piiResult.redactionCount,
      categories: piiResult.categoriesRedacted,
    },
    skippedChecks,
    limitations,
    latencyMs: Date.now() - startedAt,
  };

  analysisCache.set(contentHash, response);
  logEvent('info', 'scam_analysis_completed', {
    mode,
    riskLevel: fused.riskLevel,
    riskScore: fused.riskScore,
    signalCount: fused.allSignals.length,
    latencyMs: response.latencyMs,
    phrasingSource: explanation.phrasingSource,
  });

  return response;
}
