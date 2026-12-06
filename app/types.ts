export const RiskLevel = {
  LOW: 'Low',
  MEDIUM: 'Medium',
  HIGH: 'High',
  CRITICAL: 'Critical',
} as const;
export type RiskLevel = (typeof RiskLevel)[keyof typeof RiskLevel];

export const VerdictStatus = {
  SAFE: 'Safe',
  SUSPICIOUS_VERIFY: 'Suspicious, verify before acting',
  LIKELY_SCAM: 'Likely Scam',
  HIGH_RISK_SCAM: 'Confirmed High-Risk Scam',
} as const;
export type VerdictStatus = (typeof VerdictStatus)[keyof typeof VerdictStatus];

export const InputMode = {
  TEXT: 'text',
  URL: 'url',
  EMAIL: 'email',
  IMAGE: 'image',
} as const;
export type InputMode = (typeof InputMode)[keyof typeof InputMode];

export const LanguageCode = {
  EN: 'en',
  HI: 'hi',
  TA: 'ta',
} as const;
export type LanguageCode = (typeof LanguageCode)[keyof typeof LanguageCode];

export const TacticType = {
  URGENCY: 'Urgency',
  AUTHORITY: 'Authority',
  FEAR: 'Fear',
  SCARCITY: 'Scarcity',
  GREED: 'Greed',
  ISOLATION: 'Isolation',
} as const;
export type TacticType = (typeof TacticType)[keyof typeof TacticType];

export const ScamType = {
  PHISHING: 'phishing',
  KYC_BANK_SCAM: 'kyc_bank_scam',
  UPI_PAYMENT_SCAM: 'upi_payment_scam',
  FAKE_OFFER_LOTTERY: 'fake_offer_lottery',
  JOB_SCAM: 'job_scam',
  DELIVERY_SCAM: 'delivery_scam',
  TECH_SUPPORT_IMPERSONATION: 'tech_support_impersonation',
  DIGITAL_ARREST_SCAM: 'digital_arrest_scam',
  SUSPICIOUS_LINK: 'suspicious_link',
  LEGITIMATE: 'legitimate',
} as const;
export type ScamType = (typeof ScamType)[keyof typeof ScamType];

export interface Signal {
  id: string;
  source: 'text' | 'url' | 'email' | 'ml' | 'ocr_qr';
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  scoreDelta: number;
  title: string;
  evidence: string;
}

export interface HighlightSpan {
  start: number;
  end: number;
  text: string;
  category: string;
  reason: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
}

export interface TacticMatch {
  tactic: TacticType;
  score: number;
  evidence: string[];
  description: string;
}

export interface UrlInspectionResult {
  url: string;
  normalizedUrl: string;
  hostname: string;
  isHttps: boolean;
  isIpLiteral: boolean;
  hasAtSymbol: boolean;
  isShortener: boolean;
  hasHomograph: boolean;
  typosquatTarget: string | null;
  isBlocklisted: boolean;
  isTrustedDomain: boolean;
  subdomainCount: number;
  hyphenCount: number;
  suspiciousTld: boolean;
  domainAgeDays: number | null;
  reputationStatus: 'clean' | 'flagged' | 'skipped' | 'error';
  riskScore: number;
  signals: Signal[];
}

export interface EmailAnalysisResult {
  fromAddress: string | null;
  fromDisplayName: string | null;
  replyToAddress: string | null;
  spfResult: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unknown';
  dkimResult: 'pass' | 'fail' | 'none' | 'unknown';
  dmarcResult: 'pass' | 'fail' | 'none' | 'unknown';
  replyToMismatch: boolean;
  displayNameSpoof: string | null;
  riskyAttachments: string[];
  riskScore: number;
  signals: Signal[];
}

export interface SkippedCheck {
  check: string;
  reason: string;
}

export interface ActionGuidance {
  doSteps: string[];
  dontSteps: string[];
  reportingLinks: Array<{
    label: string;
    url: string;
    detail: string;
  }>;
  incidentChecklist: string[];
}

export interface AnalysisExplanation {
  verdict: VerdictStatus;
  headline: string;
  whyRisky: string;
  simpleSummary: string;
  learningTip: string;
  phrasingSource: 'gemini' | 'anthropic' | 'rule_template';
  validatedClaims: number;
}

export interface AnalysisRequest {
  mode: InputMode;
  text?: string;
  url?: string;
  rawEmail?: string;
  imageDataUrl?: string;
  language?: LanguageCode;
  useAiExplanation?: boolean;
}

export interface AnalysisResponse {
  requestId: string;
  contentHash: string;
  cached: boolean;
  language: LanguageCode;
  inputMode: InputMode;
  analyzedText: string;
  extractedUrls: string[];
  qrDecodedText: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  scamType: ScamType;
  conflictDetected: boolean;
  blocklistOverride: boolean;
  signals: Signal[];
  highlights: HighlightSpan[];
  tactics: TacticMatch[];
  urlInspections: UrlInspectionResult[];
  emailAnalysis: EmailAnalysisResult | null;
  mlScore: {
    probability: number;
    label: 'scam' | 'legitimate';
    topFeatures: string[];
  };
  explanation: AnalysisExplanation;
  guidance: ActionGuidance;
  piiRedactionSummary: {
    redactedBeforeExternalCalls: boolean;
    redactionCount: number;
    categories: string[];
  };
  skippedChecks: SkippedCheck[];
  limitations: string[];
  latencyMs: number;
}

export interface FeedbackInput {
  contentHash: string;
  predictedLevel: RiskLevel;
  predictedScore: number;
  userLabel: 'scam' | 'safe' | 'unsure';
  scamType?: string;
  comment?: string;
}
