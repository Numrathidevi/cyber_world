export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type InputMode = 'text' | 'url' | 'email' | 'image';
export type LanguageCode = 'en' | 'hi' | 'ta';

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  authProvider: 'local' | 'google';
  preferredLanguage: LanguageCode;
  createdAt: string;
}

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
  tactic: string;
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
  spfResult: string;
  dkimResult: string;
  dmarcResult: string;
  replyToMismatch: boolean;
  displayNameSpoof: string | null;
  riskyAttachments: string[];
  riskScore: number;
  signals: Signal[];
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
  scamType: string;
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
  explanation: {
    verdict: string;
    headline: string;
    whyRisky: string;
    simpleSummary: string;
    learningTip: string;
    phrasingSource: 'gemini' | 'anthropic' | 'rule_template';
    validatedClaims: number;
  };
  guidance: {
    doSteps: string[];
    dontSteps: string[];
    reportingLinks: Array<{
      label: string;
      url: string;
      detail: string;
    }>;
    incidentChecklist: string[];
  };
  piiRedactionSummary: {
    redactedBeforeExternalCalls: boolean;
    redactionCount: number;
    categories: string[];
  };
  skippedChecks: Array<{ check: string; reason: string }>;
  limitations: string[];
  latencyMs: number;
}
