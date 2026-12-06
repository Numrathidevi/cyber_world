import { describe, expect, it } from 'vitest';
import { analyzeText } from '../app/detectors/textAnalyzer.ts';
import { inspectUrl } from '../app/detectors/urlAnalyzer.ts';
import { tagSocialEngineeringTactics } from '../app/detectors/tacticTagger.ts';
import { classifyTextLightweight } from '../app/detectors/mlClassifier.ts';
import { fuseRiskSignals } from '../app/fusion/riskFusion.ts';
import { redactPII } from '../app/utils/piiRedactor.ts';
import { validateOutboundUrlSyntax } from '../app/utils/ssrfGuard.ts';
import { runScamAnalysis } from '../app/analyzerService.ts';
import { InputMode, RiskLevel } from '../app/types.ts';

describe('Phase 1: Core Detectors, Fusion, PII & SSRF', () => {
  it('flags fake SBI KYC scam SMS as High/Critical with inline highlights', async () => {
    const sms =
      'URGENT: Your SBI YONO account will be blocked today! Update your PAN & KYC within 2 hours at http://sbi-kyc-update.com or share OTP to avoid suspension.';
    const res = await runScamAnalysis({ mode: InputMode.TEXT, text: sms, useAiExplanation: false });
    expect([RiskLevel.HIGH, RiskLevel.CRITICAL]).toContain(res.riskLevel);
    expect(res.riskScore).toBeGreaterThanOrEqual(75);
    expect(res.blocklistOverride).toBe(true);
    expect(res.highlights.length).toBeGreaterThan(0);
    expect(res.tactics.some((t) => t.tactic === 'Urgency')).toBe(true);
  });

  it('does NOT falsely flag a genuine bank OTP alert with safety warning', async () => {
    const legit =
      '849201 is your OTP for txn of Rs. 1,450 at Amazon via HDFC Bank Card ending 4821. Valid for 10 mins. Do NOT share this OTP with anyone.';
    const res = await runScamAnalysis({ mode: InputMode.TEXT, text: legit, useAiExplanation: false });
    expect(res.riskLevel).toBe(RiskLevel.LOW);
    expect(res.riskScore).toBeLessThanOrEqual(24);
  });

  it('detects URL typosquatting, @ symbol, IP literal, and shorteners', async () => {
    const ipUrl = await inspectUrl('http://192.168.1.1/login');
    expect(ipUrl.isIpLiteral).toBe(true);
    expect(ipUrl.riskScore).toBeGreaterThanOrEqual(45);

    const typo = await inspectUrl('https://hdfcbnak.com/kyc');
    expect(typo.typosquatTarget).toBe('hdfcbank.com');
    expect(typo.riskScore).toBeGreaterThanOrEqual(34);

    const atUrl = await inspectUrl('https://google.com@evil-login.xyz/auth');
    expect(atUrl.hasAtSymbol).toBe(true);
    expect(atUrl.suspiciousTld).toBe(true);

    const short = await inspectUrl('https://bit.ly/3xFakeOffer');
    expect(short.isShortener).toBe(true);
  });

  it('enforces hard override to High for blocklisted URLs and flags conflict on mixed cues', async () => {
    const textResult = analyzeText('Verify account notice. Never share OTP with anyone.');
    const blockedUrl = await inspectUrl('https://sbi-kyc-update.com/login');
    const mlResult = classifyTextLightweight('Verify account');
    const tactics = tagSocialEngineeringTactics('Verify account');

    const fused = fuseRiskSignals({
      mode: InputMode.TEXT,
      analyzedText: 'Verify account notice. Never share OTP with anyone.',
      textResult,
      urlResults: [blockedUrl],
      emailResult: null,
      mlResult,
      tactics,
    });
    expect(fused.blocklistOverride).toBe(true);
    expect([RiskLevel.HIGH, RiskLevel.CRITICAL]).toContain(fused.riskLevel);

    // Conflict scenario: trusted domain + moderate urgency
    const urgentText = analyzeText('Urgent action required within 2 hours to confirm your account at https://www.sbi.co.in');
    const trustedUrl = await inspectUrl('https://www.sbi.co.in');
    const conflictFused = fuseRiskSignals({
      mode: InputMode.TEXT,
      analyzedText: 'Urgent action required within 2 hours to confirm your account at https://www.sbi.co.in',
      textResult: urgentText,
      urlResults: [trustedUrl],
      emailResult: null,
      mlResult: classifyTextLightweight('Urgent action required within 2 hours'),
      tactics: tagSocialEngineeringTactics('Urgent action required within 2 hours'),
    });
    expect(conflictFused.conflictDetected).toBe(true);
  });

  it('redacts PII (OTP, card, phone, email, UPI ID) before external calls', () => {
    const raw =
      'My OTP is 482910, card 4111 2222 3333 4444, phone +91 9876543210, email user@example.com, UPI rahul@okaxis';
    const red = redactPII(raw);
    expect(red.redactedText).not.toContain('482910');
    expect(red.redactedText).not.toContain('4111');
    expect(red.redactedText).not.toContain('9876543210');
    expect(red.redactedText).not.toContain('user@example.com');
    expect(red.redactedText).not.toContain('rahul@okaxis');
    expect(red.redactionCount).toBeGreaterThanOrEqual(5);
  });

  it('blocks SSRF internal/localhost/cloud metadata URLs', () => {
    expect(validateOutboundUrlSyntax('http://127.0.0.1:8080/admin').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('http://localhost:3000').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('http://169.254.169.254/latest/meta-data/').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('http://10.0.0.5/secret').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('javascript:alert(1)').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('https://example.com').allowed).toBe(true);
  });
});
