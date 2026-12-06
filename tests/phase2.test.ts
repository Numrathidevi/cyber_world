import { describe, expect, it } from 'vitest';
import { PNG } from 'pngjs';
import { analyzeEmail } from '../app/detectors/emailAnalyzer.ts';
import { validateImageDataUrl, analyzeImageScreenshotOrQr } from '../app/detectors/ocrQrAnalyzer.ts';
import { runScamAnalysis } from '../app/analyzerService.ts';
import { InputMode, RiskLevel } from '../app/types.ts';

describe('Phase 2: Email Analyzer, Screenshot/QR Validation, and Tactic Tagging', () => {
  it('flags spoofed phishing email with SPF/DKIM/DMARC fail, Reply-To mismatch, display-name spoof, and risky attachment', async () => {
    const rawEmail = [
      'From: "SBI Security Compliance" <alerts99@gmail.com>',
      'Reply-To: verify-desk@sbi-kyc-update.com',
      'Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail',
      'Subject: Final Warning: Account Suspended Today',
      'Content-Disposition: attachment; filename="KYC_Form.pdf.exe"',
      '',
      'Urgent! Update your PAN & KYC within 2 hours at http://sbi-kyc-update.com or share your OTP.',
    ].join('\n');

    const parsed = analyzeEmail(rawEmail);
    expect(parsed.analysis.spfResult).toBe('fail');
    expect(parsed.analysis.dkimResult).toBe('fail');
    expect(parsed.analysis.dmarcResult).toBe('fail');
    expect(parsed.analysis.replyToMismatch).toBe(true);
    expect(parsed.analysis.displayNameSpoof).toBe('sbi');
    expect(parsed.analysis.riskyAttachments).toContain('KYC_Form.pdf.exe');

    const full = await runScamAnalysis({
      mode: InputMode.EMAIL,
      rawEmail,
      useAiExplanation: false,
    });
    expect([RiskLevel.HIGH, RiskLevel.CRITICAL]).toContain(full.riskLevel);
    expect(full.riskScore).toBeGreaterThanOrEqual(80);
  });

  it('accepts authenticated legitimate bank email without false positive', async () => {
    const legitEmail = [
      'From: "HDFC Bank Alerts" <alerts@hdfcbank.com>',
      'Reply-To: alerts@hdfcbank.com',
      'Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass',
      'Subject: Monthly Statement Ready',
      '',
      'Your monthly account statement is ready inside your official HDFC mobile app. Never share your OTP or password with anyone.',
    ].join('\n');

    const res = await runScamAnalysis({
      mode: InputMode.EMAIL,
      rawEmail: legitEmail,
      useAiExplanation: false,
    });
    expect(res.riskLevel).toBe(RiskLevel.LOW);
    expect(res.emailAnalysis?.spfResult).toBe('pass');
    expect(res.emailAnalysis?.replyToMismatch).toBe(false);
  });

  it('rejects SVG or spoofed image payloads cleanly', () => {
    const svgData = `data:image/svg+xml;base64,${Buffer.from('<svg onload="alert(1)"></svg>').toString('base64')}`;
    expect(() => validateImageDataUrl(svgData)).toThrow();

    const fakePng = `data:image/png;base64,${Buffer.from('not-a-real-png').toString('base64')}`;
    expect(() => validateImageDataUrl(fakePng)).toThrow();
  });

  it('analyzes valid PNG screenshot + caption text safely even when OCR key is absent', async () => {
    const png = new PNG({ width: 16, height: 16 });
    png.data.fill(255);
    const buf = PNG.sync.write(png);
    const dataUrl = `data:image/png;base64,${buf.toString('base64')}`;

    const skipped: Array<{ check: string; reason: string }> = [];
    const prevKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    const out = await analyzeImageScreenshotOrQr(
      dataUrl,
      'Scan QR code and enter your UPI PIN to receive Rs 5000 cashback today',
      skipped,
    );
    if (prevKey) process.env.GEMINI_API_KEY = prevKey;

    expect(out.extractedText).toContain('UPI PIN');
    expect(skipped.length).toBeGreaterThanOrEqual(1);
  });
});
