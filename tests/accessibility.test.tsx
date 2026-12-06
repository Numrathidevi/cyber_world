// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRoot } from 'react-dom/client';
import { flushSync } from 'react-dom';
import { MemoryRouter } from 'react-router-dom';
import axe from 'axe-core';
import App from '../src/App.tsx';
import { TopBar } from '../src/components/TopBar.tsx';
import { ResultPanel } from '../src/components/ResultPanel.tsx';
import { AuthProvider } from '../src/context/AuthContext.tsx';
import { UI_TRANSLATIONS } from '../src/i18n/translations.ts';
import type { AnalysisResponse } from '../src/types.ts';

const MOCK_RESULT: AnalysisResponse = {
  requestId: 'req-1',
  contentHash: 'a'.repeat(64),
  cached: false,
  language: 'en',
  inputMode: 'text',
  analyzedText: 'URGENT: Update KYC <script>alert(1)</script> at http://sbi-kyc-update.com',
  extractedUrls: ['http://sbi-kyc-update.com'],
  qrDecodedText: null,
  riskScore: 95,
  riskLevel: 'Critical',
  confidence: 0.96,
  scamType: 'kyc_bank_scam',
  conflictDetected: false,
  blocklistOverride: true,
  signals: [
    {
      id: 'text_urgency',
      source: 'text',
      category: 'urgency',
      severity: 'medium',
      scoreDelta: 18,
      title: 'Artificial time pressure',
      evidence: 'URGENT',
    },
  ],
  highlights: [
    {
      start: 0,
      end: 6,
      text: 'URGENT',
      category: 'urgency',
      reason: 'Creates panic or a strict deadline.',
      severity: 'medium',
    },
  ],
  tactics: [
    {
      tactic: 'Urgency',
      score: 35,
      evidence: ['URGENT'],
      description: 'Pressures you to act immediately.',
    },
  ],
  urlInspections: [
    {
      url: 'http://sbi-kyc-update.com',
      normalizedUrl: 'http://sbi-kyc-update.com/',
      hostname: 'sbi-kyc-update.com',
      isHttps: false,
      isIpLiteral: false,
      hasAtSymbol: false,
      isShortener: false,
      hasHomograph: false,
      typosquatTarget: 'sbi',
      isBlocklisted: true,
      isTrustedDomain: false,
      subdomainCount: 0,
      hyphenCount: 2,
      suspiciousTld: false,
      domainAgeDays: null,
      reputationStatus: 'skipped',
      riskScore: 95,
      signals: [],
    },
  ],
  emailAnalysis: null,
  mlScore: { probability: 0.9, label: 'scam', topFeatures: ['kyc_update_threat'] },
  explanation: {
    verdict: 'Confirmed High-Risk Scam',
    headline: 'Fake Bank / KYC Scam (Critical Risk)',
    whyRisky: 'Detected artificial time pressure and a blocklisted domain.',
    simpleSummary: 'Not Safe — do not click, reply, or pay.',
    learningTip: 'Spot the scam: Real banks never ask for KYC over SMS links.',
    phrasingSource: 'rule_template',
    validatedClaims: 1,
  },
  guidance: {
    doSteps: ['Open your official bank app directly.'],
    dontSteps: ['Do NOT click links or share OTPs.'],
    reportingLinks: [
      { label: 'National Cyber Crime Portal (India)', url: 'https://cybercrime.gov.in', detail: 'Portal' },
      { label: 'Cyber Fraud Helpline: 1930', url: 'tel:1930', detail: 'Helpline' },
    ],
    incidentChecklist: ['Call 1930 immediately.'],
  },
  piiRedactionSummary: { redactedBeforeExternalCalls: true, redactionCount: 0, categories: [] },
  skippedChecks: [],
  limitations: ['Automated check only.'],
  latencyMs: 5,
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('UI Result Rendering, Error States, Accessibility (WCAG 2.1 AA) & XSS Safety', () => {
  it('renders ResultPanel with gauge aria-label, tactic tag, recovery banner, tip box, and 0 axe violations', async () => {
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    flushSync(() => {
      root.render(
        <MemoryRouter>
          <AuthProvider>
            <div>
              <TopBar copy={UI_TRANSLATIONS.en} onFocusAnalyzer={() => {}} onOpenIncident={() => {}} />
              <main>
                <h1>AI Scam Shield</h1>
                <ResultPanel result={MOCK_RESULT} simpleMode={false} onOpenIncident={() => {}} />
              </main>
            </div>
          </AuthProvider>
        </MemoryRouter>,
      );
    });

    // XSS verification: no <script> elements injected into DOM
    expect(container.querySelectorAll('script').length).toBe(0);
    expect(container.textContent).toContain('<script>alert(1)</script>');
    expect(container.textContent).toContain('CRITICAL RISK');
    expect(container.textContent).toContain('96% sure');
    expect(container.textContent).toContain('Already clicked or paid? Call 1930 right away');
    expect(container.textContent).toContain('Spot the scam');

    const gauge = container.querySelector('[role="img"]');
    expect(gauge?.getAttribute('aria-label')).toContain('Risk score 95 of 100, 96% sure');

    const results = await axe.run(container, {
      rules: {
        // jsdom does not compute layout/color-contrast pixels
        'color-contrast': { enabled: false },
      },
    });
    expect(results.violations).toEqual([]);

    root.unmount();
    container.remove();
  });

  it('renders elderly-friendly Simple Mode cleanly with axe-core 0 violations', async () => {
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    flushSync(() => {
      root.render(
        <main>
          <h1>AI Scam Shield Simple View</h1>
          <ResultPanel result={MOCK_RESULT} simpleMode={true} onOpenIncident={() => {}} />
        </main>,
      );
    });

    expect(container.textContent).toContain('NOT SAFE — DO NOT ACT');
    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(results.violations).toEqual([]);

    root.unmount();
    container.remove();
  });

  it('renders App empty-input validation and friendly API error state without crashing', async () => {
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    flushSync(() => {
      root.render(<App />);
    });

    // 1. Submit with empty input -> friendly validation alert
    const form = container.querySelector('form');
    expect(form).not.toBeNull();
    flushSync(() => {
      form!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Please paste a message');

    // 2. Load example & simulate API failure -> friendly network/API error alert
    const exampleBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Fake SBI KYC SMS'),
    );
    expect(exampleBtn).toBeDefined();
    flushSync(() => {
      exampleBtn!.click();
    });

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        json: async () => ({ message: 'Service temporarily unavailable. Please try again.' }),
      }),
    );

    await (async () => {
      flushSync(() => {
        form!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      });
      await new Promise((r) => setTimeout(r, 20));
    })();

    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Service temporarily unavailable',
    );

    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(results.violations).toEqual([]);

    root.unmount();
    container.remove();
  });
});
