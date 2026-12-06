import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  ExternalLink,
  Flag,
  Info,
  Lightbulb,
  PhoneCall,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiUrl } from '../config.ts';
import { UI_TRANSLATIONS } from '../i18n/translations.ts';
import type { AnalysisResponse, RiskLevel, Signal } from '../types.ts';
import { HighlightedText } from './HighlightedText.tsx';
import { ScoreGauge } from './ScoreGauge.tsx';

interface ResultPanelProps {
  result: AnalysisResponse;
  simpleMode: boolean;
  onOpenIncident: () => void;
}

const RISK_STYLE: Record<
  RiskLevel,
  { bg: string; text: string; border: string; badgeBg: string; label: string }
> = {
  Low: {
    bg: 'var(--risk-low-bg)',
    text: 'var(--risk-low-text)',
    border: 'var(--risk-low-border)',
    badgeBg: 'rgba(16, 185, 129, 0.16)',
    label: 'LOW RISK',
  },
  Medium: {
    bg: 'var(--risk-medium-bg)',
    text: 'var(--risk-medium-text)',
    border: 'var(--risk-medium-border)',
    badgeBg: 'rgba(245, 158, 11, 0.18)',
    label: 'MEDIUM RISK',
  },
  High: {
    bg: 'var(--risk-high-bg)',
    text: 'var(--risk-high-text)',
    border: 'var(--risk-high-border)',
    badgeBg: 'rgba(249, 115, 22, 0.18)',
    label: 'HIGH RISK',
  },
  Critical: {
    bg: 'var(--risk-critical-bg)',
    text: 'var(--risk-critical-text)',
    border: 'var(--risk-critical-border)',
    badgeBg: 'rgba(239, 68, 68, 0.18)',
    label: 'CRITICAL RISK',
  },
};

const SIGNAL_LEFT_BORDER: Record<Signal['severity'], string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#10b981',
};

const TACTIC_TAG_STYLE: Record<string, string> = {
  Urgency: 'bg-orange-100 text-orange-950 border-orange-300 dark:bg-orange-950/70 dark:text-orange-100 dark:border-orange-700',
  Fear: 'bg-red-100 text-red-950 border-red-300 dark:bg-red-950/70 dark:text-red-100 dark:border-red-700',
  Authority: 'bg-blue-100 text-blue-950 border-blue-300 dark:bg-blue-950/70 dark:text-blue-100 dark:border-blue-700',
  Greed: 'bg-pink-100 text-pink-950 border-pink-300 dark:bg-pink-950/70 dark:text-pink-100 dark:border-pink-700',
  Isolation: 'bg-violet-100 text-violet-950 border-violet-300 dark:bg-violet-950/70 dark:text-violet-100 dark:border-violet-700',
  Scarcity: 'bg-amber-100 text-amber-950 border-amber-300 dark:bg-amber-950/70 dark:text-amber-100 dark:border-amber-700',
};

function RiskIcon({ level, className }: { level: RiskLevel; className?: string }) {
  if (level === 'Low') return <ShieldCheck className={className} aria-hidden="true" />;
  if (level === 'Medium') return <AlertTriangle className={className} aria-hidden="true" />;
  if (level === 'High') return <ShieldAlert className={className} aria-hidden="true" />;
  return <AlertOctagon className={className} aria-hidden="true" />;
}

export function ResultPanel({ result, simpleMode, onOpenIncident }: ResultPanelProps) {
  const [feedbackSent, setFeedbackSent] = useState<string | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const style = RISK_STYLE[result.riskLevel];
  const copy = UI_TRANSLATIONS[result.language] ?? UI_TRANSLATIONS.en;
  const confidencePct = Math.round(result.confidence * 100);
  const positiveSignals = result.signals.filter((s) => s.scoreDelta > 0);

  async function submitFeedback(label: 'scam' | 'safe' | 'unsure') {
    setFeedbackError(null);
    try {
      const res = await fetch(apiUrl('/api/feedback'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contentHash: result.contentHash,
          predictedLevel: result.riskLevel,
          predictedScore: result.riskScore,
          userLabel: label,
          scamType: result.scamType,
        }),
      });
      if (!res.ok) throw new Error('Feedback request failed');
      setFeedbackSent(label);
    } catch {
      setFeedbackError('Could not save feedback right now.');
    }
  }

  if (simpleMode) {
    const isSafe = result.riskLevel === 'Low' && !result.conflictDetected;
    return (
      <section
        aria-live="polite"
        aria-label="Simple assessment result"
        className="animate-pop-in rounded-[22px] border-2 p-6 sm:p-10"
        style={{
          backgroundColor: style.bg,
          color: style.text,
          borderColor: style.border,
        }}
      >
        <div className="flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-4">
            <span
              className="inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-sm font-extrabold tracking-wide"
              style={{ backgroundColor: style.badgeBg }}
            >
              <RiskIcon level={result.riskLevel} className="h-5 w-5" />
              <span>{style.label}</span>
            </span>
            <h2 className="text-[2rem] sm:text-[2.6rem] font-extrabold leading-[1.1] tracking-tight">
              {isSafe ? copy.simpleSafe : result.conflictDetected ? copy.simpleVerify : copy.simpleNotSafe}
            </h2>
            <p className="text-xl sm:text-2xl font-semibold leading-relaxed">
              {result.explanation.simpleSummary}
            </p>
            <div className="pt-2 flex flex-wrap gap-3">
              <button
                type="button"
                onClick={onOpenIncident}
                className="rounded-full bg-[#1b1740] px-6 py-3.5 text-base font-bold text-white hover:opacity-90 cursor-pointer min-h-[48px]"
              >
                {copy.simpleClickedBtn}
              </button>
              <a
                href="tel:1930"
                className="rounded-full border-2 border-current bg-white/80 px-6 py-3.5 text-base font-bold text-[#1b1740] hover:bg-white min-h-[48px] inline-flex items-center gap-2"
              >
                <PhoneCall className="h-5 w-5" aria-hidden="true" />
                {copy.simpleCall1930}
              </a>
            </div>
          </div>

          <ScoreGauge score={result.riskScore} confidencePct={confidencePct} riskLevel={result.riskLevel} />
        </div>
      </section>
    );
  }

  return (
    <section
      aria-live="polite"
      aria-label="Detailed scam analysis result"
      className="animate-pop-in space-y-6"
    >
      {/* Primary Verdict Card */}
      <div
        className="rounded-[22px] border-2 p-6 sm:p-7"
        style={{
          backgroundColor: style.bg,
          color: style.text,
          borderColor: style.border,
        }}
      >
        <div className="flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-3 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className="inline-flex items-center gap-2 rounded-full px-3.5 py-1 text-xs font-extrabold tracking-wide"
                style={{ backgroundColor: style.badgeBg }}
              >
                <RiskIcon level={result.riskLevel} className="h-4 w-4" />
                <span>{style.label}</span>
              </span>
              <span className="text-xs font-semibold opacity-90">
                {result.explanation.verdict}
                {result.blocklistOverride ? ' · Blocklist Match' : ''}
                {result.cached ? ' · Cached' : ''}
              </span>
            </div>

            <h2 className="text-2xl sm:text-3xl font-extrabold leading-tight text-balance">
              {result.explanation.headline}
            </h2>
            <p className="text-sm sm:text-base leading-relaxed opacity-95">
              {result.explanation.whyRisky}
            </p>
            <p className="text-xs font-semibold opacity-85">
              Category: {result.scamType.replace(/_/g, ' ')} · PII redacted before AI phrasing ({result.piiRedactionSummary.redactionCount})
            </p>
          </div>

          <ScoreGauge score={result.riskScore} confidencePct={confidencePct} riskLevel={result.riskLevel} />
        </div>
      </div>

      {/* Responsive 2x2 Grid of Rounded Cards */}
      <div className="grid gap-6 md:grid-cols-2">
        {/* 1. Original Message with Yellow Inline Highlights */}
        <div className="shield-card rounded-[20px] p-6 space-y-3">
          <h3 className="text-base font-extrabold">
            Original Content & Inline Red Flags
          </h3>
          {result.analyzedText ? (
            <HighlightedText text={result.analyzedText} highlights={result.highlights} />
          ) : (
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              No message text extracted.
            </p>
          )}
        </div>

        {/* 2. Red-Flag List + Colored Tactic Tags */}
        <div className="shield-card rounded-[20px] p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-base font-extrabold">
              Red Flags & Manipulation Tactics
            </h3>
            <span className="text-xs font-semibold" style={{ color: 'var(--text-secondary)' }}>
              {positiveSignals.length} detected
            </span>
          </div>

          {result.tactics.length > 0 && (
            <div className="flex flex-wrap gap-2" aria-label="Detected manipulation tactics">
              {result.tactics.map((t) => (
                <span
                  key={t.tactic}
                  className={`inline-flex items-center gap-1 rounded-full border px-3 py-1 text-xs font-bold ${
                    TACTIC_TAG_STYLE[t.tactic] ?? 'bg-slate-100 text-slate-900 border-slate-300'
                  }`}
                >
                  <span>{t.tactic}</span>
                  <span className="opacity-80">{t.score}%</span>
                </span>
              ))}
            </div>
          )}

          {positiveSignals.length === 0 ? (
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              No red flags triggered by text, link, email, or classifier checks.
            </p>
          ) : (
            <ul className="space-y-2.5 text-sm">
              {positiveSignals.map((sig, idx) => (
                <li
                  key={`${sig.id}-${idx}`}
                  className="rounded-xl p-3 border-l-4"
                  style={{
                    backgroundColor: 'var(--bg-card-muted)',
                    borderLeftColor: SIGNAL_LEFT_BORDER[sig.severity],
                  }}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="inline-flex items-center gap-2 font-semibold">
                      <Flag
                        className="h-4 w-4 shrink-0"
                        style={{ color: SIGNAL_LEFT_BORDER[sig.severity] }}
                        aria-hidden="true"
                      />
                      <span>{sig.title}</span>
                    </span>
                    <span className="text-xs font-bold tabular-nums shrink-0 opacity-80">
                      +{sig.scoreDelta}
                    </span>
                  </div>
                  <p className="mt-1 pl-6 text-xs break-words" style={{ color: 'var(--text-secondary)' }}>
                    {sig.evidence}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* 3. Do This List */}
        <div className="shield-card rounded-[20px] p-6 space-y-3">
          <h3 className="flex items-center gap-2 text-base font-extrabold" style={{ color: 'var(--risk-low-text)' }}>
            <CheckCircle2 className="h-5 w-5 shrink-0" aria-hidden="true" />
            <span>{copy.doHeading}</span>
          </h3>
          <ul className="space-y-2.5 text-sm leading-relaxed">
            {result.guidance.doSteps.map((step, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0"
                  style={{ color: 'var(--risk-low-border)' }}
                  aria-hidden="true"
                />
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>

        {/* 4. Don't Do This List */}
        <div className="shield-card rounded-[20px] p-6 space-y-3">
          <h3 className="flex items-center gap-2 text-base font-extrabold" style={{ color: 'var(--risk-critical-text)' }}>
            <Ban className="h-5 w-5 shrink-0" aria-hidden="true" />
            <span>{copy.dontHeading}</span>
          </h3>
          <ul className="space-y-2.5 text-sm leading-relaxed">
            {result.guidance.dontSteps.map((step, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <Ban
                  className="mt-0.5 h-4 w-4 shrink-0"
                  style={{ color: 'var(--risk-critical-border)' }}
                  aria-hidden="true"
                />
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* QR Decoded Payload */}
      {result.qrDecodedText && (
        <div className="shield-card rounded-[20px] p-6 space-y-2">
          <h3 className="text-base font-extrabold">
            QR Code Payload (Decoded Safely Without Opening)
          </h3>
          <p
            className="rounded-xl p-3 font-mono text-xs break-all"
            style={{ backgroundColor: 'var(--bg-card-muted)' }}
          >
            {result.qrDecodedText}
          </p>
        </div>
      )}

      {/* Email Authentication Table */}
      {result.emailAnalysis && (
        <div className="shield-card rounded-[20px] p-6 space-y-3">
          <h3 className="text-base font-extrabold">
            Email Header & Authentication Check
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead>
                <tr className="border-b" style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}>
                  <th className="py-2 pr-4 font-semibold">Check</th>
                  <th className="py-2 font-semibold">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                <tr>
                  <td className="py-2.5 pr-4 font-semibold">From</td>
                  <td className="py-2.5 font-mono text-xs break-all">
                    {result.emailAnalysis.fromDisplayName
                      ? `${result.emailAnalysis.fromDisplayName} <${result.emailAnalysis.fromAddress ?? 'unknown'}>`
                      : result.emailAnalysis.fromAddress ?? 'Not provided'}
                  </td>
                </tr>
                <tr>
                  <td className="py-2.5 pr-4 font-semibold">Reply-To</td>
                  <td className="py-2.5 font-mono text-xs break-all">
                    {result.emailAnalysis.replyToAddress ?? 'Same as From / Not set'}
                    {result.emailAnalysis.replyToMismatch && ' (Mismatch detected)'}
                  </td>
                </tr>
                <tr>
                  <td className="py-2.5 pr-4 font-semibold">SPF / DKIM / DMARC</td>
                  <td className="py-2.5 font-mono text-xs">
                    SPF: {result.emailAnalysis.spfResult} · DKIM: {result.emailAnalysis.dkimResult} · DMARC: {result.emailAnalysis.dmarcResult}
                  </td>
                </tr>
                {result.emailAnalysis.displayNameSpoof && (
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold" style={{ color: 'var(--risk-critical-text)' }}>
                      Display-Name Spoof
                    </td>
                    <td className="py-2.5 font-semibold" style={{ color: 'var(--risk-critical-text)' }}>
                      Claims brand "{result.emailAnalysis.displayNameSpoof}" from an unrelated sender domain
                    </td>
                  </tr>
                )}
                {result.emailAnalysis.riskyAttachments.length > 0 && (
                  <tr>
                    <td className="py-2.5 pr-4 font-semibold" style={{ color: 'var(--risk-critical-text)' }}>
                      Risky Attachments
                    </td>
                    <td className="py-2.5 font-mono text-xs" style={{ color: 'var(--risk-critical-text)' }}>
                      {result.emailAnalysis.riskyAttachments.join(', ')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* URL Inspections Table */}
      {result.urlInspections.length > 0 && (
        <div className="shield-card rounded-[20px] p-6 space-y-3">
          <h3 className="text-base font-extrabold">
            Link Inspection ({result.urlInspections.length})
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead>
                <tr className="border-b" style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}>
                  <th className="py-2 pr-4 font-semibold">Hostname</th>
                  <th className="py-2 pr-4 font-semibold">HTTPS</th>
                  <th className="py-2 pr-4 font-semibold">Findings</th>
                  <th className="py-2 text-right font-semibold">URL Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                {result.urlInspections.map((u, idx) => (
                  <tr key={`${u.hostname}-${idx}`}>
                    <td className="py-2.5 pr-4 font-mono text-xs break-all">
                      {u.hostname || u.url}
                    </td>
                    <td className="py-2.5 pr-4 text-xs">
                      {u.isHttps ? 'Yes' : 'No (HTTP)'}
                    </td>
                    <td className="py-2.5 pr-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
                      {u.signals.length > 0
                        ? u.signals.map((s) => s.title).join('; ')
                        : 'No structural anomalies'}
                    </td>
                    <td className="py-2.5 text-right font-mono text-xs font-extrabold tabular-nums">
                      {u.riskScore}/100
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Purple-to-Pink Recovery Banner */}
      <div
        className="rounded-[20px] p-5 sm:p-6 text-white flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 shadow-lg"
        style={{
          background: 'linear-gradient(135deg, var(--brand-purple), var(--brand-pink))',
        }}
      >
        <div className="flex items-center gap-3">
          <PhoneCall className="h-6 w-6 shrink-0" aria-hidden="true" />
          <div>
            <p className="text-base sm:text-lg font-extrabold">
              Already clicked or paid? Call 1930 right away
            </p>
            <p className="text-xs sm:text-sm text-white/90">
              Reporting within the first hour gives banks the best chance to freeze stolen funds.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onOpenIncident}
            className="rounded-full bg-white/20 px-4 py-2 text-xs sm:text-sm font-semibold text-white hover:bg-white/30 transition-colors cursor-pointer min-h-[40px]"
          >
            View Recovery Checklist
          </button>
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-full bg-white px-4 py-2 text-xs sm:text-sm font-extrabold text-[#1b1740] hover:bg-purple-50 transition-colors min-h-[40px]"
          >
            <span>cybercrime.gov.in</span>
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>

      {/* Soft Amber "Spot the Scam" Tip Box */}
      <div
        className="rounded-[20px] border p-5 flex items-start gap-3.5"
        style={{
          backgroundColor: 'var(--tip-bg)',
          color: 'var(--tip-text)',
          borderColor: 'var(--tip-border)',
        }}
      >
        <Lightbulb className="h-5 w-5 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-1">
          <p className="text-xs font-extrabold uppercase tracking-wider opacity-85">
            Spot the scam
          </p>
          <p className="text-sm font-semibold leading-relaxed">
            {result.explanation.learningTip}
          </p>
        </div>
      </div>

      {/* Skipped Checks, Limitations & Opt-in Feedback */}
      <div className="shield-card rounded-[20px] p-6 space-y-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
        {result.skippedChecks.length > 0 && (
          <div>
            <h3 className="flex items-center gap-1.5 font-bold mb-1" style={{ color: 'var(--text-primary)' }}>
              <Info className="h-4 w-4" aria-hidden="true" />
              Checks Skipped or Degraded Gracefully
            </h3>
            <ul className="list-disc pl-5 space-y-1">
              {result.skippedChecks.map((s, idx) => (
                <li key={idx}>
                  <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>{s.check}:</span> {s.reason}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div>
          <h3 className="font-bold mb-1" style={{ color: 'var(--text-primary)' }}>
            Honest Limitations
          </h3>
          <ul className="list-disc pl-5 space-y-1">
            {result.limitations.map((lim, idx) => (
              <li key={idx}>{lim}</li>
            ))}
          </ul>
        </div>

        <div
          className="border-t pt-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <span>
            Opt-in feedback (stores only anonymous content hash and verdict—never your message):
          </span>
          {feedbackSent ? (
            <span className="font-bold" style={{ color: 'var(--risk-low-text)' }}>
              Thank you — feedback recorded ({feedbackSent}).
            </span>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => submitFeedback('scam')}
                className="rounded-full border px-3.5 py-1.5 font-semibold cursor-pointer hover:opacity-80"
                style={{ borderColor: 'var(--border-input)', color: 'var(--text-primary)' }}
              >
                Confirm Scam
              </button>
              <button
                type="button"
                onClick={() => submitFeedback('safe')}
                className="rounded-full border px-3.5 py-1.5 font-semibold cursor-pointer hover:opacity-80"
                style={{ borderColor: 'var(--border-input)', color: 'var(--text-primary)' }}
              >
                Actually Safe
              </button>
              <button
                type="button"
                onClick={() => submitFeedback('unsure')}
                className="rounded-full border px-3.5 py-1.5 font-semibold cursor-pointer hover:opacity-80"
                style={{ borderColor: 'var(--border-input)', color: 'var(--text-primary)' }}
              >
                Unsure
              </button>
            </div>
          )}
        </div>
        {feedbackError && (
          <p className="font-semibold" style={{ color: 'var(--risk-critical-text)' }}>
            {feedbackError}
          </p>
        )}
      </div>
    </section>
  );
}
