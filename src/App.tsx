import { useEffect, useRef, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AlertCircle, CheckSquare, Upload } from 'lucide-react';
import { LoginForm } from './components/LoginForm.tsx';
import { ProtectedRoute } from './components/ProtectedRoute.tsx';
import { ResultPanel } from './components/ResultPanel.tsx';
import { SignupForm } from './components/SignupForm.tsx';
import { TopBar } from './components/TopBar.tsx';
import { apiUrl } from './config.ts';
import { AuthProvider, useAuth } from './context/AuthContext.tsx';
import { UI_TRANSLATIONS } from './i18n/translations.ts';
import { ForgotPasswordPage } from './pages/ForgotPasswordPage.tsx';
import { ProfilePage } from './pages/ProfilePage.tsx';
import { ResetPasswordPage } from './pages/ResetPasswordPage.tsx';
import type { AnalysisResponse, InputMode, LanguageCode } from './types.ts';

const SAMPLE_SCAM_SMS =
  'URGENT: Your SBI YONO account will be blocked today! Update your PAN & KYC within 2 hours at http://sbi-kyc-update.com or share OTP to avoid suspension.';

const SAMPLE_LEGIT_OTP =
  '849201 is your OTP for txn of Rs. 1,450 at Amazon via HDFC Bank Card ending 4821. Valid for 10 mins. Do NOT share this OTP with anyone.';

const SAMPLE_PHISH_URL = 'http://hdfc-verify-kyc.xyz/login?session=verify';

const SAMPLE_PHISH_EMAIL = `From: "SBI Security Compliance" <alerts-notice@gmail.com>
Reply-To: verify-desk@sbi-kyc-update.com
Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail
Subject: Final Warning: Your NetBanking Access Suspended Today
Content-Disposition: attachment; filename="KYC_Form.pdf.exe"

Dear Valued Customer,
Your bank account will be frozen within 24 hours unless you verify your PAN and share your OTP at http://sbi-kyc-update.com.`;

const TAB_ITEMS: Array<{ id: InputMode; emoji: string; copyKey: 'tabText' | 'tabUrl' | 'tabEmail' | 'tabImage' }> = [
  { id: 'text', emoji: '💬', copyKey: 'tabText' },
  { id: 'url', emoji: '🔗', copyKey: 'tabUrl' },
  { id: 'email', emoji: '📧', copyKey: 'tabEmail' },
  { id: 'image', emoji: '🖼️', copyKey: 'tabImage' },
];

const HOW_IT_WORKS_STEPS = [
  {
    emoji: '📋',
    title: 'Paste or upload',
    desc: 'Drop in an SMS, link, email header, or screenshot/QR code.',
  },
  {
    emoji: '🔍',
    title: 'We inspect',
    desc: 'Rules, lookalike link checks, and tactics run without opening links.',
  },
  {
    emoji: '🛡️',
    title: 'Clear verdict',
    desc: 'See a 0–100 risk score, yellow red flags, and why it looks risky.',
  },
  {
    emoji: '✅',
    title: 'Safe next steps',
    desc: 'Follow tailored Do/Don’t steps or dial 1930 for urgent recovery.',
  },
];

export function AnalyzerPage() {
  const { user } = useAuth();
  const [mode, setMode] = useState<InputMode>('text');
  const [language, setLanguage] = useState<LanguageCode>('en');
  const [languageTouched, setLanguageTouched] = useState(false);
  const [simpleMode, setSimpleMode] = useState(false);
  const [useAiExplanation, setUseAiExplanation] = useState(true);

  const [textInput, setTextInput] = useState('');
  const [urlInput, setUrlInput] = useState('');
  const [emailInput, setEmailInput] = useState('');
  const [imageDataUrl, setImageDataUrl] = useState('');
  const [imageFileName, setImageFileName] = useState('');
  const [imageCaption, setImageCaption] = useState('');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [showIncidentGuide, setShowIncidentGuide] = useState(false);

  useEffect(() => {
    if (user && !languageTouched) {
      setLanguage(user.preferredLanguage);
    }
  }, [user, languageTouched]);

  const copy = UI_TRANSLATIONS[language];

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const urlRef = useRef<HTMLInputElement | null>(null);
  const emailRef = useRef<HTMLTextAreaElement | null>(null);
  const incidentRef = useRef<HTMLElement | null>(null);

  function focusAnalyzer() {
    document.getElementById('analyzer')?.scrollIntoView({ behavior: 'smooth' });
    setTimeout(() => {
      if (mode === 'url') urlRef.current?.focus();
      else if (mode === 'email') emailRef.current?.focus();
      else textareaRef.current?.focus();
    }, 150);
  }

  function openIncidentGuide() {
    setShowIncidentGuide(true);
    setTimeout(() => {
      incidentRef.current?.scrollIntoView({ behavior: 'smooth' });
    }, 100);
  }

  function handleTabKeyDown(e: React.KeyboardEvent, idx: number) {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setMode(TAB_ITEMS[(idx + 1) % TAB_ITEMS.length].id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setMode(TAB_ITEMS[(idx - 1 + TAB_ITEMS.length) % TAB_ITEMS.length].id);
    }
  }

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;

    const allowed = ['image/png', 'image/jpeg', 'image/webp'];
    if (!allowed.includes(file.type)) {
      setError('Please upload a PNG, JPEG, or WebP screenshot or QR image.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('Image exceeds the 5 MB upload limit.');
      return;
    }

    setImageFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setImageDataUrl(reader.result);
      }
    };
    reader.onerror = () => {
      setError('Could not read the selected image file.');
    };
    reader.readAsDataURL(file);
  }

  async function handleAnalyze(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError(null);

    if (mode === 'text' && !textInput.trim()) {
      setError('Please paste a message or SMS before analyzing.');
      return;
    }
    if (mode === 'url' && !urlInput.trim()) {
      setError('Please enter a website URL before analyzing.');
      return;
    }
    if (mode === 'email' && !emailInput.trim()) {
      setError('Please paste email headers or content before analyzing.');
      return;
    }
    if (mode === 'image' && !imageDataUrl && !imageCaption.trim()) {
      setError('Please upload a PNG, JPEG, or WebP screenshot or enter caption text.');
      return;
    }

    setLoading(true);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);

    try {
      const payload = {
        mode,
        language,
        useAiExplanation,
        text: mode === 'text' ? textInput : mode === 'image' ? imageCaption : undefined,
        url: mode === 'url' ? urlInput : undefined,
        rawEmail: mode === 'email' ? emailInput : undefined,
        imageDataUrl: mode === 'image' ? imageDataUrl : undefined,
      };

      const res = await fetch(apiUrl('/api/analyze'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Unable to analyze content right now. Please try again.');
      }
      setResult(data as AnalysisResponse);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setError('The analysis request timed out. Please check your connection and try again.');
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Could not reach the analysis service. Please try again shortly.',
        );
      }
    } finally {
      clearTimeout(timer);
      setLoading(false);
    }
  }

  function loadDemo(type: 'scam' | 'legit' | 'url' | 'email') {
    setError(null);
    if (type === 'scam') {
      setMode('text');
      setTextInput(SAMPLE_SCAM_SMS);
    } else if (type === 'legit') {
      setMode('text');
      setTextInput(SAMPLE_LEGIT_OTP);
    } else if (type === 'url') {
      setMode('url');
      setUrlInput(SAMPLE_PHISH_URL);
    } else {
      setMode('email');
      setEmailInput(SAMPLE_PHISH_EMAIL);
    }
  }

  function clearAll() {
    setTextInput('');
    setUrlInput('');
    setEmailInput('');
    setImageDataUrl('');
    setImageFileName('');
    setImageCaption('');
    setResult(null);
    setError(null);
  }

  return (
    <div id="top" className="min-h-screen flex flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-full focus:bg-[#6d28d9] focus:px-4 focus:py-2 focus:text-white focus:font-semibold"
      >
        Skip to main content
      </a>

      <TopBar copy={copy} onFocusAnalyzer={focusAnalyzer} onOpenIncident={openIncidentGuide} />

      {/* Full-Width Diagonal Gradient Hero overlapping main card by 56px */}
      <section
        className="relative overflow-hidden text-white pt-10 pb-24 sm:pt-14 sm:pb-28"
        style={{
          background: 'linear-gradient(135deg, var(--brand-purple) 0%, var(--brand-blue) 52%, var(--brand-pink) 100%)',
        }}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-20 -left-16 h-72 w-72 rounded-full bg-pink-400/35 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-16 -right-12 h-80 w-80 rounded-full bg-indigo-300/30 blur-3xl"
        />

        <div className="relative mx-auto max-w-5xl px-4 sm:px-6 text-center space-y-5">
          <div className="flex flex-wrap items-center justify-center gap-2.5 text-xs font-semibold">
            <span className="rounded-full border border-white/25 bg-white/15 px-3.5 py-1 backdrop-blur-sm">
              Privacy-first
            </span>
            <span className="rounded-full border border-white/25 bg-white/15 px-3.5 py-1 backdrop-blur-sm">
              No raw messages stored
            </span>
            <span className="rounded-full border border-white/25 bg-white/15 px-3.5 py-1 backdrop-blur-sm">
              India helpline 1930 ready
            </span>
          </div>

          <h1 className="mx-auto max-w-3xl text-3xl sm:text-5xl font-extrabold tracking-tight leading-[1.12] text-balance">
            {language === 'en' ? (
              <>
                Check suspicious messages, links &amp; emails{' '}
                <span className="bg-gradient-to-r from-amber-300 via-yellow-200 to-pink-200 bg-clip-text text-transparent">
                  before you act
                </span>
              </>
            ) : (
              copy.heroTitle
            )}
          </h1>

          <p className="mx-auto max-w-2xl text-sm sm:text-base text-white/90 font-normal">
            {language === 'en'
              ? 'Spot red flags, inspect unsafe links safely, and get plain-language steps in seconds.'
              : copy.heroSubtitle}
          </p>
        </div>
      </section>

      <main
        id="main-content"
        lang={language}
        className="flex-1 mx-auto w-full max-w-5xl px-4 sm:px-6 pb-14 space-y-10"
      >
        <section
          id="analyzer"
          aria-label="Scam Analyzer"
          className="shield-main-card relative z-10 -mt-14 p-5 sm:p-8 space-y-6"
        >
          <div
            role="tablist"
            aria-label="Input type"
            className="grid grid-cols-2 sm:grid-cols-4 gap-2.5"
          >
            {TAB_ITEMS.map((tab, idx) => {
              const selected = mode === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setMode(tab.id)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  className={`flex items-center justify-center gap-2 rounded-2xl px-3 py-3 text-xs sm:text-sm font-semibold transition-all cursor-pointer min-h-[46px] ${
                    selected
                      ? 'text-white shadow-md'
                      : 'border-2 hover:border-purple-400'
                  }`}
                  style={
                    selected
                      ? { background: 'linear-gradient(135deg, var(--brand-purple), var(--brand-blue))' }
                      : {
                          backgroundColor: 'var(--bg-card)',
                          color: 'var(--text-primary)',
                          borderColor: 'var(--border-subtle)',
                        }
                  }
                >
                  <span aria-hidden="true">{tab.emoji}</span>
                  <span className="truncate">{copy[tab.copyKey]}</span>
                </button>
              );
            })}
          </div>

          <div
            className="flex flex-wrap items-center justify-between gap-4 border-b pb-4 text-sm"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div className="flex flex-wrap items-center gap-5">
              <label className="inline-flex items-center gap-2 cursor-pointer font-semibold">
                <input
                  type="checkbox"
                  checked={simpleMode}
                  onChange={(e) => setSimpleMode(e.target.checked)}
                  className="h-4 w-4 accent-[#6d28d9] rounded"
                />
                <span>{copy.simpleModeLabel}</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer font-semibold">
                <input
                  type="checkbox"
                  checked={useAiExplanation}
                  onChange={(e) => setUseAiExplanation(e.target.checked)}
                  className="h-4 w-4 accent-[#6d28d9] rounded"
                />
                <span>{copy.aiPhrasingLabel}</span>
              </label>
            </div>

            <label className="inline-flex items-center gap-2">
              <span className="sr-only">Language</span>
              <select
                aria-label="Language"
                value={language}
                onChange={(e) => {
                  setLanguageTouched(true);
                  setLanguage(e.target.value as LanguageCode);
                }}
                className="rounded-full border-2 px-3.5 py-1.5 text-sm font-semibold min-h-[40px]"
                style={{
                  backgroundColor: 'var(--bg-card)',
                  color: 'var(--text-primary)',
                  borderColor: 'var(--border-input)',
                }}
              >
                <option value="en">English</option>
                <option value="hi">हिन्दी (Hindi)</option>
                <option value="ta">தமிழ் (Tamil)</option>
              </select>
            </label>
          </div>

          <form onSubmit={handleAnalyze} className="space-y-5">
            {mode === 'text' && (
              <div className="space-y-2">
                <label htmlFor="scam-text-input" className="block text-sm font-bold">
                  {copy.textLabel}
                </label>
                <textarea
                  ref={textareaRef}
                  id="scam-text-input"
                  rows={5}
                  value={textInput}
                  onChange={(e) => setTextInput(e.target.value)}
                  placeholder="Example: URGENT: Your bank account will be suspended today. Click here to update KYC..."
                  className="shield-input w-full px-4 py-3.5 text-base placeholder:opacity-60"
                />
              </div>
            )}

            {mode === 'url' && (
              <div className="space-y-2">
                <label htmlFor="scam-url-input" className="block text-sm font-bold">
                  {copy.urlLabel}
                </label>
                <input
                  ref={urlRef}
                  id="scam-url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example-login-verify.xyz"
                  className="shield-input w-full px-4 py-3.5 font-mono text-sm placeholder:opacity-60 min-h-[48px]"
                />
              </div>
            )}

            {mode === 'email' && (
              <div className="space-y-2">
                <label htmlFor="scam-email-input" className="block text-sm font-bold">
                  {copy.emailLabel}
                </label>
                <textarea
                  ref={emailRef}
                  id="scam-email-input"
                  rows={7}
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  placeholder={'From: "Bank Support" <user@gmail.com>\nReply-To: scam@example.xyz\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\nSubject: Account Verification\n\nBody text...'}
                  className="shield-input w-full px-4 py-3.5 font-mono text-xs placeholder:opacity-60"
                />
              </div>
            )}

            {mode === 'image' && (
              <div className="space-y-4">
                <div className="space-y-2">
                  <label htmlFor="scam-image-input" className="block text-sm font-bold">
                    {copy.imageLabel}
                  </label>
                  <div className="flex flex-wrap items-center gap-3">
                    <label
                      htmlFor="scam-image-input"
                      className="shield-input inline-flex items-center gap-2 px-4 py-3 text-sm font-semibold cursor-pointer min-h-[46px]"
                    >
                      <Upload className="h-4 w-4" aria-hidden="true" />
                      <span>{imageFileName ? `Selected: ${imageFileName}` : copy.imageChooseBtn}</span>
                    </label>
                    <input
                      id="scam-image-input"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={handleFileChange}
                      className="sr-only"
                    />
                  </div>
                </div>
                <div className="space-y-2">
                  <label htmlFor="scam-image-caption" className="block text-sm font-semibold">
                    {copy.imageCaptionLabel}
                  </label>
                  <input
                    id="scam-image-caption"
                    type="text"
                    value={imageCaption}
                    onChange={(e) => setImageCaption(e.target.value)}
                    placeholder="e.g., Scan this QR code to receive Rs. 5,000 cashback"
                    className="shield-input w-full px-4 py-3 text-sm placeholder:opacity-60 min-h-[46px]"
                  />
                </div>
              </div>
            )}

            <div className="flex flex-col gap-4 pt-1 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-bold mr-1" style={{ color: 'var(--text-secondary)' }}>
                  {copy.tryExamples}
                </span>
                <button
                  type="button"
                  onClick={() => loadDemo('scam')}
                  className="rounded-full border border-red-200 bg-red-50 px-3 py-1.5 font-semibold text-red-900 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/60 dark:text-red-100 cursor-pointer"
                >
                  Fake SBI KYC SMS
                </button>
                <button
                  type="button"
                  onClick={() => loadDemo('legit')}
                  className="rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 font-semibold text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-100 cursor-pointer"
                >
                  Real HDFC OTP
                </button>
                <button
                  type="button"
                  onClick={() => loadDemo('url')}
                  className="rounded-full border border-amber-200 bg-amber-50 px-3 py-1.5 font-semibold text-amber-900 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-100 cursor-pointer"
                >
                  Lookalike Bank URL
                </button>
                <button
                  type="button"
                  onClick={() => loadDemo('email')}
                  className="rounded-full border border-orange-200 bg-orange-50 px-3 py-1.5 font-semibold text-orange-900 hover:bg-orange-100 dark:border-orange-800 dark:bg-orange-950/60 dark:text-orange-100 cursor-pointer"
                >
                  Spoofed Bank Email
                </button>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  onClick={clearAll}
                  className="rounded-full border-2 px-5 py-2.5 text-sm font-semibold hover:opacity-80 transition-opacity cursor-pointer min-h-[44px]"
                  style={{
                    borderColor: 'var(--border-input)',
                    color: 'var(--text-primary)',
                    backgroundColor: 'transparent',
                  }}
                >
                  {copy.clearBtn}
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="shield-btn-primary rounded-full px-6 py-2.5 text-sm font-extrabold disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer min-h-[44px]"
                >
                  {loading ? copy.analyzingBtn : copy.analyzeBtn}
                </button>
              </div>
            </div>
          </form>

          {loading && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-2xl border p-4 text-sm font-semibold"
              style={{
                backgroundColor: 'var(--bg-card-muted)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              Inspecting text patterns, links, and manipulation tactics...
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-2xl border-2 p-4 flex items-center gap-3 text-sm font-semibold"
              style={{
                backgroundColor: 'var(--risk-critical-bg)',
                borderColor: 'var(--risk-critical-border)',
                color: 'var(--risk-critical-text)',
              }}
            >
              <AlertCircle className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}
        </section>

        {result && (
          <ResultPanel
            result={result}
            simpleMode={simpleMode}
            onOpenIncident={openIncidentGuide}
          />
        )}

        {showIncidentGuide && (
          <section
            ref={incidentRef}
            aria-label="Incident Recovery Checklist"
            className="animate-pop-in rounded-[22px] border-2 p-6 sm:p-7 space-y-4"
            style={{
              backgroundColor: 'var(--risk-critical-bg)',
              borderColor: 'var(--risk-critical-border)',
              color: 'var(--risk-critical-text)',
            }}
          >
            <div className="flex items-start justify-between gap-4">
              <div className="flex items-center gap-2.5">
                <CheckSquare className="h-6 w-6 shrink-0" aria-hidden="true" />
                <h2 className="text-xl font-extrabold">
                  {copy.incidentTitle}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowIncidentGuide(false)}
                className="rounded-full border border-current px-3 py-1 text-xs font-bold hover:opacity-80 cursor-pointer"
              >
                {copy.incidentHide}
              </button>
            </div>
            <ol className="list-decimal pl-5 space-y-2.5 text-sm font-medium leading-relaxed">
              {(result?.guidance.incidentChecklist ?? [
                'Call 1930 (India National Cyber Fraud Helpline) or report at cybercrime.gov.in immediately—acting within the first hour helps freeze stolen funds.',
                'Contact your bank’s official fraud line to freeze your debit/credit card and temporarily lock UPI/netbanking.',
                'If you typed a password or OTP, change your bank and email passwords immediately from another clean device and enable 2FA.',
                'If you installed an unknown APK or remote-control app (AnyDesk/TeamViewer), turn on Airplane Mode and uninstall it right away.',
                'Save screenshots of the message, sender phone/email, URL, and UPI transaction reference (UTR) for police/bank filing.',
              ]).map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </section>
        )}

        <section id="how-it-works" aria-label="How It Works" className="space-y-6 pt-4">
          <div className="text-center space-y-1.5">
            <h2 className="text-2xl font-extrabold tracking-tight">How It Works</h2>
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              Four quick steps from suspicious message to safe decision
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {HOW_IT_WORKS_STEPS.map((step) => (
              <div
                key={step.title}
                className="shield-card rounded-[20px] p-6 text-center space-y-2.5"
              >
                <div className="text-4xl leading-none" aria-hidden="true">
                  {step.emoji}
                </div>
                <h3 className="text-base font-extrabold">{step.title}</h3>
                <p className="text-xs sm:text-sm leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
                  {step.desc}
                </p>
              </div>
            ))}
          </div>
        </section>

        <section id="safety-guide" aria-label="Safety Guide" className="shield-card rounded-[20px] p-6 sm:p-7 space-y-3">
          <h2 className="text-lg font-extrabold">Quick Scam Safety Guide</h2>
          <div className="grid gap-4 sm:grid-cols-3 text-xs sm:text-sm" style={{ color: 'var(--text-secondary)' }}>
            <p>
              <strong className="font-bold" style={{ color: 'var(--text-primary)' }}>Never share OTPs or PINs:</strong>{' '}
              Banks never ask for OTPs, CVVs, or KYC updates via SMS links.
            </p>
            <p>
              <strong className="font-bold" style={{ color: 'var(--text-primary)' }}>Receiving money needs no PIN:</strong>{' '}
              Never scan a QR code or enter a UPI PIN to claim cashback or refunds.
            </p>
            <p>
              <strong className="font-bold" style={{ color: 'var(--text-primary)' }}>Act fast on fraud:</strong>{' '}
              Call <strong style={{ color: 'var(--text-primary)' }}>1930</strong> or report at{' '}
              <a
                href="https://cybercrime.gov.in"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-semibold"
                style={{ color: 'var(--brand-blue)' }}
              >
                cybercrime.gov.in
              </a>
              .
            </p>
          </div>
        </section>
      </main>

      <footer
        className="border-t py-6 px-4 text-center text-xs space-y-1.5"
        style={{
          backgroundColor: 'var(--bg-card)',
          borderColor: 'var(--border-subtle)',
          color: 'var(--text-secondary)',
        }}
      >
        <p className="font-semibold">
          No detector is perfect. Verify through the official app or website
        </p>
        <p>
          India Cyber Fraud Helpline:{' '}
          <a href="tel:1930" className="font-bold underline" style={{ color: 'var(--text-primary)' }}>
            1930
          </a>{' '}
          ·{' '}
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="font-bold underline"
            style={{ color: 'var(--text-primary)' }}
          >
            cybercrime.gov.in
          </a>
        </p>
      </footer>
    </div>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<AnalyzerPage />} />
      <Route path="/login" element={<LoginForm />} />
      <Route path="/signup" element={<SignupForm />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route
        path="/profile"
        element={
          <ProtectedRoute>
            <ProfilePage />
          </ProtectedRoute>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  );
}
